package server

import (
	"crypto/tls"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"encoding/json"
	"github.com/projectdiscovery/gologger"
	ldap "github.com/projectdiscovery/ldapserver"
	stringsutil "github.com/projectdiscovery/utils/strings"
)

// Most routes handlers are taken from the example at https://github.com/vjeantet/ldapserver/blob/master/examples/complex/main.go

// LDAPServer is a ldap server instance
type LDAPServer struct {
	WithLogger bool
	options    *Options
	server     *ldap.Server
	tlsConfig  *tls.Config
	mu         sync.Mutex
	listener   net.Listener
	closed     bool
}

const (
	// ldapMaxMessageSize limits the length of one LDAP message. Callbacks are
	// a bind and a search of a few hundred bytes. The library default of
	// 4 MiB lets one search carry a filter of over a million and/or children,
	// and handleSearch records the filter as a string that takes time and
	// memory quadratic in that number to build.
	ldapMaxMessageSize = 16 << 10
	// ldapTimeout closes a connection that sends nothing for this long.
	// ldapserver re-arms the read and write deadlines before it reads each
	// message, so a write only times out once the server stops reading.
	ldapTimeout = time.Minute
)

// NewLDAPServer returns a new LDAP server.
func NewLDAPServer(options *Options, withLogger bool) (*LDAPServer, error) {
	ldapserver := &LDAPServer{options: options, WithLogger: withLogger}

	if withLogger {
		ldap.HandleLogCallback = ldapserver.handleLog
	}

	routes := ldap.NewRouteMux()
	routes.Bind(ldapserver.handleBind)
	routes.NotFound(ldapserver.handleNotFound)
	routes.Abandon(ldapserver.handleAbandon)
	routes.Compare(ldapserver.handleCompare)
	routes.Add(ldapserver.handleAdd)
	routes.Delete(ldapserver.handleDelete)
	routes.Modify(ldapserver.handleModify)
	routes.Extended(ldapserver.handleStartTLS).RequestName(ldap.NoticeOfStartTLS).Label("StartTLS")
	routes.Extended(ldapserver.handleWhoAmI).RequestName(ldap.NoticeOfWhoAmI).Label("Ext - WhoAmI")
	routes.Extended(ldapserver.handleExtended).Label("Ext - Generic")
	routes.Search(ldapserver.handleSearch)

	server := ldap.NewServer()
	server.MaxMessageSize = ldapMaxMessageSize
	server.ReadTimeout = ldapTimeout
	server.WriteTimeout = ldapTimeout
	err := server.Handle(routes)
	if err != nil {
		return nil, err
	}
	ldapserver.server = server

	return ldapserver, nil
}

// ListenAndServe listens on ldap ports for the server.
func (ldapServer *LDAPServer) ListenAndServe(tlsConfig *tls.Config, ldapAlive chan bool) {
	ldapServer.mu.Lock()
	if ldapServer.closed {
		ldapServer.mu.Unlock()
		return
	}
	ldapServer.tlsConfig = tlsConfig
	ldapServer.mu.Unlock()

	addr := formatAddress(ldapServer.options.ListenIP, ldapServer.options.LdapPort)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		gologger.Error().Msgf("Could not serve ldap on port %d: %s\n", ldapServer.options.LdapPort, err)
		ldapAlive <- false
		return
	}
	ldapServer.mu.Lock()
	if ldapServer.closed {
		ldapServer.mu.Unlock()
		_ = ln.Close()
		return
	}
	ldapServer.listener = ln
	ldapServer.mu.Unlock()

	ldapAlive <- true
	if err := ldapServer.server.Serve(ln); err != nil {
		gologger.Error().Msgf("Could not serve ldap on port %d: %s\n", ldapServer.options.LdapPort, err)
		ldapAlive <- false
	}
}

// handleBind is a handler for bind requests
func (ldapServer *LDAPServer) handleBind(w ldap.ResponseWriter, m *ldap.Message) {
	atomic.AddUint64(&ldapServer.options.Stats.Ldap, 1)

	r := m.GetBindRequest()
	res := ldap.NewBindResponse(ldap.LDAPResultSuccess)
	var message strings.Builder
	message.WriteString("Type=Bind\n")
	_, _ = fmt.Fprintf(&message, "AuthenticationChoice=%s\n", r.AuthenticationChoice())
	_, _ = fmt.Fprintf(&message, "User=%s\n", r.Name())
	_, _ = fmt.Fprintf(&message, "Pass=%s\n", r.Authentication())
	w.Write(res)

	if ldapServer.WithLogger {
		ldapServer.logInteraction(Interaction{
			RemoteAddress: m.Client.Addr().String(),
			RawRequest:    message.String(),
		})
	}
}

// handleSearch is a handler for search requests
func (ldapServer *LDAPServer) handleSearch(w ldap.ResponseWriter, m *ldap.Message) {
	atomic.AddUint64(&ldapServer.options.Stats.Ldap, 1)

	host := m.Client.Addr().String()

	r := m.GetSearchRequest()

	var message strings.Builder
	message.WriteString("Type=Search\n")
	baseObject := r.BaseObject()
	_, _ = fmt.Fprintf(&message, "BaseDn=%s\n", baseObject)
	_, _ = fmt.Fprintf(&message, "Filter=%s\n", r.Filter())
	_, _ = fmt.Fprintf(&message, "FilterString=%s\n", r.FilterString())
	_, _ = fmt.Fprintf(&message, "Attributes=%s\n", r.Attributes())
	_, _ = fmt.Fprintf(&message, "TimeLimit=%d\n", r.TimeLimit().Int())

	e := ldap.NewSearchResultEntry("cn=interactsh, " + string(baseObject))
	e.AddAttribute("mail", "interact@s.h", "interact@s.h")
	e.AddAttribute("company", "aaa")
	e.AddAttribute("department", "bbbb")
	e.AddAttribute("l", "cccc")
	e.AddAttribute("mobile", "123456789")
	e.AddAttribute("telephoneNumber", "123456789")
	e.AddAttribute("cn", "interact")
	w.Write(e)
	res := ldap.NewSearchResultDoneResponse(ldap.LDAPResultSuccess)
	w.Write(res)

	ldapServer.handleSearchInteractions(string(baseObject), message.String(), host)
}

// maxLDAPSearchInteractions bounds the interactions one search request can
// record, since the base DN can fill a whole message (ldapMaxMessageSize)
// and every match serializes it.
const maxLDAPSearchInteractions = 16

// handleSearchInteractions records an interaction for each distinct
// (unique id, full id) pair in baseDN, up to maxLDAPSearchInteractions.
func (ldapServer *LDAPServer) handleSearchInteractions(baseDN, reqString, host string) {
	type match struct{ uniqueID, fullID string }
	seen := make(map[match]struct{})
	idLength := ldapServer.options.GetIdLength()
	for _, part := range stringsutil.SplitAny(baseDN, "=,") {
		partChunks := strings.Split(part, ".")
		for i, partChunk := range partChunks {
			// fullID is the same for every window of partChunk, so join once.
			fullID := ""
			chunkSeen := make(map[string]struct{})
			for start := 0; start+idLength <= len(partChunk); start++ {
				scanChunk := partChunk[start : start+idLength]
				if !ldapServer.options.isCorrelationID(scanChunk) {
					continue
				}
				// Skip repeated windows within this chunk before hashing the full key.
				if _, ok := chunkSeen[scanChunk]; ok {
					continue
				}
				chunkSeen[scanChunk] = struct{}{}
				if fullID == "" {
					fullID = strings.Join(partChunks[:i+1], ".")
				}
				m := match{uniqueID: scanChunk, fullID: fullID}
				if _, ok := seen[m]; ok {
					continue
				}
				if len(seen) == maxLDAPSearchInteractions {
					gologger.Debug().Msgf("LDAP search from %s has more than %d correlation ids, ignoring the rest\n", host, maxLDAPSearchInteractions)
					return
				}
				seen[m] = struct{}{}
				ldapServer.handleInteraction(m.uniqueID, m.fullID, reqString, host)
			}
		}
	}
}

func (ldapServer *LDAPServer) handleInteraction(uniqueID, fullID, reqString, host string) {
	if uniqueID != "" {
		correlationID := uniqueID[:ldapServer.options.CorrelationIdLength]
		interaction := &Interaction{
			Protocol:      "ldap",
			UniqueID:      uniqueID,
			FullId:        fullID,
			RawRequest:    reqString,
			RemoteAddress: host,
			Timestamp:     time.Now(),
		}
		data, err := json.Marshal(interaction)
		if err != nil {
			gologger.Warning().Msgf("Could not encode ldap interaction: %s\n", err)
		} else {
			gologger.Debug().Msgf("LDAP Interaction: \n%s\n", string(data))
			if err := ldapServer.options.Storage.AddInteraction(correlationID, data); err != nil {
				gologger.Warning().Msgf("Could not store ldap interaction: %s\n", err)
			}
		}

	}

	// still not the full interaction without correlation if requested
	if ldapServer.WithLogger {
		ldapServer.logInteraction(Interaction{
			RemoteAddress: host,
			RawRequest:    reqString,
		})
	}
}

// handleAbandon is a handler for abandon requests
func (ldapServer *LDAPServer) handleAbandon(w ldap.ResponseWriter, m *ldap.Message) {
	atomic.AddUint64(&ldapServer.options.Stats.Ldap, 1)

	r := m.GetAbandonRequest()
	var message strings.Builder
	message.WriteString("Type=Abandon\n")

	if requestToAbandon, ok := m.Client.GetMessageByID(int(r)); ok {
		requestToAbandon.Abandon()
	}

	if ldapServer.WithLogger {
		ldapServer.logInteraction(Interaction{
			RemoteAddress: m.Client.Addr().String(),
			RawRequest:    message.String(),
		})
	}
}

// handleNotFound is a handler for not matched routes requests
func (ldapServer *LDAPServer) handleNotFound(w ldap.ResponseWriter, m *ldap.Message) {
	atomic.AddUint64(&ldapServer.options.Stats.Ldap, 1)

	var message strings.Builder
	_, _ = fmt.Fprintf(&message, "Type=%s\n", m.String())

	switch m.ProtocolOpType() {
	case ldap.ApplicationBindRequest:
		res := ldap.NewBindResponse(ldap.LDAPResultSuccess)
		res.SetDiagnosticMessage("Default binding behavior set to return Success")
		w.Write(res)
	default:
		res := ldap.NewResponse(ldap.LDAPResultUnwillingToPerform)
		res.SetDiagnosticMessage("Operation not implemented by server")
		w.Write(res)
	}

	if ldapServer.WithLogger {
		ldapServer.logInteraction(Interaction{
			RemoteAddress: m.Client.Addr().String(),
			RawRequest:    message.String(),
		})
	}
}

// handleCompare is a handler for compare requests
func (ldapServer *LDAPServer) handleCompare(w ldap.ResponseWriter, m *ldap.Message) {
	atomic.AddUint64(&ldapServer.options.Stats.Ldap, 1)

	r := m.GetCompareRequest()
	var message strings.Builder
	message.WriteString("Type=Compare\n")
	_, _ = fmt.Fprintf(&message, "Attribute name to compare=%s\n", r.Ava().AttributeDesc())
	_, _ = fmt.Fprintf(&message, "Attribute value expected=%s\n", r.Ava().AssertionValue())

	res := ldap.NewCompareResponse(ldap.LDAPResultCompareTrue)
	w.Write(res)

	if ldapServer.WithLogger {
		ldapServer.logInteraction(Interaction{
			RemoteAddress: m.Client.Addr().String(),
			RawRequest:    message.String(),
		})
	}
}

// handleCompare is a handler for compare requests
func (ldapServer *LDAPServer) handleAdd(w ldap.ResponseWriter, m *ldap.Message) {
	atomic.AddUint64(&ldapServer.options.Stats.Ldap, 1)

	r := m.GetAddRequest()
	var message strings.Builder
	message.WriteString("Type=Add\n")
	_, _ = fmt.Fprintf(&message, "Entity=%s\n", r.Entry())
	for _, attribute := range r.Attributes() {
		for _, attributeValue := range attribute.Vals() {
			_, _ = fmt.Fprintf(&message, "Attribute Name=%s Attribute Value=%s\n", attribute.Type_(), attributeValue)
		}
	}

	res := ldap.NewAddResponse(ldap.LDAPResultSuccess)
	w.Write(res)

	if ldapServer.WithLogger {
		ldapServer.logInteraction(Interaction{
			RemoteAddress: m.Client.Addr().String(),
			RawRequest:    message.String(),
		})
	}
}

// handleDelete is a handler for delete requests
func (ldapServer *LDAPServer) handleDelete(w ldap.ResponseWriter, m *ldap.Message) {
	atomic.AddUint64(&ldapServer.options.Stats.Ldap, 1)

	r := m.GetDeleteRequest()
	var message strings.Builder
	message.WriteString("Type=Delete\n")
	_, _ = fmt.Fprintf(&message, "Entity=%s\n", r)

	res := ldap.NewDeleteResponse(ldap.LDAPResultSuccess)
	w.Write(res)

	if ldapServer.WithLogger {
		ldapServer.logInteraction(Interaction{
			RemoteAddress: m.Client.Addr().String(),
			RawRequest:    message.String(),
		})
	}
}

// handleModify is a handler for delete requests
func (ldapServer *LDAPServer) handleModify(w ldap.ResponseWriter, m *ldap.Message) {
	atomic.AddUint64(&ldapServer.options.Stats.Ldap, 1)

	r := m.GetModifyRequest()
	var message strings.Builder
	message.WriteString("Type=Modify\n")
	_, _ = fmt.Fprintf(&message, "Entity=%s\n", r.Object())

	for _, change := range r.Changes() {
		modification := change.Modification()
		var operationString string
		switch change.Operation() {
		case ldap.ModifyRequestChangeOperationAdd:
			operationString = "Add"
		case ldap.ModifyRequestChangeOperationDelete:
			operationString = "Delete"
		case ldap.ModifyRequestChangeOperationReplace:
			operationString = "Replace"
		}

		var vals []string
		for _, attributeValue := range modification.Vals() {
			vals = append(vals, fmt.Sprint(attributeValue))
		}
		_, _ = fmt.Fprintf(&message, "Operation=%s Attribute=%s Values=[%s]\n", operationString, modification.Type_(), strings.Join(vals, " - "))
	}

	res := ldap.NewModifyResponse(ldap.LDAPResultSuccess)
	w.Write(res)

	if ldapServer.WithLogger {
		ldapServer.logInteraction(Interaction{
			RemoteAddress: m.Client.Addr().String(),
			RawRequest:    message.String(),
		})
	}
}

// handleStartTLS is a handler for startTLS requests
func (ldapServer *LDAPServer) handleStartTLS(w ldap.ResponseWriter, m *ldap.Message) {
	atomic.AddUint64(&ldapServer.options.Stats.Ldap, 1)

	var message strings.Builder
	message.WriteString("Type=StartTLS\n")

	tlsconfig, _ := ldapServer.getTLSconfig()
	tlsConn := tls.Server(m.Client.GetConn(), tlsconfig)
	res := ldap.NewExtendedResponse(ldap.LDAPResultSuccess)
	res.SetResponseName(ldap.NoticeOfStartTLS)
	w.Write(res)

	if err := tlsConn.Handshake(); err != nil {
		_, _ = fmt.Fprintf(&message, "Result=StartTLS Handshake error %s\n", err.Error())
		res.SetDiagnosticMessage(fmt.Sprintf("StartTLS Handshake error : \"%s\"", err.Error()))
		res.SetResultCode(ldap.LDAPResultOperationsError)
		w.Write(res)
		return
	}
	m.Client.SetConn(tlsConn)
	message.WriteString("Result=StartTLS OK\n")

	if ldapServer.WithLogger {
		ldapServer.logInteraction(Interaction{
			RemoteAddress: m.Client.Addr().String(),
			RawRequest:    message.String(),
		})
	}
}

// handleWhoAmI is a handler for whoami requests
func (ldapServer *LDAPServer) handleWhoAmI(w ldap.ResponseWriter, m *ldap.Message) {
	atomic.AddUint64(&ldapServer.options.Stats.Ldap, 1)

	var message strings.Builder
	message.WriteString("Type=WhoAmI\n")

	res := ldap.NewExtendedResponse(ldap.LDAPResultSuccess)
	w.Write(res)

	if ldapServer.WithLogger {
		ldapServer.logInteraction(Interaction{
			RemoteAddress: m.Client.Addr().String(),
			RawRequest:    message.String(),
		})
	}
}

// handleExtended is a handler for generic extended requests
func (ldapServer *LDAPServer) handleExtended(w ldap.ResponseWriter, m *ldap.Message) {
	atomic.AddUint64(&ldapServer.options.Stats.Ldap, 1)

	r := m.GetExtendedRequest()

	var message strings.Builder
	message.WriteString("Type=Extended\n")
	_, _ = fmt.Fprintf(&message, "Name=%s\n", r.RequestName())
	_, _ = fmt.Fprintf(&message, "Value=%s\n", r.RequestValue())

	res := ldap.NewExtendedResponse(ldap.LDAPResultSuccess)
	w.Write(res)

	if ldapServer.WithLogger {
		ldapServer.logInteraction(Interaction{
			RemoteAddress: m.Client.Addr().String(),
			RawRequest:    message.String(),
		})
	}
}

// handleLog formats and records an LDAP interaction when request logging is enabled.
func (ldapServer *LDAPServer) handleLog(host string, f string, v ...interface{}) {
	// just discard logs if logger is disabled
	if !ldapServer.WithLogger {
		return
	}

	var data strings.Builder
	if f != "" {
		_, _ = fmt.Fprintf(&data, f, v...)
	} else {
		for _, vv := range v {
			fmt.Fprint(&data, vv)
		}
	}

	// Correlation id doesn't apply here, we skip encryption
	ldapServer.logInteraction(Interaction{RawRequest: data.String(), RemoteAddress: host})
}

func (ldapServer *LDAPServer) logInteraction(interaction Interaction) {
	// Correlation id doesn't apply here, we skip encryption
	interaction.Protocol = "ldap"
	interaction.Timestamp = time.Now()
	data, err := json.Marshal(interaction)
	if err != nil {
		gologger.Warning().Msgf("Could not encode ldap interaction: %s\n", err)
	} else {
		gologger.Debug().Msgf("LDAP Interaction: \n%s\n", string(data))
		if err := ldapServer.options.Storage.AddInteractionWithId(ldapServer.options.Token, data); err != nil {
			gologger.Warning().Msgf("Could not store ldap interaction: %s\n", err)
		}
	}
}

func (ldapServer *LDAPServer) Close() error {
	ldapServer.mu.Lock()
	ldapServer.closed = true
	ln := ldapServer.listener
	ldapServer.listener = nil
	ldapServer.mu.Unlock()
	if ln != nil {
		return ln.Close()
	}
	return nil
}

// localhostCert is a PEM-encoded TLS cert with SAN DNS names
// "127.0.0.1" and "[::1]", expiring at the last second of 2049 (the end
// of ASN.1 time).
var localhostCert = []byte(`-----BEGIN CERTIFICATE-----
MIIBOTCB5qADAgECAgEAMAsGCSqGSIb3DQEBBTAAMB4XDTcwMDEwMTAwMDAwMFoX
DTQ5MTIzMTIzNTk1OVowADBaMAsGCSqGSIb3DQEBAQNLADBIAkEAsuA5mAFMj6Q7
qoBzcvKzIq4kzuT5epSp2AkcQfyBHm7K13Ws7u+0b5Vb9gqTf5cAiIKcrtrXVqkL
8i1UQF6AzwIDAQABo08wTTAOBgNVHQ8BAf8EBAMCACQwDQYDVR0OBAYEBAECAwQw
DwYDVR0jBAgwBoAEAQIDBDAbBgNVHREEFDASggkxMjcuMC4wLjGCBVs6OjFdMAsG
CSqGSIb3DQEBBQNBAJH30zjLWRztrWpOCgJL8RQWLaKzhK79pVhAx6q/3NrF16C7
+l1BRZstTwIGdoGId8BRpErK1TXkniFb95ZMynM=
-----END CERTIFICATE-----
`)

// localhostKey is the private key for localhostCert.
var localhostKey = []byte(`-----BEGIN RSA PRIVATE KEY-----
MIIBPQIBAAJBALLgOZgBTI+kO6qAc3LysyKuJM7k+XqUqdgJHEH8gR5uytd1rO7v
tG+VW/YKk3+XAIiCnK7a11apC/ItVEBegM8CAwEAAQJBAI5sxq7naeR9ahyqRkJi
SIv2iMxLuPEHaezf5CYOPWjSjBPyVhyRevkhtqEjF/WkgL7C2nWpYHsUcBDBQVF0
3KECIQDtEGB2ulnkZAahl3WuJziXGLB+p8Wgx7wzSM6bHu1c6QIhAMEp++CaS+SJ
/TrU0zwY/fW4SvQeb49BPZUF3oqR8Xz3AiEA1rAJHBzBgdOQKdE3ksMUPcnvNJSN
poCcELmz2clVXtkCIQCLytuLV38XHToTipR4yMl6O+6arzAjZ56uq7m7ZRV0TwIh
AM65XAOw8Dsg9Kq78aYXiOEDc5DL0sbFUu/SlmRcCg93
-----END RSA PRIVATE KEY-----
`)

// getTLSconfig returns a tls configuration used to build a TLSlistener for TLS or StartTLS
func (ldapServer *LDAPServer) getTLSconfig() (*tls.Config, error) {
	if ldapServer.tlsConfig == nil {
		cert, err := tls.X509KeyPair(localhostCert, localhostKey)
		if err != nil {
			return &tls.Config{InsecureSkipVerify: true}, err
		}
		// SSL3.0 support is fine as we might be interacting with jurassic java
		return &tls.Config{
			MinVersion:   tls.VersionSSL30, //nolint
			MaxVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{cert},
			ServerName:   "127.0.0.1",
		}, nil
	}

	return ldapServer.tlsConfig, nil
}
