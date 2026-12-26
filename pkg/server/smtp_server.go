package server

import (
	"crypto/tls"
	"net"
	"strings"
	"time"

	"github.com/emersion/go-smtp"
	"github.com/projectdiscovery/gologger"
)

// SMTPServer is a smtp server instance that listens both
// TLS and Non-TLS based servers.
type SMTPServer struct {
	options           *Options
	backend           *interactshBackend
	smtpServer        *smtp.Server
	smtpsServer       *smtp.Server
	smtpAutoTLSServer *smtp.Server
}

const (
	// smtpMaxRecipients limits RCPT commands per message.
	smtpMaxRecipients = 50
	// smtpTimeout limits how long a read or a write may block.
	smtpTimeout = 5 * time.Minute
)

// NewSMTPServer returns a new TLS & Non-TLS SMTP server.
func NewSMTPServer(options *Options) (*SMTPServer, error) {
	server := &SMTPServer{options: options}
	server.backend = &interactshBackend{srv: server}

	newEmersionServer := func(addr string, tlsConfig *tls.Config) *smtp.Server {
		s := smtp.NewServer(server.backend)
		s.Addr = addr
		s.Domain = options.Domains[0]
		s.AllowInsecureAuth = true
		s.TLSConfig = tlsConfig
		// MaxMessageBytes is not set: go-smtp would reject a message whose
		// MAIL SIZE is too large before RCPT, and the interaction would be
		// lost. Data truncates the message instead.
		s.MaxRecipients = smtpMaxRecipients
		s.ReadTimeout = smtpTimeout
		s.WriteTimeout = smtpTimeout
		return s
	}

	server.smtpServer = newEmersionServer(formatAddress(options.ListenIP, options.SmtpPort), nil)
	server.smtpsServer = newEmersionServer(formatAddress(options.ListenIP, options.SmtpsPort), nil)
	server.smtpAutoTLSServer = newEmersionServer(formatAddress(options.ListenIP, options.SmtpAutoTLSPort), nil)
	return server, nil
}

// ListenAndServe listens on smtp and/or smtps ports for the server.
func (h *SMTPServer) ListenAndServe(tlsConfig *tls.Config, smtpAlive, smtpsAlive chan bool) {
	if tlsConfig != nil {
		go func() {
			smtpsAlive <- true
			if err := h.listenAndServe(h.smtpAutoTLSServer, tlsConfig); err != nil {
				gologger.Error().Msgf("Could not serve smtp with tls on port %d: %s\n", h.options.SmtpAutoTLSPort, err)
				smtpsAlive <- false
			}
		}()
	}

	smtpAlive <- true
	go func() {
		if err := h.listenAndServe(h.smtpServer, nil); err != nil {
			smtpAlive <- false
			gologger.Error().Msgf("Could not serve smtp on port %d: %s\n", h.options.SmtpPort, err)
		}
	}()
	if err := h.listenAndServe(h.smtpsServer, nil); err != nil {
		gologger.Error().Msgf("Could not serve smtp on port %d: %s\n", h.options.SmtpsPort, err)
		smtpsAlive <- false
	}
}

// listenAndServe terminates TLS itself rather than through go-smtp, so the
// transcript sees plaintext. TLSConfig stays unset on that server: go-smtp
// would offer STARTTLS, since the wrapped connection is not a *tls.Conn.
func (h *SMTPServer) listenAndServe(s *smtp.Server, tlsConfig *tls.Config) error {
	l, err := net.Listen("tcp", s.Addr)
	if err != nil {
		return err
	}
	if tlsConfig != nil {
		l = tls.NewListener(l, tlsConfig)
	}
	return h.serve(s, l)
}

func (h *SMTPServer) serve(s *smtp.Server, l net.Listener) error {
	return s.Serve(transcriptListener{l})
}

// defaultHandler is kept for unit tests that exercise storage without
// standing up a TCP listener.
func (h *SMTPServer) defaultHandler(remoteAddr net.Addr, from string, to []string, data []byte) error {
	return h.deliverSMTP(remoteAddr, from, to, data, "")
}

// storeSMTPRecipients persists SMTP interactions for correlation ids found
// in the recipient addresses.
func (h *SMTPServer) storeSMTPRecipients(remoteAddr net.Addr, from, rawRequest, transcript string, recipients []string) {
	host, _, _ := net.SplitHostPort(remoteAddr.String())

	// A message is stored once per bucket, however many RCPT lines name it:
	// one body with N recipients must not be kept N times.
	if h.options.RootTLD {
		storedDomains := make(map[string]struct{})
		for _, addr := range recipients {
			for _, domain := range h.options.Domains {
				at := strings.LastIndex(addr, "@")
				if at < 0 || !hostWithinDomain(addr[at+1:], domain) {
					continue
				}
				if _, ok := storedDomains[domain]; ok {
					continue
				}
				storedDomains[domain] = struct{}{}
				address := addr[at:]
				h.options.storeRootTLDInteraction(&Interaction{
					Protocol:       "smtp",
					UniqueID:       address,
					FullId:         address,
					RawRequest:     rawRequest,
					SMTPTranscript: transcript,
					SMTPFrom:       from,
					RemoteAddress:  host,
					Timestamp:      time.Now(),
				}, domain)
			}
		}
	}

	// Each matched correlation id is stored independently; previously the loop
	// captured a single uniqueID/fullID and stored it once after the loop, so
	// later false-positive labels could overwrite the legitimate match and
	// the interaction would be persisted under an unregistered id (issue #1362).
	// A repeated unique id is skipped, and so is a label whose correlation id
	// is not registered, before anything is encoded; at most
	// maxRequestInteractions are stored. Other unique ids of a correlation id
	// that already has the message are kept without the raw message.
	matches := newRequestInteractions()
	storedCorrelationIDs := make(map[string]struct{})
	for _, addr := range recipients {
		if len(addr) <= h.options.GetIdLength() || !strings.Contains(addr, "@") {
			continue
		}
		parts := strings.Split(addr[strings.LastIndex(addr, "@")+1:], ".")
		for i, part := range parts {
			normalizedPart := strings.ToLower(part)
			if !h.options.isCorrelationID(normalizedPart) || !matches.accept(h.options, normalizedPart, true) {
				continue
			}
			correlationID := normalizedPart[:h.options.CorrelationIdLength]
			raw, commands := rawRequest, transcript
			if _, ok := storedCorrelationIDs[correlationID]; ok {
				raw, commands = "", ""
			}
			storedCorrelationIDs[correlationID] = struct{}{}
			fullID := part
			if i+1 <= len(parts) {
				fullID = strings.Join(parts[:i+1], ".")
			}
			h.options.storeInteraction(&Interaction{
				Protocol:       "smtp",
				UniqueID:       normalizedPart,
				FullId:         fullID,
				RawRequest:     raw,
				SMTPTranscript: commands,
				SMTPFrom:       from,
				RemoteAddress:  host,
				Timestamp:      time.Now(),
			}, correlationID)
		}
	}
}
