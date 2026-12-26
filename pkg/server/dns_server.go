package server

import (
	"context"
	"fmt"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
	"github.com/pkg/errors"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/interactsh/pkg/server/acme"
	stringsutil "github.com/projectdiscovery/utils/strings"
	"golang.org/x/net/netutil"
	"gopkg.in/yaml.v3"
)

const (
	// dnsTCPWriteTimeout bounds each write of a reply over TCP.
	dnsTCPWriteTimeout = 2 * time.Second
	// dnsTCPMaxConns caps concurrent DNS over TCP connections; further
	// clients wait in the accept queue until one closes. It stays a constant,
	// not a flag: each slot is bounded by miekg's idle timeout and 128 queries
	// per connection, so a flag can follow if operators need one.
	dnsTCPMaxConns = 1024
)

// DNSServer is a DNS server instance that listens on port 53.
type DNSServer struct {
	options       *Options
	mxDomains     map[string]string
	nsDomains     map[string][]string
	ipAddresses   []net.IP
	timeToLive    uint32
	server        *dns.Server
	customRecords *customDNSRecords
	TxtRecord     string // used for ACME verification
	maxTCPConns   int
}

// NewDNSServer returns a new DNS server.
func NewDNSServer(network string, options *Options) *DNSServer {
	mxDomains := make(map[string]string)
	nsDomains := make(map[string][]string)

	for _, domain := range options.Domains {
		dotdomain := dns.Fqdn(domain)

		mxDomain := fmt.Sprintf("mail.%s", dotdomain)
		mxDomains[dotdomain] = mxDomain

		ns1Domain := fmt.Sprintf("ns1.%s", dotdomain)
		ns2Domain := fmt.Sprintf("ns2.%s", dotdomain)
		nsDomains[dotdomain] = []string{ns1Domain, ns2Domain}
	}

	server := &DNSServer{
		options:       options,
		ipAddresses:   options.IPAddresses,
		mxDomains:     mxDomains,
		nsDomains:     nsDomains,
		timeToLive:    3600,
		customRecords: newCustomDNSRecordsServer(options.CustomRecords, options.Domains),
		maxTCPConns:   dnsTCPMaxConns,
	}
	server.server = &dns.Server{
		Addr:         formatAddress(options.ListenIP, options.DnsPort),
		Net:          network,
		Handler:      server,
		WriteTimeout: dnsTCPWriteTimeout,
	}
	return server
}

// ListenAndServe listens on dns ports for the server.
func (h *DNSServer) ListenAndServe(dnsAlive chan bool) {
	// Signal readiness only once the socket is bound. Sending before
	// ListenAndServe races the first query on a loaded machine, which then
	// reads ICMP port-unreachable as "connection refused".
	h.server.NotifyStartedFunc = func() { dnsAlive <- true }
	if err := h.listenAndServe(); err != nil {
		gologger.Error().Msgf("Could not listen for %s DNS on %s (%s)\n", strings.ToUpper(h.server.Net), h.server.Addr, err)
		dnsAlive <- false
	}
}

func (h *DNSServer) listenAndServe() error {
	if h.server.Net != "tcp" {
		return h.server.ListenAndServe()
	}
	listener, err := net.Listen(h.server.Net, h.server.Addr)
	if err != nil {
		return err
	}
	return h.serveTCP(listener)
}

// serveTCP serves DNS over TCP on listener with a cap on concurrent
// connections and a deadline on every write. miekg/dns documents
// Server.WriteTimeout but never applies it (miekg/dns#1559): a client that
// stops reading would block the connection's goroutine in Write forever,
// and its read and idle timeouts would never run.
func (h *DNSServer) serveTCP(listener net.Listener) error {
	h.server.Listener = &writeDeadlineListener{
		Listener: netutil.LimitListener(listener, h.maxTCPConns),
		timeout:  h.server.WriteTimeout,
	}
	return h.server.ActivateAndServe()
}

// writeDeadlineListener wraps accepted connections in writeDeadlineConn.
type writeDeadlineListener struct {
	net.Listener
	timeout time.Duration
}

func (l *writeDeadlineListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &writeDeadlineConn{Conn: conn, timeout: l.timeout}, nil
}

// writeDeadlineConn sets a write deadline before every write and closes
// the connection when a write fails, since the reply stream is then broken.
type writeDeadlineConn struct {
	net.Conn
	timeout time.Duration
}

func (c *writeDeadlineConn) Write(b []byte) (int, error) {
	if err := c.SetWriteDeadline(time.Now().Add(c.timeout)); err != nil {
		return 0, err
	}
	n, err := c.Conn.Write(b)
	if err != nil {
		_ = c.Close()
	}
	return n, err
}

// ServeDNS is the default handler for DNS queries.
func (h *DNSServer) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	if h.options.Stats != nil {
		atomic.AddUint64(&h.options.Stats.Dns, 1)
	}

	m := new(dns.Msg)
	m.SetReply(r)
	m.Authoritative = true

	// bail early for no queries.
	if len(r.Question) == 0 {
		return
	}

	// Refuse the whole message when any name is outside the configured zones.
	// An ACME prefix does not bypass this: challenges for this server are in zone.
	if len(h.options.Domains) > 0 {
		for _, question := range r.Question {
			if !h.isConfiguredDomain(question.Name) {
				m.Rcode = dns.RcodeRefused
				if err := w.WriteMsg(m); err != nil {
					gologger.Warning().Msgf("Could not write DNS response: \n%s\n %s\n", m.String(), err)
				}
				return
			}
		}
	}

	isDNSChallenge := false
	for _, question := range r.Question {
		domain := question.Name

		// Handle DNS server cases for ACME server
		if strings.HasPrefix(strings.ToLower(domain), acme.DNSChallengeString) {
			isDNSChallenge = true
			gologger.Debug().Msgf("Got acme dns request: \n%s\n", r.String())

			switch question.Qtype {
			case dns.TypeSOA:
				h.handleSOA(domain, m)
			case dns.TypeTXT:
				// No stored challenge is an empty answer, not a reason to drop the
				// reply: returning here left the resolver waiting for a timeout.
				if err := h.handleACMETXTChallenge(domain, m); err != nil {
					gologger.Debug().Msgf("handleACMETXTChallenge for zone %s: %s\n", domain, err)
				}
			case dns.TypeNS:
				h.handleNS(domain, m)
			case dns.TypeA, dns.TypeAAAA:
				h.handleACNAMEANY(domain, question.Qtype, m)
			}

			gologger.Debug().Msgf("Got acme dns response: \n%s\n", m.String())
		} else {
			switch question.Qtype {
			case dns.TypeA, dns.TypeAAAA, dns.TypeCNAME, dns.TypeANY:
				h.handleACNAMEANY(domain, question.Qtype, m)
			case dns.TypeMX:
				h.handleMX(domain, m)
			case dns.TypeNS:
				h.handleNS(domain, m)
			case dns.TypeSOA:
				h.handleSOA(domain, m)
			case dns.TypeTXT:
				h.handleTXT(domain, m)
			default:
				h.appendNoDataSOA(h.zoneApex(domain), m)
			}
		}
	}
	if !isDNSChallenge {
		// Write interaction for first question and dns request
		h.handleInteraction(r.Question[0].Name, w, r, m)
	}

	if err := w.WriteMsg(m); err != nil {
		gologger.Warning().Msgf("Could not write DNS response: \n%s\n %s\n", m.String(), err)
	}
}

// isConfiguredDomain reports whether domain is exactly a configured domain or one of its subdomains.
func (h *DNSServer) isConfiguredDomain(domain string) bool {
	return h.matchingDomain(domain) != ""
}

// matchingDomain returns the configured domain that contains domain, using a label boundary.
func (h *DNSServer) matchingDomain(domain string) string {
	domain = dns.Fqdn(domain)
	for _, configuredDomain := range h.options.Domains {
		configuredDotDomain := dns.Fqdn(configuredDomain)
		if strings.EqualFold(domain, configuredDotDomain) || stringsutil.HasSuffixI(domain, "."+configuredDotDomain) {
			return configuredDomain
		}
	}
	return ""
}

// handleACMETXTChallenge handles solving of ACME TXT challenge with the given provider
func (h *DNSServer) handleACMETXTChallenge(zone string, m *dns.Msg) error {
	records, err := h.options.ACMEStore.GetRecords(context.Background(), strings.ToLower(zone))
	if err != nil {
		return err
	}

	rrs := []dns.RR{}
	for _, record := range records {
		rr := record.RR()
		txtHdr := dns.RR_Header{Name: zone, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: uint32(rr.TTL.Seconds())}
		rrs = append(rrs, &dns.TXT{Hdr: txtHdr, Txt: []string{rr.Data}})
	}
	m.Answer = append(m.Answer, rrs...)
	return nil
}

// handleACNAMEANY handles A, CNAME or ANY queries for DNS server
func (h *DNSServer) handleACNAMEANY(zone string, qtype uint16, m *dns.Msg) {
	// Check for custom records
	customRecords := h.customRecords.checkCustomResponse(zone, qtype)
	if len(customRecords) > 0 {
		for _, record := range customRecords {
			if err := h.addCustomRecordToMessage(record, zone, m); err != nil {
				gologger.Warning().Msgf("Could not add custom %s record for %s: %s", record.Type, zone, err)
			}
		}
		return
	}

	// No custom records, use default IP
	h.resultFunction(zone, qtype, m)
}

func (h *DNSServer) resultFunction(zone string, qtype uint16, m *dns.Msg) {
	var answered bool
	for _, ipAddress := range uniqueIPs(h.ipAddresses) {
		if matchesQtype(ipAddress, qtype) && h.appendAnswerRecord(zone, ipAddress, m) {
			answered = true
		}
	}

	apex := h.zoneApex(zone)
	if !answered {
		h.appendNoDataSOA(apex, m)
		return
	}

	nsHeader := dns.RR_Header{Name: apex, Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: h.timeToLive}
	for _, nsDomain := range h.nsDomains[apex] {
		m.Ns = append(m.Ns, &dns.NS{Hdr: nsHeader, Ns: nsDomain})
		h.appendGlueRecords(nsDomain, m)
	}
}

// appendNoDataSOA adds the apex SOA to the authority section of an empty
// answer (NODATA): without it, clients that query us directly treat the empty
// answer as invalid and retry instead of caching it negatively (#1484).
func (h *DNSServer) appendNoDataSOA(apex string, m *dns.Msg) {
	m.Ns = append(m.Ns, &dns.SOA{
		Hdr: dns.RR_Header{Name: apex, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: h.timeToLive},
		Ns:  h.nsDomains[apex][0], Mbox: acme.CertificateAuthority, Serial: 1, Expire: 60, Minttl: 60,
	})
}

// matchesQtype reports whether ip belongs in the answer to a qtype question.
func matchesQtype(ip net.IP, qtype uint16) bool {
	switch qtype {
	case dns.TypeA:
		return ip.To4() != nil
	case dns.TypeAAAA:
		return ip.To4() == nil
	case dns.TypeANY:
		return true
	}
	return false
}

// zoneApex returns the most specific configured domain containing name,
// falling back to the first one for names outside every configured domain.
func (h *DNSServer) zoneApex(name string) string {
	apex := dns.Fqdn(h.options.Domains[0])
	var matched bool
	for _, domain := range h.options.Domains {
		dotDomain := dns.Fqdn(domain)
		if dns.IsSubDomain(dotDomain, name) && (!matched || len(dotDomain) > len(apex)) {
			apex, matched = dotDomain, true
		}
	}
	return apex
}

func (h *DNSServer) handleMX(zone string, m *dns.Msg) {
	// Check for custom MX records first
	customRecords := h.customRecords.checkCustomResponse(zone, dns.TypeMX)
	if len(customRecords) > 0 {
		for _, record := range customRecords {
			if err := h.addCustomRecordToMessage(record, zone, m); err != nil {
				gologger.Warning().Msgf("Could not add custom %s record for %s: %s", record.Type, zone, err)
			}
		}
		return
	}

	// Fall back to default MX records
	nsHdr := dns.RR_Header{Name: zone, Rrtype: dns.TypeMX, Class: dns.ClassINET, Ttl: h.timeToLive}
	m.Answer = append(m.Answer, &dns.MX{Hdr: nsHdr, Mx: h.mxDomains[h.zoneApex(zone)], Preference: 1})
}

func (h *DNSServer) handleNS(zone string, m *dns.Msg) {
	// Check for custom NS records first
	customRecords := h.customRecords.checkCustomResponse(zone, dns.TypeNS)
	if len(customRecords) > 0 {
		for _, record := range customRecords {
			if err := h.addCustomRecordToMessage(record, zone, m); err != nil {
				gologger.Warning().Msgf("Could not add custom %s record for %s: %s", record.Type, zone, err)
			}
		}
		return
	}

	// Fall back to default NS records
	nsHeader := dns.RR_Header{Name: zone, Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: h.timeToLive}
	for _, nsDomain := range h.nsDomains[h.zoneApex(zone)] {
		m.Answer = append(m.Answer, &dns.NS{Hdr: nsHeader, Ns: nsDomain})
	}
}

func (h *DNSServer) handleSOA(zone string, m *dns.Msg) {
	nsHdr := dns.RR_Header{Name: zone, Rrtype: dns.TypeSOA, Class: dns.ClassINET}
	m.Answer = append(m.Answer, &dns.SOA{Hdr: nsHdr, Ns: h.nsDomains[h.zoneApex(zone)][0], Mbox: acme.CertificateAuthority, Serial: 1, Expire: 60, Minttl: 60})
}

func (h *DNSServer) handleTXT(zone string, m *dns.Msg) {
	// Check for custom TXT records first
	customRecords := h.customRecords.checkCustomResponse(zone, dns.TypeTXT)
	if len(customRecords) > 0 {
		for _, record := range customRecords {
			if err := h.addCustomRecordToMessage(record, zone, m); err != nil {
				gologger.Warning().Msgf("Could not add custom %s record for %s: %s", record.Type, zone, err)
			}
		}
		return
	}

	// Fall back to default TXT record
	m.Answer = append(m.Answer, &dns.TXT{Hdr: dns.RR_Header{Name: zone, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 0}, Txt: []string{h.TxtRecord}})
}

// handleInteraction handles an interaction for the DNS server
func (h *DNSServer) handleInteraction(domain string, w dns.ResponseWriter, r *dns.Msg, m *dns.Msg) {
	requestMsg := r.String()
	responseMsg := m.String()
	qType := dns.Type(r.Question[0].Qtype).String()

	gologger.Debug().Msgf("New DNS request: %s\n", requestMsg)

	foundDomain := h.matchingDomain(domain)

	host, _, _ := net.SplitHostPort(w.RemoteAddr().String())

	if h.options.RootTLD && foundDomain != "" {
		interaction := &Interaction{
			Protocol:      "dns",
			UniqueID:      domain,
			FullId:        domain,
			QType:         qType,
			RawRequest:    requestMsg,
			RawResponse:   responseMsg,
			RemoteAddress: host,
			Timestamp:     time.Now(),
		}
		if h.options.OnResult != nil {
			h.options.OnResult(interaction)
		}
		h.options.storeRootTLDInteraction(interaction, foundDomain)
	}

	if foundDomain == "" {
		return
	}

	storeMatch := func(uniqueID, fullID string) {
		h.options.storeInteraction(&Interaction{
			Protocol:      "dns",
			UniqueID:      uniqueID,
			FullId:        fullID,
			QType:         qType,
			RawRequest:    requestMsg,
			RawResponse:   responseMsg,
			RemoteAddress: host,
			Timestamp:     time.Now(),
		}, uniqueID[:h.options.CorrelationIdLength])
	}

	matches := newRequestInteractions()
	if h.options.ScanEverywhere {
		chunks := stringsutil.SplitAny(requestMsg, ".\n\t\"'")
		for _, chunk := range chunks {
			for part, wholeToken := range matches.windows(chunk, h.options.GetIdLength()) {
				normalizedPart := strings.ToLower(part)
				if h.options.isCorrelationID(normalizedPart) && matches.accept(h.options, normalizedPart, wholeToken) {
					storeMatch(normalizedPart, part)
				}
			}
		}
		return
	}

	parts := strings.Split(domain, ".")
	for i, part := range parts {
		for partChunk, wholeToken := range matches.windows(part, h.options.GetIdLength()) {
			normalizedPartChunk := strings.ToLower(partChunk)
			if !h.options.isCorrelationID(normalizedPartChunk) || !matches.accept(h.options, normalizedPartChunk, wholeToken) {
				continue
			}
			fullID := part
			if i+1 <= len(parts) {
				fullID = strings.Join(parts[:i+1], ".")
			}
			storeMatch(normalizedPartChunk, fullID)
		}
	}
}

// CustomRecordConfig represents a custom DNS record configuration
type CustomRecordConfig struct {
	Type     string `yaml:"type"`
	Value    string `yaml:"value"`
	TTL      uint32 `yaml:"ttl,omitempty"`
	Priority uint16 `yaml:"priority,omitempty"` // for MX records
}

// DNSRecordsConfig represents the structured DNS records configuration (YAML format)
type DNSRecordsConfig map[string][]CustomRecordConfig

// appendAnswerRecord appends an A/AAAA record to the DNS message based on the
// provided IP address.
func (h *DNSServer) appendAnswerRecord(zone string, ip net.IP, m *dns.Msg) bool {
	if ip == nil {
		return false
	}

	if ipv4 := ip.To4(); ipv4 != nil {
		m.Answer = append(m.Answer, &dns.A{Hdr: dns.RR_Header{Name: zone, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: h.timeToLive}, A: ipv4})
		return true
	}

	if ipv6 := ip.To16(); ipv6 != nil {
		m.Answer = append(m.Answer, &dns.AAAA{Hdr: dns.RR_Header{Name: zone, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: h.timeToLive}, AAAA: ipv6})
		return true
	}

	return false
}

// appendGlueRecords appends A/AAAA glue records for the given nameserver domain.
func (h *DNSServer) appendGlueRecords(nsDomain string, m *dns.Msg) {
	for _, ip := range uniqueIPs(h.ipAddresses) {
		if ipv4 := ip.To4(); ipv4 != nil {
			m.Extra = append(m.Extra, &dns.A{Hdr: dns.RR_Header{Name: nsDomain, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: h.timeToLive}, A: ipv4})
			continue
		}

		if ipv6 := ip.To16(); ipv6 != nil {
			m.Extra = append(m.Extra, &dns.AAAA{Hdr: dns.RR_Header{Name: nsDomain, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: h.timeToLive}, AAAA: ipv6})
		}
	}
}

// uniqueIPs deduplicates a slice of [net.IP] objects and returns a new slice
// containing only unique IP addresses.
func uniqueIPs(ips []net.IP) []net.IP {
	if len(ips) == 0 {
		return nil
	}

	seen := make(map[string]struct{}, len(ips))

	var result []net.IP
	for _, ip := range ips {
		if ip == nil {
			continue
		}

		key := ip.String()
		if _, ok := seen[key]; ok {
			continue
		}

		seen[key] = struct{}{}
		result = append(result, ip)
	}

	return result
}

// customDNSRecords is a server for custom dns records
type customDNSRecords struct {
	records map[string][]CustomRecordConfig
	domains []string
}

// defaultCustomRecords is the list of default custom DNS records
var defaultCustomRecords = map[string]string{
	"aws":       "169.254.169.254",
	"alibaba":   "100.100.100.200",
	"localhost": "127.0.0.1",
	"oracle":    "192.0.0.192",
}

func newCustomDNSRecordsServer(input string, domains []string) *customDNSRecords {
	server := &customDNSRecords{
		records: make(map[string][]CustomRecordConfig),
		domains: domains,
	}
	// Add default records as A records
	for k, v := range defaultCustomRecords {
		server.records[k] = []CustomRecordConfig{
			{Type: "A", Value: v},
		}
	}
	if input != "" {
		if err := server.readRecordsFromFile(input); err != nil {
			gologger.Error().Msgf("Could not read custom DNS records: %s", err)
		}
	}
	return server
}

func (c *customDNSRecords) readRecordsFromFile(input string) error {
	// Read the entire file once
	data, err := os.ReadFile(input)
	if err != nil {
		return errors.Wrap(err, "could not read file")
	}

	// Try to parse as structured format first
	var structuredData DNSRecordsConfig
	if err := yaml.Unmarshal(data, &structuredData); err == nil && len(structuredData) > 0 {
		// Successfully parsed as structured format
		for subdomain, entries := range structuredData {
			subdomainLower := strings.ToLower(subdomain)
			for _, entry := range entries {
				if entry.Type == "" {
					return errors.New("record type is required")
				}
				if entry.Value == "" {
					return errors.New("record value is required")
				}

				// Normalize type to uppercase
				entry.Type = strings.ToUpper(entry.Type)
				c.records[subdomainLower] = append(c.records[subdomainLower], entry)
			}
		}
		return nil
	}

	// If structured format failed, try legacy format (backwards compatibility)
	var legacyData map[string]string
	if err := yaml.Unmarshal(data, &legacyData); err != nil {
		return errors.Wrap(err, "could not decode file as structured or legacy format")
	}

	// Convert legacy format to CustomRecordConfig (assume A records)
	for k, v := range legacyData {
		c.records[strings.ToLower(k)] = []CustomRecordConfig{
			{Type: "A", Value: v},
		}
	}
	return nil
}

// checkCustomResponse returns custom DNS records for the given zone and record type
func (c *customDNSRecords) checkCustomResponse(zone string, recordType uint16) []CustomRecordConfig {
	// Normalize zone (remove trailing dot if present)
	zone = strings.TrimSuffix(zone, ".")
	zoneLower := strings.ToLower(zone)

	// Try to find which base domain this zone belongs to and extract the subdomain
	var subdomain string
	for _, domain := range c.domains {
		domainLower := strings.ToLower(domain)
		// Check if zone ends with .domain or is exactly domain
		if zoneLower == domainLower {
			// It's the base domain itself, no custom subdomain
			continue
		}
		suffix := "." + domainLower
		if strings.HasSuffix(zoneLower, suffix) {
			// Extract the subdomain part (everything before .domain)
			subdomain = zoneLower[:len(zoneLower)-len(suffix)]
			break
		}
	}

	if subdomain == "" {
		return nil
	}

	configs, ok := c.records[subdomain]
	if !ok {
		return nil
	}

	// Filter by record type
	var filtered []CustomRecordConfig
	for _, config := range configs {
		// Match the requested type
		switch recordType {
		case dns.TypeA:
			if config.Type == "A" {
				filtered = append(filtered, config)
			}
		case dns.TypeAAAA:
			if config.Type == "AAAA" {
				filtered = append(filtered, config)
			}
		case dns.TypeCNAME:
			if config.Type == "CNAME" {
				filtered = append(filtered, config)
			}
		case dns.TypeMX:
			if config.Type == "MX" {
				filtered = append(filtered, config)
			}
		case dns.TypeTXT:
			if config.Type == "TXT" {
				filtered = append(filtered, config)
			}
		case dns.TypeNS:
			if config.Type == "NS" {
				filtered = append(filtered, config)
			}
		case dns.TypeANY:
			// Return all records for ANY query
			filtered = append(filtered, config)
		}
	}

	// A name with a CNAME has no other data (RFC 1034 3.6.2), so its CNAME answers every query type
	// and resolvers follow it. ACM's DNS validation, for one, looks up TXT through its CNAME.
	if len(filtered) == 0 {
		for _, config := range configs {
			if config.Type == "CNAME" {
				filtered = append(filtered, config)
			}
		}
	}

	return filtered
}

// addCustomRecordToMessage adds a custom DNS record to the DNS message
func (h *DNSServer) addCustomRecordToMessage(record CustomRecordConfig, zone string, m *dns.Msg) error {
	// Determine TTL (use custom if set, otherwise use server default)
	ttl := h.timeToLive
	if record.TTL > 0 {
		ttl = record.TTL
	}

	// Create the appropriate DNS record based on type
	switch record.Type {
	case "A":
		ip := net.ParseIP(record.Value)
		if ip == nil || ip.To4() == nil {
			return fmt.Errorf("invalid IPv4 address for A record: %s", record.Value)
		}
		m.Answer = append(m.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: zone, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl},
			A:   ip.To4(),
		})
	case "AAAA":
		ip := net.ParseIP(record.Value)
		if ip == nil {
			return fmt.Errorf("invalid IPv6 address for AAAA record: %s", record.Value)
		}
		m.Answer = append(m.Answer, &dns.AAAA{
			Hdr:  dns.RR_Header{Name: zone, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: ttl},
			AAAA: ip.To16(),
		})
	case "CNAME":
		m.Answer = append(m.Answer, &dns.CNAME{
			Hdr:    dns.RR_Header{Name: zone, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: ttl},
			Target: dns.Fqdn(record.Value),
		})
	case "MX":
		priority := record.Priority
		if priority == 0 {
			priority = 10 // default priority if not specified
		}
		m.Answer = append(m.Answer, &dns.MX{
			Hdr:        dns.RR_Header{Name: zone, Rrtype: dns.TypeMX, Class: dns.ClassINET, Ttl: ttl},
			Mx:         dns.Fqdn(record.Value),
			Preference: priority,
		})
	case "TXT":
		m.Answer = append(m.Answer, &dns.TXT{
			Hdr: dns.RR_Header{Name: zone, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: ttl},
			Txt: splitTXT(record.Value),
		})
	case "NS":
		m.Answer = append(m.Answer, &dns.NS{
			Hdr: dns.RR_Header{Name: zone, Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: ttl},
			Ns:  dns.Fqdn(record.Value),
		})
	default:
		return fmt.Errorf("unsupported record type: %s", record.Type)
	}

	return nil
}

// splitTXT splits a TXT value into character-strings that each decode to at
// most 255 wire bytes, the most one string can carry. A longer single string
// cannot be packed, which made the whole reply fail to send. Chunk boundaries
// never break an escape sequence: the packer decodes escapes per string and
// drops a trailing backslash, so splitting one across strings would corrupt
// the wire value.
func splitTXT(value string) []string {
	const maxChunk = 255
	var chunks []string
	start, decoded := 0, 0
	for i := 0; i < len(value); {
		raw, dec := 1, 1
		if value[i] == '\\' {
			rest := value[i+1:]
			switch {
			case len(rest) >= 3 && isDigit(rest[0]) && isDigit(rest[1]) && isDigit(rest[2]):
				raw = 4 // \DDD, one wire byte
			case len(rest) >= 1:
				raw = 2 // \X, one wire byte
			default:
				raw, dec = 1, 0 // trailing lone backslash, the packer drops it
			}
		}
		if decoded+dec > maxChunk {
			chunks = append(chunks, value[start:i])
			start, decoded = i, 0
		}
		decoded += dec
		i += raw
	}
	return append(chunks, value[start:])
}

func isDigit(b byte) bool { return b >= '0' && b <= '9' }
