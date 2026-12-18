package server

import (
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/projectdiscovery/interactsh/pkg/server/acme"
	"github.com/stretchr/testify/require"
)

func TestDNSServerReturnsAAAARecords(t *testing.T) {
	opts := newTestOptions([]string{"192.0.2.1", "2001:db8::1"}, "127.0.0.1")
	dnsServer := NewDNSServer("udp", opts)

	msg := queryACNAMEANY(dnsServer, "test.example.com", dns.TypeANY)

	require.True(t, hasRecord(msg.Answer, dns.TypeA, "192.0.2.1"), "expected A record")
	require.True(t, hasRecord(msg.Answer, dns.TypeAAAA, "2001:db8::1"), "expected AAAA record")
	require.True(t, hasRecord(msg.Extra, dns.TypeAAAA, "2001:db8::1"), "expected AAAA glue record")
}

func TestDNSServerIPv6OnlyResponses(t *testing.T) {
	opts := newTestOptions([]string{"2001:db8::5"}, "::1")
	dnsServer := NewDNSServer("udp", opts)

	msg := queryACNAMEANY(dnsServer, "ipv6.example.com", dns.TypeAAAA)

	require.False(t, hasRecord(msg.Answer, dns.TypeA, ""), "did not expect IPv4 record")
	require.True(t, hasRecord(msg.Answer, dns.TypeAAAA, "2001:db8::5"), "expected IPv6 answer")
}

func TestDNSServerCustomIPv6Record(t *testing.T) {
	opts := newTestOptions([]string{"192.0.2.1", "2001:db8::1"}, "127.0.0.1")
	dnsServer := NewDNSServer("udp", opts)
	dnsServer.customRecords.records["ipv6"] = []CustomRecordConfig{{Type: "AAAA", Value: "2001:db8::dead"}}

	msg := new(dns.Msg)
	msg.Question = []dns.Question{{Name: dns.Fqdn("ipv6.example.com"), Qtype: dns.TypeAAAA}}
	dnsServer.handleACNAMEANY(dns.Fqdn("ipv6.example.com"), dns.TypeAAAA, msg)

	require.True(t, hasRecord(msg.Answer, dns.TypeAAAA, "2001:db8::dead"), "expected custom AAAA record")
}

func TestDNSServerNoConfiguredIPs(t *testing.T) {
	opts := newTestOptions(nil, "127.0.0.1")
	dnsServer := NewDNSServer("udp", opts)

	msg := new(dns.Msg)
	dnsServer.handleACNAMEANY(dns.Fqdn("empty.example.com"), dns.TypeANY, msg)

	require.Empty(t, msg.Answer, "expected no answers when no IPs configured")
	require.Empty(t, msg.Extra, "expected no glue records when no IPs configured")
}

func TestDNSGlueRecordsIncludeBothFamilies(t *testing.T) {
	opts := newTestOptions([]string{"192.0.2.1", "2001:db8::1"}, "127.0.0.1")
	dnsServer := NewDNSServer("udp", opts)

	msg := new(dns.Msg)
	dnsServer.handleACNAMEANY(dns.Fqdn("glue.example.com"), dns.TypeANY, msg)

	require.True(t, hasRecord(msg.Extra, dns.TypeA, "192.0.2.1"), "expected IPv4 glue")
	require.True(t, hasRecord(msg.Extra, dns.TypeAAAA, "2001:db8::1"), "expected IPv6 glue")
}

func TestDNSServerDefaultIPv4Answer(t *testing.T) {
	opts := newTestOptions([]string{"192.0.2.50"}, "127.0.0.1")
	dnsServer := NewDNSServer("udp", opts)

	msg := new(dns.Msg)
	dnsServer.handleACNAMEANY(dns.Fqdn("test.example.com"), dns.TypeANY, msg)

	require.Len(t, msg.Answer, 1)
	require.True(t, hasRecord(msg.Answer, dns.TypeA, "192.0.2.50"))
}

func TestDNSServerCustomIPv4Record(t *testing.T) {
	opts := newTestOptions([]string{"192.0.2.50"}, "127.0.0.1")
	dnsServer := NewDNSServer("udp", opts)
	dnsServer.customRecords.records["app"] = []CustomRecordConfig{{Type: "A", Value: "198.51.100.5"}}

	msg := new(dns.Msg)
	msg.Question = []dns.Question{{Name: dns.Fqdn("app.example.com"), Qtype: dns.TypeA}}
	dnsServer.handleACNAMEANY(dns.Fqdn("app.example.com"), dns.TypeA, msg)

	require.True(t, hasRecord(msg.Answer, dns.TypeA, "198.51.100.5"), "expected custom IPv4 answer")
	require.False(t, hasRecord(msg.Answer, dns.TypeA, "192.0.2.50"), "default address should be overridden")
}

func TestDNSServerCustomCNAMEAnswersEveryQueryType(t *testing.T) {
	opts := newTestOptions([]string{"192.0.2.50"}, "127.0.0.1")
	dnsServer := NewDNSServer("udp", opts)
	dnsServer.customRecords.records["_validation"] = []CustomRecordConfig{{Type: "CNAME", Value: "_token.validation.example.net."}}
	name := dns.Fqdn("_validation.example.com")

	handlers := map[uint16]func(string, *dns.Msg){
		dns.TypeA:     func(name string, msg *dns.Msg) { dnsServer.handleACNAMEANY(name, dns.TypeA, msg) },
		dns.TypeAAAA:  func(name string, msg *dns.Msg) { dnsServer.handleACNAMEANY(name, dns.TypeAAAA, msg) },
		dns.TypeCNAME: func(name string, msg *dns.Msg) { dnsServer.handleACNAMEANY(name, dns.TypeCNAME, msg) },
		dns.TypeTXT:   dnsServer.handleTXT,
		dns.TypeMX:    dnsServer.handleMX,
	}
	for qtype, handle := range handlers {
		msg := new(dns.Msg)
		msg.Question = []dns.Question{{Name: name, Qtype: qtype}}
		handle(name, msg)

		require.Len(t, msg.Answer, 1, dns.TypeToString[qtype])
		cname, ok := msg.Answer[0].(*dns.CNAME)
		require.True(t, ok, "expected a CNAME for a %s query", dns.TypeToString[qtype])
		require.Equal(t, "_token.validation.example.net.", cname.Target)
	}
}

func TestDNSServerHandleMX(t *testing.T) {
	opts := newTestOptions([]string{"192.0.2.50"}, "127.0.0.1")
	dnsServer := NewDNSServer("udp", opts)

	msg := new(dns.Msg)
	dnsServer.handleMX(dns.Fqdn("example.com"), msg)

	require.Len(t, msg.Answer, 1)
	record, ok := msg.Answer[0].(*dns.MX)
	require.True(t, ok)
	require.Equal(t, "mail.example.com.", record.Mx)
	require.EqualValues(t, 1, record.Preference)
}

func TestDNSServerHandleNS(t *testing.T) {
	opts := newTestOptions([]string{"192.0.2.50"}, "127.0.0.1")
	dnsServer := NewDNSServer("udp", opts)

	msg := new(dns.Msg)
	dnsServer.handleNS(dns.Fqdn("example.com"), msg)

	require.Len(t, msg.Answer, 2)
	require.Contains(t, []string{msg.Answer[0].(*dns.NS).Ns, msg.Answer[1].(*dns.NS).Ns}, "ns1.example.com.")
	require.Contains(t, []string{msg.Answer[0].(*dns.NS).Ns, msg.Answer[1].(*dns.NS).Ns}, "ns2.example.com.")
}

func TestDNSServerHandleSOA(t *testing.T) {
	opts := newTestOptions([]string{"192.0.2.50"}, "127.0.0.1")
	dnsServer := NewDNSServer("udp", opts)

	msg := new(dns.Msg)
	dnsServer.handleSOA(dns.Fqdn("example.com"), msg)

	require.Len(t, msg.Answer, 1)
	record, ok := msg.Answer[0].(*dns.SOA)
	require.True(t, ok)
	require.Equal(t, "ns1.example.com.", record.Ns)
	require.Equal(t, acme.CertificateAuthority, record.Mbox)
}

func TestDNSServerHandleTXT(t *testing.T) {
	opts := newTestOptions([]string{"192.0.2.50"}, "127.0.0.1")
	dnsServer := NewDNSServer("udp", opts)
	dnsServer.TxtRecord = "verification-string"

	msg := new(dns.Msg)
	dnsServer.handleTXT(dns.Fqdn("example.com"), msg)

	require.Len(t, msg.Answer, 1)
	record, ok := msg.Answer[0].(*dns.TXT)
	require.True(t, ok)
	require.Equal(t, []string{"verification-string"}, record.Txt)
}

func TestDNSServerMultipleIPv4Addresses(t *testing.T) {
	opts := newTestOptions([]string{"192.0.2.1", "198.51.100.1", "203.0.113.1"}, "127.0.0.1")
	dnsServer := NewDNSServer("udp", opts)

	msg := new(dns.Msg)
	dnsServer.handleACNAMEANY(dns.Fqdn("multi.example.com"), dns.TypeANY, msg)

	require.Len(t, msg.Answer, 3)
	require.True(t, hasRecord(msg.Answer, dns.TypeA, "192.0.2.1"))
	require.True(t, hasRecord(msg.Answer, dns.TypeA, "198.51.100.1"))
	require.True(t, hasRecord(msg.Answer, dns.TypeA, "203.0.113.1"))
}

func TestDNSServerMixedIPv4AndIPv6(t *testing.T) {
	opts := newTestOptions([]string{"192.0.2.1", "2001:db8::1", "198.51.100.1", "2001:db8::2"}, "127.0.0.1")
	dnsServer := NewDNSServer("udp", opts)

	msg := queryACNAMEANY(dnsServer, "mixed.example.com", dns.TypeANY)

	require.Len(t, msg.Answer, 4)
	require.True(t, hasRecord(msg.Answer, dns.TypeA, "192.0.2.1"))
	require.True(t, hasRecord(msg.Answer, dns.TypeA, "198.51.100.1"))
	require.True(t, hasRecord(msg.Answer, dns.TypeAAAA, "2001:db8::1"))
	require.True(t, hasRecord(msg.Answer, dns.TypeAAAA, "2001:db8::2"))
}

func hasRecord(rrs []dns.RR, rrtype uint16, expectedValue string) bool {
	for _, rr := range rrs {
		switch rec := rr.(type) {
		case *dns.A:
			if rrtype == dns.TypeA && (expectedValue == "" || rec.A.String() == expectedValue) {
				return true
			}
		case *dns.AAAA:
			if rrtype == dns.TypeAAAA && (expectedValue == "" || rec.AAAA.String() == expectedValue) {
				return true
			}
		}
	}
	return false
}

func newTestOptions(ips []string, listenIP string) *Options {
	parsed := make([]net.IP, 0, len(ips))
	for _, ip := range ips {
		parsedIP := net.ParseIP(ip)
		if parsedIP != nil {
			parsed = append(parsed, parsedIP)
		}
	}

	return &Options{
		Domains:     []string{"example.com"},
		IPAddresses: parsed,
		ListenIP:    listenIP,
	}
}

func TestDNSServerAnswersMatchQuestionType(t *testing.T) {
	dualStack := []string{"192.0.2.1", "2001:db8::1"}
	tests := []struct {
		name     string
		ips      []string
		qtype    uint16
		wantA    bool
		wantAAAA bool
	}{
		{"A on dual stack", dualStack, dns.TypeA, true, false},
		{"AAAA on dual stack", dualStack, dns.TypeAAAA, false, true},
		{"ANY on dual stack", dualStack, dns.TypeANY, true, true},
		{"AAAA on IPv4 only", []string{"192.0.2.1"}, dns.TypeAAAA, false, false},
		{"A on IPv6 only", []string{"2001:db8::1"}, dns.TypeA, false, false},
		{"CNAME", dualStack, dns.TypeCNAME, false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			msg := queryACNAMEANY(NewDNSServer("udp", newTestOptions(tt.ips, "127.0.0.1")), "x.example.com", tt.qtype)

			require.Equal(t, tt.wantA, hasRecord(msg.Answer, dns.TypeA, ""))
			require.Equal(t, tt.wantAAAA, hasRecord(msg.Answer, dns.TypeAAAA, ""))
		})
	}
}

func TestDNSServerNoDataReturnsApexSOA(t *testing.T) {
	dnsServer := NewDNSServer("udp", newTestOptions([]string{"192.0.2.1"}, "127.0.0.1"))

	msg := queryACNAMEANY(dnsServer, "x.example.com", dns.TypeAAAA)

	require.Empty(t, msg.Answer)
	require.Empty(t, msg.Extra)
	require.Len(t, msg.Ns, 1)
	soa, ok := msg.Ns[0].(*dns.SOA)
	require.True(t, ok, "expected SOA in authority")
	require.Equal(t, "example.com.", soa.Hdr.Name)
	require.Equal(t, "ns1.example.com.", soa.Ns)
	require.NotZero(t, soa.Hdr.Ttl, "zero TTL defeats negative caching")
}

func TestDNSServerAuthorityOwnedByApex(t *testing.T) {
	opts := newTestOptions([]string{"192.0.2.1"}, "127.0.0.1")
	opts.Domains = []string{"example.com", "example.org"}
	dnsServer := NewDNSServer("udp", opts)

	for name, apex := range map[string]string{"a.b.example.com": "example.com.", "x.example.org": "example.org."} {
		msg := queryACNAMEANY(dnsServer, name, dns.TypeA)

		require.Len(t, msg.Ns, 2)
		for _, rr := range msg.Ns {
			ns, ok := rr.(*dns.NS)
			require.True(t, ok)
			require.Equal(t, apex, ns.Hdr.Name)
			require.True(t, dns.IsSubDomain(apex, ns.Ns), "nameserver %s not under %s", ns.Ns, apex)
		}
	}
}

func TestDNSServerMXNSSOAPointToQueriedDomain(t *testing.T) {
	opts := newTestOptions([]string{"192.0.2.1"}, "127.0.0.1")
	opts.Domains = []string{"example.com", "example.org", "sub.example.com"}
	dnsServer := NewDNSServer("udp", opts)

	tests := []struct {
		qname string
		apex  string
	}{
		{"x.example.com", "example.com."},
		{"x.example.org", "example.org."},
		{"a.b.example.org", "example.org."},
		{"ExAmPlE.oRg", "example.org."}, // some resolvers (e.g. Google Public DNS) randomise query case
		{"x.sub.example.com", "sub.example.com."},
	}
	for _, tt := range tests {
		t.Run(tt.qname, func(t *testing.T) {
			zone := dns.Fqdn(tt.qname)
			msg := new(dns.Msg)
			dnsServer.handleMX(zone, msg)
			dnsServer.handleNS(zone, msg)
			dnsServer.handleSOA(zone, msg)

			var hosts []string
			for _, rr := range msg.Answer {
				switch rr := rr.(type) {
				case *dns.MX:
					hosts = append(hosts, rr.Mx)
				case *dns.NS:
					hosts = append(hosts, rr.Ns)
				case *dns.SOA:
					hosts = append(hosts, rr.Ns)
				}
			}
			require.Equal(t, []string{"mail." + tt.apex, "ns1." + tt.apex, "ns2." + tt.apex, "ns1." + tt.apex}, hosts)
		})
	}
}

func TestDNSServerNoDataForUnservedTypes(t *testing.T) {
	opts := newTestOptions([]string{"192.0.2.1"}, "127.0.0.1")
	opts.Domains = []string{"example.com", "example.org"}
	opts.DnsPort = freeUDPPort(t)
	// ServeDNS records interactions, so it needs storage and id lengths
	opts.Storage = newTestStorage(t)
	opts.CorrelationIdLength = 20
	opts.CorrelationIdNonceLength = 13
	opts.Stats = &Metrics{}
	startTestDNSServer(t, opts)

	tests := []struct {
		qname string
		qtype uint16
		apex  string
	}{
		{"x.example.com", dns.TypeHTTPS, "example.com."},
		{"x.example.com", dns.TypeSVCB, "example.com."},
		{"x.example.com", dns.TypeCAA, "example.com."},
		{"x.example.com", dns.TypeSRV, "example.com."},
		{"a.b.example.org", dns.TypeHTTPS, "example.org."},
	}
	for _, tt := range tests {
		t.Run(tt.qname+" "+dns.TypeToString[tt.qtype], func(t *testing.T) {
			msg := new(dns.Msg)
			msg.SetQuestion(dns.Fqdn(tt.qname), tt.qtype)
			client := &dns.Client{Net: "udp", Timeout: 2 * time.Second}
			resp, _, err := client.Exchange(msg, formatAddress(opts.ListenIP, opts.DnsPort))
			require.NoError(t, err)

			require.Equal(t, dns.RcodeSuccess, resp.Rcode)
			require.True(t, resp.Authoritative)
			require.Empty(t, resp.Answer)
			require.Len(t, resp.Ns, 1)
			soa, ok := resp.Ns[0].(*dns.SOA)
			require.True(t, ok, "expected SOA in authority")
			require.Equal(t, tt.apex, soa.Hdr.Name)
			require.Equal(t, "ns1."+tt.apex, soa.Ns)
			require.NotZero(t, soa.Minttl, "zero MINIMUM defeats negative caching")
		})
	}
}

func TestDNSServerTCPWriteTimeout(t *testing.T) {
	dnsServer := NewDNSServer("tcp", newTestDNSTCPOptions(t))
	dnsServer.server.WriteTimeout = 100 * time.Millisecond
	// net.Pipe has no buffer: a write blocks until the peer reads, like a
	// TCP connection whose peer stopped reading once the socket buffers filled.
	listener := newPipeListener()
	go func() { _ = dnsServer.serveTCP(listener) }()
	t.Cleanup(func() { _ = dnsServer.server.Shutdown() })

	conn := &dns.Conn{Conn: listener.dial()}
	t.Cleanup(func() { _ = conn.Close() })
	query := new(dns.Msg)
	query.SetQuestion("stall.example.com.", dns.TypeA)
	require.NoError(t, conn.WriteMsg(query))
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(2*time.Second)))

	// do not read the reply until the write deadline has passed
	time.Sleep(500 * time.Millisecond)

	_, err := conn.ReadMsg()
	require.ErrorIs(t, err, io.EOF, "server should close a connection whose reply could not be written in time")
}

func TestDNSServerTCPConnectionLimit(t *testing.T) {
	opts := newTestDNSTCPOptions(t)
	dnsServer := NewDNSServer("tcp", opts)
	dnsServer.maxTCPConns = 1
	alive := make(chan bool, 2)
	go dnsServer.ListenAndServe(alive)
	require.True(t, <-alive, "DNS server failed to start")
	t.Cleanup(func() { _ = dnsServer.server.Shutdown() })
	addr := formatAddress(opts.ListenIP, opts.DnsPort)

	query := new(dns.Msg)
	query.SetQuestion("limit.example.com.", dns.TypeA)
	client := &dns.Client{Net: "tcp", Timeout: 2 * time.Second}

	// the first connection is served and stays open, holding the only slot
	var first *dns.Conn
	require.Eventually(t, func() bool {
		conn, err := client.Dial(addr)
		if err != nil {
			return false
		}
		if _, _, err := client.ExchangeWithConn(query, conn); err != nil {
			_ = conn.Close()
			return false
		}
		first = conn
		return true
	}, 2*time.Second, 10*time.Millisecond)

	// a second connection is not served while the first one is open
	second, err := client.Dial(addr)
	require.NoError(t, err)
	t.Cleanup(func() { _ = second.Close() })
	require.NoError(t, second.WriteMsg(query))
	require.NoError(t, second.SetReadDeadline(time.Now().Add(300*time.Millisecond)))
	_, err = second.ReadMsg()
	var netErr net.Error
	require.True(t, errors.As(err, &netErr) && netErr.Timeout(), "expected no reply while at the limit, got %v", err)

	// closing the first connection frees the slot for the second
	require.NoError(t, first.Close())
	require.NoError(t, second.SetReadDeadline(time.Now().Add(2*time.Second)))
	resp, err := second.ReadMsg()
	require.NoError(t, err)
	require.Equal(t, query.Id, resp.Id)
}

func newTestDNSTCPOptions(t *testing.T) *Options {
	t.Helper()
	opts := newTestOptions([]string{"192.0.2.1"}, "127.0.0.1")
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	opts.DnsPort = listener.Addr().(*net.TCPAddr).Port
	require.NoError(t, listener.Close())
	// ServeDNS records interactions, so it needs storage and id lengths
	opts.Storage = newTestStorage(t)
	opts.CorrelationIdLength = 20
	opts.CorrelationIdNonceLength = 13
	opts.Stats = &Metrics{}
	return opts
}

// pipeListener is a net.Listener over in-memory net.Pipe connections.
type pipeListener struct {
	conns     chan net.Conn
	done      chan struct{}
	closeOnce sync.Once
}

func newPipeListener() *pipeListener {
	return &pipeListener{conns: make(chan net.Conn, 1), done: make(chan struct{})}
}

func (l *pipeListener) dial() net.Conn {
	server, client := net.Pipe()
	l.conns <- server
	return client
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case conn := <-l.conns:
		return conn, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error {
	l.closeOnce.Do(func() { close(l.done) })
	return nil
}

func (l *pipeListener) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)} }

func queryACNAMEANY(dnsServer *DNSServer, name string, qtype uint16) *dns.Msg {
	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(name), qtype)
	dnsServer.handleACNAMEANY(dns.Fqdn(name), qtype, msg)
	return msg
}

func TestDNSServerRefusesOutOfZoneQueries(t *testing.T) {
	opts := newTestOptions([]string{"192.0.2.1"}, "127.0.0.1")
	dnsServer := NewDNSServer("udp", opts)

	req := new(dns.Msg)
	req.SetQuestion("anything.notours.org.", dns.TypeA)

	rec := &testResponseWriter{}
	dnsServer.ServeDNS(rec, req)

	require.NotNil(t, rec.msg, "expected response message")
	require.Equal(t, dns.RcodeRefused, rec.msg.Rcode, "out-of-zone queries must be refused")

	for _, name := range []string{"fooexample.com.", "_acme-challenge.notours.org."} {
		req = new(dns.Msg)
		req.SetQuestion(name, dns.TypeA)
		rec = &testResponseWriter{}
		dnsServer.ServeDNS(rec, req)
		require.NotNil(t, rec.msg)
		require.Equal(t, dns.RcodeRefused, rec.msg.Rcode, name)
	}

	mixed := new(dns.Msg)
	mixed.SetQuestion("a.example.com.", dns.TypeA)
	mixed.Question = append(mixed.Question, dns.Question{Name: "fooexample.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET})
	rec = &testResponseWriter{}
	dnsServer.ServeDNS(rec, mixed)
	require.Equal(t, dns.RcodeRefused, rec.msg.Rcode, "one out-of-zone question refuses the message")

	require.True(t, dnsServer.isConfiguredDomain("example.com."))
	require.True(t, dnsServer.isConfiguredDomain("a.example.com."))
	require.False(t, dnsServer.isConfiguredDomain("fooexample.com."))
}

type testResponseWriter struct {
	dns.ResponseWriter
	msg *dns.Msg
}

func (w *testResponseWriter) WriteMsg(m *dns.Msg) error {
	w.msg = m
	return nil
}

func (w *testResponseWriter) RemoteAddr() net.Addr {
	return &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 53535}
}

func TestDNSServerAAAAQueryIPv4OnlyReturnsNODATA(t *testing.T) {
	opts := newTestOptions([]string{"192.0.2.10"}, "127.0.0.1")
	dnsServer := NewDNSServer("udp", opts)

	msg := new(dns.Msg)
	msg.Question = []dns.Question{{Name: "sub.example.com.", Qtype: dns.TypeAAAA, Qclass: dns.ClassINET}}
	rec := &testResponseWriter{}
	dnsServer.ServeDNS(rec, msg)

	require.Equal(t, dns.RcodeSuccess, rec.msg.Rcode)
	require.Empty(t, rec.msg.Answer, "expected empty answer section for AAAA query when only IPv4 configured")
	require.Len(t, rec.msg.Ns, 1, "expected SOA record in authority section")
	soa, ok := rec.msg.Ns[0].(*dns.SOA)
	require.True(t, ok, "expected SOA record type")
	require.Equal(t, "example.com.", soa.Hdr.Name, "SOA record owner should be zone apex")
}

func TestDNSServerNSAuthorityOwnedByApex(t *testing.T) {
	opts := newTestOptions([]string{"192.0.2.10"}, "127.0.0.1")
	dnsServer := NewDNSServer("udp", opts)

	msg := new(dns.Msg)
	msg.Question = []dns.Question{{Name: "deep.sub.example.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET}}
	rec := &testResponseWriter{}
	dnsServer.ServeDNS(rec, msg)

	require.Equal(t, dns.RcodeSuccess, rec.msg.Rcode)
	require.Len(t, rec.msg.Answer, 1)
	require.NotEmpty(t, rec.msg.Ns, "expected NS records in authority section")
	for _, rr := range rec.msg.Ns {
		ns, ok := rr.(*dns.NS)
		require.True(t, ok, "expected NS record")
		require.Equal(t, "example.com.", ns.Hdr.Name, "NS record must be owned by zone apex, not queried name")
	}
}

func TestDNSServerDualStackFiltersQuestionType(t *testing.T) {
	opts := newTestOptions([]string{"192.0.2.10", "2001:db8::1"}, "127.0.0.1")
	dnsServer := NewDNSServer("udp", opts)

	// A query should return only A
	msgA := new(dns.Msg)
	msgA.Question = []dns.Question{{Name: "sub.example.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET}}
	recA := &testResponseWriter{}
	dnsServer.ServeDNS(recA, msgA)
	require.True(t, hasRecord(recA.msg.Answer, dns.TypeA, "192.0.2.10"))
	require.False(t, hasRecord(recA.msg.Answer, dns.TypeAAAA, "2001:db8::1"))

	// AAAA query should return only AAAA
	msgAAAA := new(dns.Msg)
	msgAAAA.Question = []dns.Question{{Name: "sub.example.com.", Qtype: dns.TypeAAAA, Qclass: dns.ClassINET}}
	recAAAA := &testResponseWriter{}
	dnsServer.ServeDNS(recAAAA, msgAAAA)
	require.False(t, hasRecord(recAAAA.msg.Answer, dns.TypeA, "192.0.2.10"))
	require.True(t, hasRecord(recAAAA.msg.Answer, dns.TypeAAAA, "2001:db8::1"))

	// ANY query should return both A and AAAA
	msgANY := new(dns.Msg)
	msgANY.Question = []dns.Question{{Name: "sub.example.com.", Qtype: dns.TypeANY, Qclass: dns.ClassINET}}
	recANY := &testResponseWriter{}
	dnsServer.ServeDNS(recANY, msgANY)
	require.True(t, hasRecord(recANY.msg.Answer, dns.TypeA, "192.0.2.10"))
	require.True(t, hasRecord(recANY.msg.Answer, dns.TypeAAAA, "2001:db8::1"))
}
