package server

import (
	"testing"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

// Each question in a multi-question message must be answered with records
// matching its own query type, not the type of the first question.
func TestDNSServerMultiQuestionUsesOwnQType(t *testing.T) {
	opts := newTestOptions([]string{"192.0.2.1", "2001:db8::1"}, "127.0.0.1")
	dnsServer := NewDNSServer("udp", opts)

	req := new(dns.Msg)
	req.SetQuestion("a.example.com.", dns.TypeA)
	req.Question = append(req.Question, dns.Question{Name: "b.example.com.", Qtype: dns.TypeAAAA, Qclass: dns.ClassINET})

	rec := &testResponseWriter{}
	dnsServer.ServeDNS(rec, req)
	require.NotNil(t, rec.msg, "expected response message")

	var sawA, sawAAAA bool
	for _, rr := range rec.msg.Answer {
		switch rec := rr.(type) {
		case *dns.A:
			if rec.Hdr.Name == "a.example.com." {
				sawA = true
			}
		case *dns.AAAA:
			if rec.Hdr.Name == "b.example.com." {
				sawAAAA = true
			}
		}
	}
	require.True(t, sawA, "first question (A) should get an A record, answer: %v", rec.msg.Answer)
	require.True(t, sawAAAA, "second question (AAAA) should get an AAAA record, answer: %v", rec.msg.Answer)
}
