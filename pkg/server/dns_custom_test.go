package server

import (
	"strings"
	"testing"

	"github.com/miekg/dns"
	"github.com/projectdiscovery/interactsh/pkg/server/acme"
	"github.com/stretchr/testify/require"
)

// A TXT query for an _acme-challenge name that has no stored record used to
// return without writing anything, so the resolver waited for a timeout
// instead of getting an empty answer.
func TestDNSServerACMEChallengeWithoutRecordsStillReplies(t *testing.T) {
	opts := newTestOptions([]string{"192.0.2.1"}, "127.0.0.1")
	opts.ACMEStore = acme.NewProvider()
	dnsServer := NewDNSServer("udp", opts)

	req := new(dns.Msg)
	req.SetQuestion("_acme-challenge.example.com.", dns.TypeTXT)
	rec := &testResponseWriter{}
	dnsServer.ServeDNS(rec, req)

	require.NotNil(t, rec.msg, "no reply was written for an unknown ACME challenge name")
	require.Empty(t, rec.msg.Answer)
}

// A TXT value over 255 bytes (a DKIM key, say) must be split into several
// character-strings. As a single string the reply could not be packed, the
// write failed, and the client got no answer at all.
func TestDNSServerCustomLongTXTRecordCanBePacked(t *testing.T) {
	opts := newTestOptions([]string{"192.0.2.1"}, "127.0.0.1")
	dnsServer := NewDNSServer("udp", opts)
	long := strings.Repeat("k", 600)
	dnsServer.customRecords.records["dkim"] = []CustomRecordConfig{{Type: "TXT", Value: long}}

	msg := new(dns.Msg)
	msg.Question = []dns.Question{{Name: "dkim.example.com.", Qtype: dns.TypeTXT, Qclass: dns.ClassINET}}
	dnsServer.handleTXT("dkim.example.com.", msg)

	_, err := msg.Pack()
	require.NoError(t, err)
	require.Len(t, msg.Answer, 1)
	require.Equal(t, long, strings.Join(msg.Answer[0].(*dns.TXT).Txt, ""))
}

// An A record whose value is not an IPv4 address must be rejected instead of
// being answered with an empty address.
func TestDNSServerCustomARecordWithIPv6ValueIsRejected(t *testing.T) {
	opts := newTestOptions([]string{"192.0.2.1"}, "127.0.0.1")
	dnsServer := NewDNSServer("udp", opts)

	msg := new(dns.Msg)
	err := dnsServer.addCustomRecordToMessage(CustomRecordConfig{Type: "A", Value: "2001:db8::1"}, "x.example.com.", msg)
	require.Error(t, err)
	require.Empty(t, msg.Answer)
}
