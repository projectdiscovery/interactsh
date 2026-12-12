package server

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	mathrand "math/rand"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/miekg/dns"
	"github.com/projectdiscovery/interactsh/pkg/storage"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

// Regression suite for https://github.com/projectdiscovery/interactsh/issues/1362.
// Each row exercises a different shape of correlation id and parent domain to
// guard against false-positive matches in ordinary domain labels overwriting
// legitimate ones, and against alphabet mismatches.
func TestDNSInteractionStored(t *testing.T) {
	cases := []struct {
		name          string
		cidl, cidn    int
		correlationID string
		nonce         string
		parentDomain  string
		queryName     func(preamble, parent string) string
		expectStored  int
	}{
		{
			name: "short ids with parent label rejected by alphabet (example.com)",
			cidl: 3, cidn: 3,
			correlationID: "d82", nonce: "yyy",
			parentDomain: "example.com",
			expectStored: 1,
		},
		{
			name: "short ids with alphabet-compatible parent label (oast.online)",
			cidl: 3, cidn: 3,
			correlationID: "d82", nonce: "yyy",
			parentDomain: "oast.online",
			expectStored: 1,
		},
		{
			name: "readme example cidl=4 cidn=6",
			cidl: 4, cidn: 6,
			correlationID: "abcd", nonce: "ybndrf",
			parentDomain: "hackwithautomation.com",
			expectStored: 1,
		},
		{
			name: "default lengths",
			cidl: 20, cidn: 13,
			correlationID: "c6rj61aciaeutn2ae680", nonce: "cg5ugboyyyyyn",
			parentDomain: "example.com",
			expectStored: 1,
		},
		{
			name: "uppercase query is normalized",
			cidl: 3, cidn: 3,
			correlationID: "d82", nonce: "yyy",
			parentDomain: "example.com",
			queryName: func(preamble, parent string) string {
				return strings.ToUpper(preamble) + "." + parent + "."
			},
			expectStored: 1,
		},
		{
			name: "multi-level subdomain prefix",
			cidl: 3, cidn: 3,
			correlationID: "d82", nonce: "yyy",
			parentDomain: "example.com",
			queryName: func(preamble, parent string) string {
				return "extra." + preamble + "." + parent + "."
			},
			expectStored: 1,
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			store := newTestStorage(t)
			registerTestKey(t, store, tc.correlationID)

			port := freeUDPPort(t)
			startTestDNSServer(t, &Options{
				Domains:                  []string{tc.parentDomain},
				IPAddresses:              []net.IP{net.ParseIP("127.0.0.1")},
				ListenIP:                 "127.0.0.1",
				DnsPort:                  port,
				Storage:                  store,
				CorrelationIdLength:      tc.cidl,
				CorrelationIdNonceLength: tc.cidn,
				Stats:                    &Metrics{},
			})

			query := defaultQueryName(tc.correlationID+tc.nonce, tc.parentDomain)
			if tc.queryName != nil {
				query = tc.queryName(tc.correlationID+tc.nonce, tc.parentDomain)
			}
			sendDNSQuery(t, port, query)

			interactions, _, err := store.GetInteractions(tc.correlationID, "secret")
			require.NoError(t, err)
			require.Len(t, interactions, tc.expectStored)
		})
	}
}

// Unregistered preambles must not produce stored interactions, even though
// they pass the alphabet check.
func TestDNSInteractionNotStored_UnregisteredPreamble(t *testing.T) {
	store := newTestStorage(t)
	registerTestKey(t, store, "d82")

	port := freeUDPPort(t)
	startTestDNSServer(t, &Options{
		Domains:                  []string{"example.com"},
		IPAddresses:              []net.IP{net.ParseIP("127.0.0.1")},
		ListenIP:                 "127.0.0.1",
		DnsPort:                  port,
		Storage:                  store,
		CorrelationIdLength:      3,
		CorrelationIdNonceLength: 3,
		Stats:                    &Metrics{},
	})

	sendDNSQuery(t, port, "abcybn.example.com.")

	interactions, _, err := store.GetInteractions("d82", "secret")
	require.NoError(t, err)
	require.Empty(t, interactions, "queries that do not target a registered preamble must not be stored under another id")
}

// Every DNS interaction records its query type, including types without a
// mnemonic (TYPE<n>). The client prints it for each one.
func TestDNSInteractionQueryType(t *testing.T) {
	store := newTestStorage(t)
	require.NoError(t, store.SetID("example.com"))

	port := freeUDPPort(t)
	startTestDNSServer(t, &Options{
		Domains:                  []string{"example.com"},
		IPAddresses:              []net.IP{net.ParseIP("127.0.0.1")},
		ListenIP:                 "127.0.0.1",
		DnsPort:                  port,
		Storage:                  store,
		RootTLD:                  true,
		CorrelationIdLength:      3,
		CorrelationIdNonceLength: 3,
		Stats:                    &Metrics{},
	})

	tests := []struct {
		qtype uint16
		want  string
	}{
		{dns.TypeA, "A"},
		{dns.TypeAAAA, "AAAA"},
		{dns.TypeANY, "ANY"},
		{dns.TypeHTTPS, "HTTPS"},
		{dns.TypeCAA, "CAA"},
		{dns.TypeSRV, "SRV"},
		{65280, "TYPE65280"}, // private use, no mnemonic
	}
	want := make(map[string]string)
	client := &dns.Client{Net: "udp", Timeout: 2 * time.Second}
	for _, tt := range tests {
		name := fmt.Sprintf("q%d.example.com.", tt.qtype)
		want[name] = tt.want
		msg := new(dns.Msg)
		msg.SetQuestion(name, tt.qtype)
		_, _, err := client.Exchange(msg, fmt.Sprintf("127.0.0.1:%d", port))
		require.NoError(t, err)
	}

	interactions, err := store.GetInteractionsWithIdForConsumer("example.com", "consumer")
	require.NoError(t, err)
	got := make(map[string]string)
	for _, data := range interactions {
		var interaction Interaction
		require.NoError(t, json.Unmarshal([]byte(data), &interaction))
		if _, ok := want[interaction.UniqueID]; ok { // skip startTestDNSServer's readiness probes
			got[interaction.UniqueID] = interaction.QType
		}
	}
	require.Equal(t, want, got)
}

// A query is encoded and stored once per unique id it names, for at most
// maxRequestInteractions unique ids, and never for id-shaped labels of no
// session.
func TestDNSInteractionStoredOncePerUniqueID(t *testing.T) {
	cases := []struct {
		name           string
		query          string
		scanEverywhere bool
		expectStored   int
	}{
		{name: "single id", query: "d82yyy.example.com.", expectStored: 1},
		{name: "same id in several labels", query: strings.Repeat("d82yyy.", 5) + "example.com.", expectStored: 1},
		{name: "same correlation id with different nonces", query: "d82yyy.d82ybn.example.com.", expectStored: 2},
		{name: "more unique ids than the cap", query: strings.Join(testUniqueIDs("d82y", 20), ".") + ".example.com.", expectStored: maxRequestInteractions},
		{name: "unregistered id-shaped label", query: strings.Repeat("a", 63) + ".example.com.", expectStored: 0},
		{name: "scan everywhere, same id in several labels", query: strings.Repeat("d82yyy.", 5) + "example.com.", scanEverywhere: true, expectStored: 1},
		{name: "scan everywhere, more unique ids than the cap", query: strings.Join(testUniqueIDs("d82y", 20), ".") + ".example.com.", scanEverywhere: true, expectStored: maxRequestInteractions},
		{name: "scan everywhere, unregistered id-shaped label", query: strings.Repeat("a", 63) + ".example.com.", scanEverywhere: true, expectStored: 0},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := &countingStorage{Storage: newTestStorage(t)}
			registerTestKey(t, store, "d82")

			port := freeUDPPort(t)
			startTestDNSServer(t, &Options{
				Domains:                  []string{"example.com"},
				IPAddresses:              []net.IP{net.ParseIP("127.0.0.1")},
				ListenIP:                 "127.0.0.1",
				DnsPort:                  port,
				Storage:                  store,
				ScanEverywhere:           tc.scanEverywhere,
				CorrelationIdLength:      3,
				CorrelationIdNonceLength: 3,
				Stats:                    &Metrics{},
			})
			sendDNSQuery(t, port, tc.query)

			interactions, _, err := store.GetInteractions("d82", "secret")
			require.NoError(t, err)
			require.Len(t, interactions, tc.expectStored)
			require.EqualValues(t, tc.expectStored, store.added.Load(), "interactions encoded for ids that are not stored")
		})
	}
}

// A query costs at most maxRequestLookups correlation id lookups for windows
// inside longer tokens and as many for whole tokens, however many id-shaped
// strings it carries.
func TestDNSInteractionLookupsBounded(t *testing.T) {
	store := &countingStorage{Storage: newTestStorage(t)}
	registerTestKey(t, store, "d82")

	// over TCP, so that the query can carry more than 512 bytes
	opts := &Options{
		Domains:                  []string{"example.com"},
		IPAddresses:              []net.IP{net.ParseIP("127.0.0.1")},
		ListenIP:                 "127.0.0.1",
		DnsPort:                  freeDNSTCPPort(t),
		Storage:                  store,
		ScanEverywhere:           true,
		CorrelationIdLength:      3,
		CorrelationIdNonceLength: 3,
		Stats:                    &Metrics{},
	}
	server := NewDNSServer("tcp", opts)
	go server.ListenAndServe(make(chan bool, 2))
	t.Cleanup(func() { _ = server.server.Shutdown() })
	client := &dns.Client{Net: "tcp", Timeout: 2 * time.Second}
	addr := formatAddress(opts.ListenIP, opts.DnsPort)
	require.Eventually(t, func() bool {
		msg := new(dns.Msg)
		msg.SetQuestion("ready.example.com.", dns.TypeA)
		_, _, err := client.Exchange(msg, addr)
		return err == nil
	}, 2*time.Second, 10*time.Millisecond)
	// the readiness queries are scanned too
	before := store.calls()

	// each TXT string is a token of its own: 400 whole tokens, then 2,000
	// characters in 255-character strings
	text := testIDShapedText(6*400 + 2000)
	txt := testIDShapedTokens(text[:6*400], 6)
	for i := 6 * 400; i < len(text); i += 255 {
		txt = append(txt, text[i:min(i+255, len(text))])
	}
	msg := new(dns.Msg)
	msg.SetQuestion("d82yyy.example.com.", dns.TypeA)
	msg.Extra = append(msg.Extra, &dns.TXT{
		Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeTXT, Class: dns.ClassINET},
		Txt: txt,
	})
	_, _, err := client.Exchange(msg, addr)
	require.NoError(t, err)

	interactions, _, err := store.GetInteractions("d82", "secret")
	require.NoError(t, err)
	require.Len(t, interactions, 1)
	require.EqualValues(t, 2*maxRequestLookups+1, store.calls()-before, "storage calls")
}

// An unregistered id is checked before anything is stored; the Redis backend
// still counts it as a cache miss.
func TestDNSInteractionRedisMissCount(t *testing.T) {
	store, err := storage.NewRedis(&storage.RedisOptions{
		Client:      redis.NewClient(&redis.Options{Addr: miniredis.RunT(t).Addr()}),
		EvictionTTL: time.Hour,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	registerTestKey(t, store, "d82")

	port := freeUDPPort(t)
	startTestDNSServer(t, &Options{
		Domains:                  []string{"example.com"},
		IPAddresses:              []net.IP{net.ParseIP("127.0.0.1")},
		ListenIP:                 "127.0.0.1",
		DnsPort:                  port,
		Storage:                  store,
		CorrelationIdLength:      3,
		CorrelationIdNonceLength: 3,
		Stats:                    &Metrics{},
	})
	sendDNSQuery(t, port, "d82yyy.abcyyy.example.com.")

	metrics, err := store.GetCacheMetrics()
	require.NoError(t, err)
	require.EqualValues(t, 1, metrics.HitCount)
	require.EqualValues(t, 1, metrics.MissCount)
}

func defaultQueryName(preamble, parent string) string {
	return preamble + "." + parent + "."
}

func freeUDPPort(t *testing.T) int {
	t.Helper()
	addr, err := net.ResolveUDPAddr("udp", "127.0.0.1:0")
	require.NoError(t, err)
	conn, err := net.ListenUDP("udp", addr)
	require.NoError(t, err)
	port := conn.LocalAddr().(*net.UDPAddr).Port
	require.NoError(t, conn.Close())
	return port
}

// freeDNSTCPPort returns a free loopback TCP port for a DNS server over TCP.
func freeDNSTCPPort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	port := l.Addr().(*net.TCPAddr).Port
	require.NoError(t, l.Close())
	return port
}

func newTestStorage(t *testing.T) storage.Storage {
	t.Helper()
	s, err := storage.New(&storage.Options{EvictionTTL: time.Hour})
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func registerTestKey(t *testing.T, store storage.Storage, correlationID string) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	pubBytes, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	require.NoError(t, err)
	pemEncoded := pem.EncodeToMemory(&pem.Block{Type: "RSA PUBLIC KEY", Bytes: pubBytes})
	require.NoError(t, store.SetIDPublicKey(correlationID, "secret", base64.StdEncoding.EncodeToString(pemEncoded)))
}

// testUniqueIDs returns n distinct unique ids that start with prefix, each two
// characters longer than prefix.
func testUniqueIDs(prefix string, n int) []string {
	ids := make([]string, 0, n)
	for i := 0; i < n; i++ {
		ids = append(ids, prefix+string(zbase32Alphabet[i/32])+string(zbase32Alphabet[i%32]))
	}
	return ids
}

// testIDShapedText returns n pseudo-random characters of both the xid and the
// zbase32 alphabet, so that nearly every id-sized window is a distinct
// id-shaped string.
func testIDShapedText(n int) string {
	var alphabet []byte
	for i := 0; i < len(zbase32Alphabet); i++ {
		if strings.IndexByte(xidAlphabet, zbase32Alphabet[i]) >= 0 {
			alphabet = append(alphabet, zbase32Alphabet[i])
		}
	}
	r := mathrand.New(mathrand.NewSource(1))
	text := make([]byte, n)
	for i := range text {
		text[i] = alphabet[r.Intn(len(alphabet))]
	}
	return string(text)
}

// testIDShapedTokens cuts text into pieces of size characters.
func testIDShapedTokens(text string, size int) []string {
	tokens := make([]string, 0, len(text)/size)
	for i := 0; i+size <= len(text); i += size {
		tokens = append(tokens, text[i:i+size])
	}
	return tokens
}

// countingStorage counts the interactions handed to the storage, whether or
// not their correlation id is registered, and the correlation id lookups.
type countingStorage struct {
	storage.Storage
	added   atomic.Int64
	lookups atomic.Int64
}

func (s *countingStorage) AddInteraction(correlationID string, data []byte) error {
	s.added.Add(1)
	return s.Storage.AddInteraction(correlationID, data)
}

func (s *countingStorage) GetCacheItem(token string) (*storage.CorrelationData, error) {
	s.lookups.Add(1)
	return s.Storage.GetCacheItem(token)
}

// calls returns the storage calls made for interactions so far.
func (s *countingStorage) calls() int64 {
	return s.added.Load() + s.lookups.Load()
}

func startTestDNSServer(t *testing.T, opts *Options) {
	t.Helper()
	server := NewDNSServer("udp", opts)
	alive := make(chan bool, 2)
	go server.ListenAndServe(alive)
	// Register shutdown before any assertion so a failed probe cannot leak
	// the listener and goroutine.
	t.Cleanup(func() { _ = server.server.Shutdown() })
	// false means ListenAndServe failed; probing could then reach another
	// server holding the port.
	require.True(t, <-alive, "DNS server failed to start")
	// A UDP dial never contacts the remote, so it cannot prove the server
	// is listening. Send a real query until one is answered.
	require.Eventually(t, func() bool {
		msg := new(dns.Msg)
		msg.SetQuestion("probe."+opts.Domains[0]+".", dns.TypeA)
		client := &dns.Client{Net: "udp", Timeout: 100 * time.Millisecond}
		_, _, err := client.Exchange(msg, fmt.Sprintf("127.0.0.1:%d", opts.DnsPort))
		return err == nil
	}, 5*time.Second, 50*time.Millisecond)
}

func sendDNSQuery(t *testing.T, port int, name string) {
	t.Helper()
	msg := new(dns.Msg)
	msg.SetQuestion(name, dns.TypeA)
	client := &dns.Client{Net: "udp", Timeout: 2 * time.Second}
	_, _, err := client.Exchange(msg, fmt.Sprintf("127.0.0.1:%d", port))
	require.NoError(t, err)
}
