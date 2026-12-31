package server

import (
	"crypto/tls"
	"encoding/asn1"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func newTestLDAPServer(t *testing.T) (*LDAPServer, func() int) {
	t.Helper()
	store := newTestStorage(t)
	registerTestKey(t, store, "d82")
	server := &LDAPServer{options: &Options{
		Storage:                  store,
		CorrelationIdLength:      3,
		CorrelationIdNonceLength: 3,
		Stats:                    &Metrics{},
	}}
	stored := func() int {
		interactions, _, err := store.GetInteractions("d82", "secret")
		require.NoError(t, err)
		return len(interactions)
	}
	return server, stored
}

func TestLDAPSearchStoresInteraction(t *testing.T) {
	server, stored := newTestLDAPServer(t)
	server.handleSearchInteractions("cn=d82ybn,dc=example,dc=com", "Type=Search\n", "127.0.0.1:1")
	require.Equal(t, 1, stored())
}

// One search with many correlation ids must not record an interaction per id.
func TestLDAPSearchInteractionsBounded(t *testing.T) {
	server, stored := newTestLDAPServer(t)

	var ids []string
	for i := 0; i < 100; i++ {
		ids = append(ids, "cn=d82y"+string(zbase32Alphabet[i/32])+string(zbase32Alphabet[i%32]))
	}
	server.handleSearchInteractions(strings.Join(ids, ","), "Type=Search\n", "127.0.0.1:1")
	require.Equal(t, maxLDAPSearchInteractions, stored())
}

// A correlation id repeated in one search is recorded once.
func TestLDAPSearchRepeatedIDStoredOnce(t *testing.T) {
	server, stored := newTestLDAPServer(t)
	server.handleSearchInteractions(strings.Repeat("cn=d82ybn,", 100), "Type=Search\n", "127.0.0.1:1")
	require.Equal(t, 1, stored())
}

type readyListener struct {
	net.Listener
	once  sync.Once
	ready chan struct{}
}

func (l *readyListener) Accept() (net.Conn, error) {
	l.once.Do(func() { close(l.ready) })
	return l.Listener.Accept()
}

func startTestLDAPServer(t *testing.T) (string, func() int) {
	t.Helper()

	return startTestLDAPServerTLS(t, nil)
}

// startTestLDAPServerTLS starts an LDAP server that offers StartTLS with the
// given configuration.
func startTestLDAPServerTLS(t *testing.T, tlsConfig *tls.Config) (string, func() int) {
	t.Helper()
	store := newTestStorage(t)
	registerTestKey(t, store, "d82")
	srv, err := NewLDAPServer(&Options{
		Storage:                  store,
		CorrelationIdLength:      3,
		CorrelationIdNonceLength: 3,
		Stats:                    &Metrics{},
	}, false)
	require.NoError(t, err)

	srv.tlsConfig = tlsConfig

	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	ln := &readyListener{Listener: rawLn, ready: make(chan struct{})}

	go func() {
		_ = srv.server.Serve(ln)
	}()
	<-ln.ready
	t.Cleanup(func() {
		srv.server.Stop()
	})

	stored := func() int {
		interactions, _, err := store.GetInteractions("d82", "secret")
		require.NoError(t, err)
		return len(interactions)
	}
	return rawLn.Addr().String(), stored
}

func berHeader(tag byte, length int) []byte {
	switch {
	case length < 0x80:
		return []byte{tag, byte(length)}
	case length < 0x100:
		return []byte{tag, 0x81, byte(length)}
	case length < 0x10000:
		return []byte{tag, 0x82, byte(length >> 8), byte(length)}
	default:
		return []byte{tag, 0x83, byte(length >> 16), byte(length >> 8), byte(length)}
	}
}

func berTLV(tag byte, value []byte) []byte {
	return append(berHeader(tag, len(value)), value...)
}

func ldapSearchRequest(msgID byte, baseDN string, filter []byte) []byte {
	var req []byte
	req = append(req, berTLV(0x04, []byte(baseDN))...)             // baseObject
	req = append(req, 0x0a, 0x01, 0x00, 0x0a, 0x01, 0x00)          // scope, derefAliases
	req = append(req, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00)          // sizeLimit, timeLimit
	req = append(req, 0x01, 0x01, 0x00)                            // typesOnly
	req = append(req, filter...)                                   // filter
	req = append(req, 0x30, 0x00)                                  // attributes
	msg := append([]byte{0x02, 0x01, msgID}, berTLV(0x63, req)...) // LDAPMessage
	return berTLV(0x30, msg)
}

func nestedLDAPFilter(tag byte, depth int, inner []byte) []byte {
	headers := make([][]byte, 0, depth)
	size := len(inner)
	for i := 0; i < depth; i++ {
		h := berHeader(tag, size)
		headers = append(headers, h)
		size += len(h)
	}
	out := make([]byte, 0, size)
	for i := len(headers) - 1; i >= 0; i-- {
		out = append(out, headers[i]...)
	}
	return append(out, inner...)
}

func readLDAPBERPacket(t *testing.T, conn net.Conn) []byte {
	t.Helper()
	var hdr [2]byte
	_, err := io.ReadFull(conn, hdr[:])
	require.NoError(t, err)
	require.Equal(t, byte(0x30), hdr[0])

	length := int(hdr[1])
	var lenBytes []byte
	if hdr[1]&0x80 != 0 {
		n := int(hdr[1] & 0x7f)
		require.Greater(t, n, 0)
		require.LessOrEqual(t, n, 4)
		lenBytes = make([]byte, n)
		_, err = io.ReadFull(conn, lenBytes)
		require.NoError(t, err)
		length = 0
		for _, b := range lenBytes {
			length = (length << 8) | int(b)
		}
	}

	body := make([]byte, length)
	_, err = io.ReadFull(conn, body)
	require.NoError(t, err)

	packet := make([]byte, 0, 2+len(lenBytes)+len(body))
	packet = append(packet, hdr[:]...)
	packet = append(packet, lenBytes...)
	return append(packet, body...)
}

// A search with a base DN larger than 4 KiB must be accepted end-to-end and
// record its registered correlation id.
func TestLDAPSearchLargeBaseDNOverListener(t *testing.T) {
	addr, stored := startTestLDAPServer(t)

	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))

	baseDN := strings.Repeat("ou=pad,", 700) + "cn=d82ybn,dc=example,dc=com"
	require.Greater(t, len(baseDN), 4096)

	req := ldapSearchRequest(1, baseDN, berTLV(0x87, []byte("cn")))
	_, err = conn.Write(req)
	require.NoError(t, err)

	// Expect SearchResultEntry followed by SearchResultDone.
	_ = readLDAPBERPacket(t, conn)
	_ = readLDAPBERPacket(t, conn)

	require.Eventually(t, func() bool {
		return stored() == 1
	}, 2*time.Second, 10*time.Millisecond)
}

// Deeply nested filters must be rejected quickly without stalling the server.
func TestLDAPSearchDeepNestedFilterFailsFast(t *testing.T) {
	addr, stored := startTestLDAPServer(t)

	cases := []struct {
		name  string
		tag   byte
		inner []byte
	}{
		{name: "not-invalid", tag: 0xa2, inner: []byte{0x8f, 0x00}},
		{name: "not-valid", tag: 0xa2, inner: berTLV(0x87, []byte("cn"))},
		{name: "and-invalid", tag: 0xa0, inner: []byte{0x8f, 0x00}},
		{name: "or-invalid", tag: 0xa1, inner: []byte{0x8f, 0x00}},
	}

	// A filter that fits ldapMaxMessageSize (about 16 KiB) and is still far
	// deeper than goldap's nesting limit of 100.
	const depth = 4000
	plainSearch := ldapSearchRequest(2, "dc=example,dc=com", berTLV(0x87, []byte("cn")))

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
			require.NoError(t, err)
			defer func() { _ = conn.Close() }()
			require.NoError(t, conn.SetDeadline(time.Now().Add(2*time.Second)))

			deepSearch := ldapSearchRequest(1, "cn=d82ybn,dc=example,dc=com", nestedLDAPFilter(tc.tag, depth, tc.inner))
			require.LessOrEqual(t, len(deepSearch), ldapMaxMessageSize)
			start := time.Now()
			_, err = conn.Write(deepSearch)
			require.NoError(t, err)
			_, err = conn.Write(plainSearch)
			require.NoError(t, err)

			// The deeply nested search is dropped on decode; the follow-up plain
			// search must still be answered promptly.
			_ = readLDAPBERPacket(t, conn)
			_ = readLDAPBERPacket(t, conn)
			require.Less(t, time.Since(start), 2*time.Second)
			require.Equal(t, 0, stored())
		})
	}
}

// ldapStartTLSRequest is an extended request for the StartTLS operation.
func ldapStartTLSRequest(msgID byte) []byte {
	name := berTLV(0x80, []byte("1.3.6.1.4.1.1466.20037"))

	return berTLV(0x30, append([]byte{0x02, 0x01, msgID}, berTLV(0x77, name)...))
}

// ldapResult returns the result code and diagnostic message of a response
// that has the LDAPResult layout, which holds for every response used here
// but the search entry.
func ldapResult(t *testing.T, packet []byte) (int, string) {
	t.Helper()

	var message, msgID, protocolOp, resultCode, matchedDN, diag asn1.RawValue

	_, err := asn1.Unmarshal(packet, &message)
	require.NoError(t, err)
	rest, err := asn1.Unmarshal(message.Bytes, &msgID)
	require.NoError(t, err)
	_, err = asn1.Unmarshal(rest, &protocolOp)
	require.NoError(t, err)
	rest, err = asn1.Unmarshal(protocolOp.Bytes, &resultCode)
	require.NoError(t, err)
	rest, err = asn1.Unmarshal(rest, &matchedDN)
	require.NoError(t, err)
	_, err = asn1.Unmarshal(rest, &diag)
	require.NoError(t, err)
	require.Len(t, resultCode.Bytes, 1)

	return int(resultCode.Bytes[0]), string(diag.Bytes)
}

// dialLDAP connects to the server with a deadline for the whole exchange.
func dialLDAP(t *testing.T, addr string) net.Conn {
	t.Helper()

	var dialer net.Dialer

	conn, err := dialer.DialContext(t.Context(), "tcp", addr)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))

	return conn
}

// untrustingClientTLS accepts any server certificate.
func untrustingClientTLS() *tls.Config {
	return &tls.Config{InsecureSkipVerify: true} //nolint:gosec,exhaustruct,exhaustruct_v5 // self-signed test certificate
}

// clientHello returns the first flight of a TLS client handshake.
func clientHello(t *testing.T) []byte {
	t.Helper()

	client, peer := net.Pipe()
	defer func() { _ = peer.Close() }()

	go func() { _ = tls.Client(client, untrustingClientTLS()).HandshakeContext(t.Context()) }()

	buf := make([]byte, 16<<10)
	n, err := peer.Read(buf)
	require.NoError(t, err)

	_ = client.Close()

	return buf[:n]
}

var errNoCertificate = errors.New("no certificate available for '10.0.0.5'")

// A failed StartTLS handshake is answered in clear text, so its diagnostic
// must not carry the error: the TLS library names the local address of the
// socket in it.
func TestLDAPStartTLSHandshakeFailureHidesTheError(t *testing.T) {
	t.Parallel()

	addr, _ := startTestLDAPServerTLS(t, &tls.Config{ //nolint:exhaustruct,exhaustruct_v5 // only the failing hook matters
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return nil, errNoCertificate
		},
	})
	conn := dialLDAP(t, addr)

	_, err := conn.Write(ldapStartTLSRequest(1))
	require.NoError(t, err)

	code, _ := ldapResult(t, readLDAPBERPacket(t, conn))
	require.Equal(t, 0, code)

	_, err = conn.Write(clientHello(t))
	require.NoError(t, err)

	// The TLS alert comes before the LDAP reply.
	var alert [5]byte

	_, err = io.ReadFull(conn, alert[:])
	require.NoError(t, err)
	require.Equal(t, byte(0x15), alert[0])
	_, err = io.CopyN(io.Discard, conn, int64(alert[3])<<8|int64(alert[4]))
	require.NoError(t, err)

	code, diagnostic := ldapResult(t, readLDAPBERPacket(t, conn))
	require.Equal(t, 1, code, "operationsError")
	require.NotContains(t, diagnostic, "10.0.0.5")
}

// RFC 4511 section 4.14.1: a connection that already has TLS refuses
// StartTLS with operationsError, and stays usable.
func TestLDAPStartTLSRefusedWhenTLSIsEstablished(t *testing.T) {
	t.Parallel()

	addr, _ := startTestLDAPServerTLS(t, selfSignedTLSConfig(t))
	conn := dialLDAP(t, addr)

	_, err := conn.Write(ldapStartTLSRequest(1))
	require.NoError(t, err)

	code, _ := ldapResult(t, readLDAPBERPacket(t, conn))
	require.Equal(t, 0, code)

	tlsConn := tls.Client(conn, untrustingClientTLS())
	require.NoError(t, tlsConn.HandshakeContext(t.Context()))

	_, err = tlsConn.Write(ldapStartTLSRequest(2))
	require.NoError(t, err)

	code, _ = ldapResult(t, readLDAPBERPacket(t, tlsConn))
	require.Equal(t, 1, code, "operationsError")

	_, err = tlsConn.Write(ldapSearchRequest(3, "dc=example,dc=com", berTLV(0x87, []byte("cn"))))
	require.NoError(t, err)

	_ = readLDAPBERPacket(t, tlsConn) // the search entry
	code, _ = ldapResult(t, readLDAPBERPacket(t, tlsConn))
	require.Equal(t, 0, code, "search done")
}
