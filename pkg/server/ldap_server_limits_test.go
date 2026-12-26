package server

import (
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestLDAPServerLimits(t *testing.T) {
	srv, err := NewLDAPServer(&Options{Stats: &Metrics{}}, false)
	require.NoError(t, err)
	require.Equal(t, ldapTimeout, srv.server.ReadTimeout)
	require.Equal(t, ldapTimeout, srv.server.WriteTimeout)
	require.Equal(t, ldapMaxMessageSize, srv.server.MaxMessageSize)
}

// A message longer than ldapMaxMessageSize is refused before its body is
// read or decoded: the server closes the connection without a response.
func TestLDAPMessageSizeLimit(t *testing.T) {
	addr, _ := startTestLDAPServer(t)

	// A flat AND of present filters, the shape whose filter string costs
	// time and memory quadratic in its width to build.
	wideFilter := func(children int) []byte {
		return berTLV(0xa0, []byte(strings.Repeat("\x87\x01a", children)))
	}
	cases := []struct {
		name     string
		request  []byte
		answered bool
	}{
		{name: "search under the limit is answered", request: ldapSearchRequest(1, "dc="+strings.Repeat("a", 1000), berTLV(0x87, []byte("cn"))), answered: true},
		{name: "base DN over the limit is refused", request: ldapSearchRequest(1, "dc="+strings.Repeat("a", ldapMaxMessageSize), berTLV(0x87, []byte("cn"))), answered: false},
		{name: "wide filter over the limit is refused", request: ldapSearchRequest(1, "dc=example", wideFilter(ldapMaxMessageSize)), answered: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			conn, err := net.DialTimeout("tcp", addr, time.Second)
			require.NoError(t, err)
			defer func() { _ = conn.Close() }()

			_, err = conn.Write(tc.request)
			require.NoError(t, err)

			require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
			buf := make([]byte, 1)
			_, err = conn.Read(buf)
			if tc.answered {
				require.NoError(t, err)
				require.Equal(t, byte(0x30), buf[0], "expected an LDAP message in response")
				return
			}
			require.Error(t, err, "expected the server to close the connection without a response")
			var netErr net.Error
			require.False(t, errors.As(err, &netErr) && netErr.Timeout(), "expected the server to close the connection, not to wait: %v", err)
		})
	}
}
