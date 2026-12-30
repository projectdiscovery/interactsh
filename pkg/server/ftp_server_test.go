package server

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestFTPDriverListenAddrHonorsListenIP(t *testing.T) {
	cases := []struct {
		name     string
		listenIP string
		port     int
		want     string
	}{
		{name: "empty listen ip", listenIP: "", port: 2121, want: ":2121"},
		{name: "ipv4 loopback", listenIP: "127.0.0.1", port: 2121, want: "127.0.0.1:2121"},
		{name: "ipv6 loopback", listenIP: "::1", port: 2121, want: "[::1]:2121"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := &ftpDriver{
				server: &FTPServer{options: &Options{ListenIP: tc.listenIP}},
				port:   tc.port,
			}
			settings, err := d.GetSettings()
			require.NoError(t, err)
			require.Equal(t, tc.want, settings.ListenAddr)
		})
	}
}

func allocateFreeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	port := ln.Addr().(*net.TCPAddr).Port
	require.NoError(t, ln.Close())
	return port
}

func generateSelfSignedTLSConfig(t *testing.T) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)

	cert := tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
	}
	return &tls.Config{
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return &cert, nil
		},
	}
}

func TestFTPServerListenAndServeWithDynamicTLSConfig(t *testing.T) {
	ftpPort := allocateFreeTCPPort(t)
	ftpsPort := allocateFreeTCPPort(t)

	opts := &Options{
		ListenIP:     "127.0.0.1",
		FtpPort:      ftpPort,
		FtpsPort:     ftpsPort,
		FTPDirectory: t.TempDir(),
		Stats:        &Metrics{},
	}

	srv, err := NewFTPServer(opts)
	require.NoError(t, err)
	require.Nil(t, srv.ftpsServer, "no static cert files were configured")

	ftpAlive := make(chan bool, 2)
	ftpsAlive := make(chan bool, 2)
	tlsCfg := generateSelfSignedTLSConfig(t)

	go srv.ListenAndServe(tlsCfg, ftpAlive, ftpsAlive)
	t.Cleanup(srv.Close)

	require.True(t, <-ftpAlive)
	require.True(t, <-ftpsAlive)

	addr := formatAddress("127.0.0.1", ftpsPort)
	var conn *tls.Conn
	require.Eventually(t, func() bool {
		c, dialErr := tls.DialWithDialer(
			&net.Dialer{Timeout: 500 * time.Millisecond},
			"tcp",
			addr,
			&tls.Config{InsecureSkipVerify: true},
		)
		if dialErr != nil {
			return false
		}
		conn = c
		return true
	}, 5*time.Second, 50*time.Millisecond, "FTPS listener did not accept TLS connection")
	defer func() { _ = conn.Close() }()

	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	line, err := bufio.NewReader(conn).ReadString('\n')
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(line, "220 "), "expected FTP welcome banner, got %q", line)
}
