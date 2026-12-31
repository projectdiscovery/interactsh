package server

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net"
	"net/textproto"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	ftpserver "github.com/fclairamb/ftpserverlib"        //nolint:depguard // the library under test
	"github.com/projectdiscovery/interactsh/pkg/storage" //nolint:depguard // a real store, as the other FTP tests use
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

// ftpTestClient is a control connection to a test server.
type ftpTestClient struct {
	*textproto.Conn

	raw net.Conn
}

// dialFTPTest connects to addr, over TLS when useTLS is set, and reads the
// banner.
func dialFTPTest(addr string, useTLS bool) (*ftpTestClient, error) {
	dialer := &net.Dialer{Timeout: 5 * time.Second} //nolint:exhaustruct,exhaustruct_v5 // stdlib struct

	raw, err := dialer.DialContext(context.Background(), "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("dial %s: %w", addr, err)
	}

	conn := raw
	if useTLS {
		//nolint:gosec,exhaustruct,exhaustruct_v5 // a self-signed test server
		conn = tls.Client(raw, &tls.Config{InsecureSkipVerify: true})
	}

	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	client := &ftpTestClient{Conn: textproto.NewConn(conn), raw: raw}

	_, _, err = client.ReadResponse(220)
	if err != nil {
		_ = raw.Close()

		return nil, fmt.Errorf("banner: %w", err)
	}

	return client, nil
}

func loginFTPTest(t *testing.T, addr string, useTLS bool) *ftpTestClient {
	t.Helper()

	client, err := dialFTPTest(addr, useTLS)
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })

	client.send(t, 331, "USER anonymous")
	client.send(t, 230, "PASS anonymous")

	return client
}

// send runs a command and returns the reply's text.
func (c *ftpTestClient) send(t *testing.T, code int, format string, args ...any) string {
	t.Helper()

	require.NoError(t, c.PrintfLine(format, args...))

	_, msg, err := c.ReadResponse(code)
	require.NoError(t, err, format)

	return msg
}

var passiveReply = regexp.MustCompile(`\((\d+),(\d+),(\d+),(\d+),(\d+),(\d+)\)|\|\|\|(\d+)\|`)

// passive sends PASV or EPSV and returns the port the reply gives.
func (c *ftpTestClient) passive(t *testing.T, command string) string {
	t.Helper()

	code := map[string]int{"PASV": 227, "EPSV": 229}[command]
	match := passiveReply.FindStringSubmatch(c.send(t, code, "%s", command))
	require.NotNil(t, match, command)

	if match[7] != "" {
		return match[7]
	}

	hi, _ := strconv.Atoi(match[5])
	lo, _ := strconv.Atoi(match[6])

	return strconv.Itoa(hi*256 + lo)
}

// startFTPTestServer serves FTP on loopback, and FTPS too when tlsConfig is
// set, and returns the addresses.
func startFTPTestServer(t *testing.T, srv *FTPServer, tlsConfig *tls.Config) (string, string) {
	t.Helper()

	var ftpAddr, ftpsAddr string

	ftpAlive := make(chan bool, 2)
	ftpsAlive := make(chan bool, 2)

	go srv.ListenAndServe(tlsConfig, ftpAlive, ftpsAlive)

	t.Cleanup(srv.Close)

	require.True(t, <-ftpAlive)
	require.Eventually(t, func() bool {
		ftpAddr = srv.ftpServer.Addr()

		return ftpAddr != ""
	}, 5*time.Second, 10*time.Millisecond)

	if tlsConfig == nil {
		return ftpAddr, ""
	}

	require.True(t, <-ftpsAlive)
	require.Eventually(t, func() bool {
		srv.mu.Lock()
		defer srv.mu.Unlock()

		ftpsAddr = srv.ftpsServer.Addr()

		return ftpsAddr != ""
	}, 5*time.Second, 10*time.Millisecond)

	return ftpAddr, ftpsAddr
}

func newFTPTestServer(t *testing.T) *FTPServer {
	t.Helper()

	store, err := storage.New(&storage.Options{EvictionTTL: time.Hour}) //nolint:exhaustruct,exhaustruct_v5 // defaults
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })

	require.NoError(t, store.SetID("token"))

	srv, err := NewFTPServer(&Options{ //nolint:exhaustruct,exhaustruct_v5 // only what FTP reads
		ListenIP:     "127.0.0.1",
		FTPDirectory: t.TempDir(),
		Storage:      store,
		Stats:        &Metrics{}, //nolint:exhaustruct,exhaustruct_v5 // counters
		Token:        "token",
	})
	require.NoError(t, err)

	return srv
}

// listening reports whether something accepts connections on a loopback port.
func listening(port string) bool {
	dialer := &net.Dialer{Timeout: time.Second} //nolint:exhaustruct,exhaustruct_v5 // stdlib struct

	conn, err := dialer.DialContext(context.Background(), "tcp", net.JoinHostPort("127.0.0.1", port))
	if err != nil {
		return false
	}

	_ = conn.Close()

	return true
}

// requireClosed fails the test unless nothing accepts connections on the port
// soon. The server may close a listener just after it replies.
func requireClosed(t *testing.T, port string) {
	t.Helper()

	require.Eventually(t, func() bool { return !listening(port) }, 5*time.Second, 10*time.Millisecond,
		"port %s is still bound", port)
}

// passiveBurst asks for passive mode 20 times, checks that only the last data
// port is still bound, and returns it.
func passiveBurst(t *testing.T, client *ftpTestClient) string {
	t.Helper()

	ports := make([]string, 0, 20)

	for range 10 {
		for _, command := range []string{"EPSV", "PASV"} {
			port := client.passive(t, command)
			ports = append(ports, port)
		}
	}

	last := ports[len(ports)-1]

	for _, port := range ports[:len(ports)-1] {
		if port != last {
			requireClosed(t, port)
		}
	}

	require.True(t, listening(last))

	return last
}

// A client that asks for passive mode again gets a new data port, so one
// connection holds one listener at most, and none once it is gone or its
// transfer never started.
//
//nolint:paralleltest // it asserts which loopback ports are bound, and parallel tests could reuse them
func TestFTPPassiveListenerPerConnection(t *testing.T) {
	srv := newFTPTestServer(t)
	addr, _ := startFTPTestServer(t, srv, nil)

	t.Run("closed by the client", func(t *testing.T) {
		client := loginFTPTest(t, addr, false)
		last := passiveBurst(t, client)

		client.send(t, 221, "QUIT")
		requireClosed(t, last)
	})

	t.Run("dropped by the client", func(t *testing.T) {
		client := loginFTPTest(t, addr, false)
		last := passiveBurst(t, client)

		// Linger 0 makes Close send a reset, as a crashed client does.
		tcp, ok := client.raw.(*net.TCPConn)
		require.True(t, ok)
		require.NoError(t, tcp.SetLinger(0))
		require.NoError(t, client.raw.Close())
		requireClosed(t, last)
	})

	t.Run("never connected to", func(t *testing.T) {
		lib := ftpserver.NewFtpServer(shortDataTimeout{&ftpDriver{ //nolint:exhaustruct,exhaustruct_v5 // plain FTP
			server: srv,
			fs:     srv.fs,
		}})
		require.NoError(t, lib.Listen())

		go func() { _ = lib.Serve() }()

		t.Cleanup(func() { _ = lib.Stop() })

		client := loginFTPTest(t, lib.Addr(), false)
		port := client.passive(t, "EPSV")

		require.NoError(t, client.PrintfLine("LIST"))

		_, _, err := client.ReadResponse(425)
		require.NoError(t, err)
		requireClosed(t, port)
	})
}

// shortDataTimeout is a driver whose data connections must arrive within a
// second.
type shortDataTimeout struct{ *ftpDriver }

func (d shortDataTimeout) GetSettings() (*ftpserver.Settings, error) {
	settings, err := d.ftpDriver.GetSettings()
	settings.ConnectionTimeout = 1

	return settings, err
}

// A flood of control connections waits in the accept queue instead of each
// binding its own data ports, on FTP and FTPS alike.
func TestFTPConnectionLimit(t *testing.T) {
	t.Parallel()

	srv := newFTPTestServer(t)
	srv.maxConns = 2
	ftpAddr, ftpsAddr := startFTPTestServer(t, srv, generateSelfSignedTLSConfig(t))

	for _, testCase := range []struct {
		name   string
		addr   string
		useTLS bool
	}{
		{name: "FTP", addr: ftpAddr, useTLS: false},
		{name: "FTPS", addr: ftpsAddr, useTLS: true},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			first := loginFTPTest(t, testCase.addr, testCase.useTLS)
			loginFTPTest(t, testCase.addr, testCase.useTLS)

			waiting := make(chan error, 1)

			go func() {
				client, err := dialFTPTest(testCase.addr, testCase.useTLS)
				if err == nil {
					_ = client.Close()
				}

				waiting <- err
			}()

			select {
			case err := <-waiting:
				t.Fatalf("a third connection was served while two were open: %v", err)
			case <-time.After(300 * time.Millisecond):
			}

			require.NoError(t, first.Close())

			select {
			case err := <-waiting:
				require.NoError(t, err)
			case <-time.After(5 * time.Second):
				t.Fatal("the waiting connection was not served after a slot closed")
			}
		})
	}
}

// Stop must not wait for a slot: a server whose slots are all taken still
// shuts down.
func TestFTPStopWithConnectionsAtLimit(t *testing.T) {
	t.Parallel()

	srv := newFTPTestServer(t)
	srv.maxConns = 1

	ftpAlive := make(chan bool, 2)
	done := make(chan struct{})

	go func() {
		srv.ListenAndServe(nil, ftpAlive, make(chan bool, 1))
		close(done)
	}()

	require.True(t, <-ftpAlive)

	var addr string

	require.Eventually(t, func() bool {
		addr = srv.ftpServer.Addr()

		return addr != ""
	}, 5*time.Second, 10*time.Millisecond)

	loginFTPTest(t, addr, false)

	go func() {
		client, err := dialFTPTest(addr, false)
		if err == nil {
			_ = client.Close()
		}
	}()

	time.Sleep(100 * time.Millisecond) // let the second connection queue
	srv.Close()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("ListenAndServe did not return after Close")
	}

	require.Empty(t, ftpAlive, "a clean stop must not report a failure")
}

// ftpserverlib starts the TLS handshake by writing the banner, before it arms
// any timeout. Without a deadline of its own, a client that connects to FTPS
// and sends nothing would keep its slot for good.
func TestFTPSSilentClientReleasesSlot(t *testing.T) {
	t.Parallel()

	srv := newFTPTestServer(t)
	srv.maxConns = 1
	srv.handshakeTimeout = 500 * time.Millisecond
	_, ftpsAddr := startFTPTestServer(t, srv, generateSelfSignedTLSConfig(t))

	var dialer net.Dialer

	silent, err := dialer.DialContext(context.Background(), "tcp", ftpsAddr)
	require.NoError(t, err)
	t.Cleanup(func() { _ = silent.Close() })

	client, err := dialFTPTest(ftpsAddr, true)
	require.NoError(t, err, "the slot of a client that never spoke must free up")
	t.Cleanup(func() { _ = client.Close() })

	// The handshake deadline gives way to the idle timeout once a command is read.
	client.send(t, 200, "NOOP")
	time.Sleep(2 * srv.handshakeTimeout)
	client.send(t, 200, "NOOP")
}

// requireFreePorts fails the test when something still holds a loopback port.
func requireFreePorts(t *testing.T, ports ...int) {
	t.Helper()

	var lc net.ListenConfig

	for _, port := range ports {
		ln, err := lc.Listen(context.Background(), "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
		require.NoError(t, err, "port %d is bound", port)
		require.NoError(t, ln.Close())
	}
}

// Close must leave no port of the server open, however it interleaves with
// ListenAndServe, and ListenAndServe must return afterwards without reporting
// the stop as a failure. A parallel test could take a port that this one just
// released, so it runs alone.
func TestFTPCloseStopsEveryPort(t *testing.T) { //nolint:paralleltest // see above
	scenarios := []struct {
		name string
		// closeFirst closes the server before ListenAndServe starts.
		closeFirst bool
		// waitAlive closes it only after both ports reported alive. Otherwise
		// nothing reads the alive channels, which have no buffer, as in
		// interactsh-server: a report must not outlive Close.
		waitAlive bool
		closes    int
	}{
		{name: "before ListenAndServe", closeFirst: true, waitAlive: false, closes: 1},
		{name: "twice before ListenAndServe", closeFirst: true, waitAlive: false, closes: 2},
		{name: "while ListenAndServe starts", closeFirst: false, waitAlive: false, closes: 1},
		{name: "after the ports are alive", closeFirst: false, waitAlive: true, closes: 1},
		{name: "twice after the ports are alive", closeFirst: false, waitAlive: true, closes: 2},
	}

	for _, scenario := range scenarios { //nolint:paralleltest // see above
		t.Run(scenario.name, func(t *testing.T) {
			// One run can pass by luck, so the interleaving repeats.
			for range 20 {
				runFTPCloseScenario(t, scenario.closeFirst, scenario.waitAlive, scenario.closes)
			}
		})
	}
}

func runFTPCloseScenario(t *testing.T, closeFirst, waitAlive bool, closes int) {
	t.Helper()

	ports := []int{allocateFreeTCPPort(t), allocateFreeTCPPort(t)}

	srv, err := NewFTPServer(&Options{ //nolint:exhaustruct,exhaustruct_v5 // only what FTP reads
		ListenIP:     "127.0.0.1",
		FtpPort:      ports[0],
		FtpsPort:     ports[1],
		FTPDirectory: t.TempDir(),
		Stats:        &Metrics{}, //nolint:exhaustruct,exhaustruct_v5 // counters
	})
	require.NoError(t, err)

	size := 0
	if waitAlive {
		size = 2
	}

	ftpAlive, ftpsAlive := make(chan bool, size), make(chan bool, size)
	done := make(chan struct{})
	tlsConfig := generateSelfSignedTLSConfig(t)
	closeServer := func() {
		for range closes {
			srv.Close()
		}
	}

	if closeFirst {
		closeServer()
	}

	go func() {
		srv.ListenAndServe(tlsConfig, ftpAlive, ftpsAlive)
		close(done)
	}()

	if waitAlive {
		require.True(t, <-ftpAlive)
		require.True(t, <-ftpsAlive)
	}

	if !closeFirst {
		closeServer()
	}

	requireFreePorts(t, ports...)

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("ListenAndServe did not return after Close")
	}

	requireFreePorts(t, ports...)

	if waitAlive {
		require.Empty(t, ftpAlive, "a stop must not report a failure")
		require.Empty(t, ftpsAlive, "a stop must not report a failure")
	}
}
