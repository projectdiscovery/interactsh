package server

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	mathrand "math/rand"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/projectdiscovery/interactsh/pkg/storage"
	"github.com/rs/xid"
	"github.com/stretchr/testify/require"
)

func TestHttpProtocol(t *testing.T) {
	t.Run("plaintext", func(t *testing.T) {
		r := httptest.NewRequest("GET", "http://example.com/", nil)
		require.Equal(t, "http", httpProtocol(r))
	})
	t.Run("tls", func(t *testing.T) {
		r := httptest.NewRequest("GET", "https://example.com/", nil)
		r.TLS = &tls.ConnectionState{}
		require.Equal(t, "https", httpProtocol(r))
	})
}

func TestWildcardHTTPSRequestWithPortIsStoredAsRootTLDInteraction(t *testing.T) {
	store := newTestStorage(t)
	require.NoError(t, store.SetID("example.com"))

	h, err := NewHTTPServer(&Options{
		Domains:                  []string{"example.com"},
		Storage:                  store,
		RootTLD:                  true,
		OriginURL:                "*",
		CorrelationIdLength:      3,
		CorrelationIdNonceLength: 3,
		Stats:                    &Metrics{},
	})
	require.NoError(t, err)

	req := httptest.NewRequest(http.MethodGet, "https://abc123.example.com:443/", nil)
	req.Host = "abc123.example.com:443"
	w := httptest.NewRecorder()

	h.tlsserver.Handler.ServeHTTP(w, req)

	require.Equal(t, http.StatusOK, w.Code)
	interactions, err := store.GetInteractionsWithIdForConsumer("example.com", "consumer")
	require.NoError(t, err)
	require.Len(t, interactions, 1)

	var interaction Interaction
	require.NoError(t, json.Unmarshal([]byte(interactions[0]), &interaction))
	require.Equal(t, "https", interaction.Protocol)
	require.Equal(t, "abc123.example.com:443", interaction.UniqueID)
	require.Equal(t, "abc123.example.com:443", interaction.FullId)
}

func TestWriteResponseFromDynamicRequest(t *testing.T) {
	t.Run("status", func(t *testing.T) {
		req := httptest.NewRequest("GET", "http://example.com/?status=404", nil)
		w := httptest.NewRecorder()
		writeResponseFromDynamicRequest(w, req)

		resp := w.Result()
		require.Equal(t, http.StatusNotFound, resp.StatusCode, "could not get correct result")
	})
	t.Run("invalid status", func(t *testing.T) {
		for _, status := range []string{"abc", "0", "99", "1000", "-5"} {
			req := httptest.NewRequest("GET", "http://example.com/?status="+status+"&body=ok", nil)
			w := httptest.NewRecorder()
			require.NotPanics(t, func() { writeResponseFromDynamicRequest(w, req) }, status)
			require.Equal(t, http.StatusOK, w.Result().StatusCode, status)
		}
	})
	t.Run("delay", func(t *testing.T) {
		req := httptest.NewRequest("GET", "http://example.com/?delay=1", nil)
		w := httptest.NewRecorder()
		now := time.Now()
		writeResponseFromDynamicRequest(w, req)
		took := time.Since(now)

		require.Greater(t, took, 1*time.Second, "could not get correct delay")
	})
	t.Run("body", func(t *testing.T) {
		req := httptest.NewRequest("GET", "http://example.com/?body=this+is+example+body", nil)
		w := httptest.NewRecorder()
		writeResponseFromDynamicRequest(w, req)

		resp := w.Result()
		body, _ := io.ReadAll(resp.Body)
		require.Equal(t, "this is example body", string(body), "could not get correct result")
	})

	t.Run("b64_body", func(t *testing.T) {
		req := httptest.NewRequest("GET", "http://example.com/?b64_body=dGhpcyBpcyBleGFtcGxlIGJvZHk=", nil)
		w := httptest.NewRecorder()
		writeResponseFromDynamicRequest(w, req)

		resp := w.Result()
		body, _ := io.ReadAll(resp.Body)
		require.Equal(t, "this is example body", string(body), "could not get correct result")
	})
	t.Run("header", func(t *testing.T) {
		req := httptest.NewRequest("GET", "http://example.com/?header=Key:value&header=Test:Another", nil)
		w := httptest.NewRecorder()
		writeResponseFromDynamicRequest(w, req)

		resp := w.Result()
		require.Equal(t, resp.Header.Get("Key"), "value", "could not get correct result")
		require.Equal(t, resp.Header.Get("Test"), "Another", "could not get correct result")
	})
}

func TestSessionTotalMetric(t *testing.T) {
	stats := &Metrics{}
	removed := make(chan struct{})
	closeOnce := sync.Once{}

	store, err := storage.New(&storage.Options{
		EvictionTTL: 5 * time.Minute,
		OnRemoval: func() {
			atomic.AddInt64(&stats.Sessions, -1)
			closeOnce.Do(func() { close(removed) })
		},
	})
	require.NoError(t, err)
	defer func() { _ = store.Close() }()

	h := &HTTPServer{
		options: &Options{
			Storage:                  store,
			Stats:                    stats,
			CorrelationIdLength:      20,
			CorrelationIdNonceLength: 13,
		},
	}

	// Generate a client key pair and registration payload.
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	pubBytes, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	require.NoError(t, err)
	pubPem := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubBytes})
	pubB64 := base64.StdEncoding.EncodeToString(pubPem)

	correlationID := xid.New().String()
	secretKey := uuid.New().String()

	// --- Register ---
	regBody, err := json.Marshal(&RegisterRequest{
		PublicKey:     pubB64,
		SecretKey:     secretKey,
		CorrelationID: correlationID,
	})
	require.NoError(t, err)
	req := httptest.NewRequest("POST", "/register", bytes.NewReader(regBody))
	w := httptest.NewRecorder()
	h.registerHandler(w, req)
	require.Equal(t, http.StatusOK, w.Code)

	require.Equal(t, int64(1), atomic.LoadInt64(&stats.Sessions), "sessions should be 1 after register")
	require.Equal(t, int64(1), atomic.LoadInt64(&stats.SessionsTotal), "sessions_total should be 1 after register")

	// --- Deregister ---
	deregBody, err := json.Marshal(&DeregisterRequest{
		SecretKey:     secretKey,
		CorrelationID: correlationID,
	})
	require.NoError(t, err)
	req = httptest.NewRequest("POST", "/deregister", bytes.NewReader(deregBody))
	w = httptest.NewRecorder()
	h.deregisterHandler(w, req)
	require.Equal(t, http.StatusOK, w.Code)

	select {
	case <-removed:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for OnRemoval callback")
	}

	require.Equal(t, int64(0), atomic.LoadInt64(&stats.Sessions), "sessions should be 0 after deregister")
	require.Equal(t, int64(1), atomic.LoadInt64(&stats.SessionsTotal), "sessions_total should remain 1 after deregister")
}

func TestDecodeB64BodyPath(t *testing.T) {
	example := "this is example body"
	exampleB64 := base64.StdEncoding.EncodeToString([]byte(example))
	slashPayload := []byte{0xff, 0xff, 0xff}
	slashB64 := base64.StdEncoding.EncodeToString(slashPayload)
	require.Equal(t, "////", slashB64)
	plusPayload := []byte{0xfb}
	plusB64 := base64.StdEncoding.EncodeToString(plusPayload)
	require.Contains(t, plusB64, "+")

	tests := []struct {
		name string
		path string
		want []byte
	}{
		{name: "trailing slash", path: "/b64_body:" + exampleB64 + "/", want: []byte(example)},
		{name: "no trailing slash", path: "/b64_body:" + exampleB64, want: []byte(example)},
		{name: "uppercase prefix", path: "/B64_BODY:" + exampleB64 + "/", want: []byte(example)},
		{name: "empty payload", path: "/b64_body:", want: []byte{}},
		{name: "slash in payload", path: "/b64_body:" + slashB64, want: slashPayload},
		{name: "slash in payload with terminator", path: "/b64_body:" + slashB64 + "/", want: slashPayload},
		{name: "plus in payload", path: "/b64_body:" + plusB64, want: plusPayload},
		{name: "unrelated path", path: "/other", want: nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.NotPanics(t, func() {
				require.Equal(t, tt.want, decodeB64BodyPath(tt.path))
			})
		})
	}
}

func TestWriteResponseFromDynamicRequestB64Path(t *testing.T) {
	example := "this is example body"
	exampleB64 := base64.StdEncoding.EncodeToString([]byte(example))
	slashPayload := []byte{0xff, 0xff, 0xff}
	slashB64 := base64.StdEncoding.EncodeToString(slashPayload)

	tests := []struct {
		name string
		path string
		want []byte
	}{
		{name: "trailing slash", path: "/b64_body:" + exampleB64 + "/", want: []byte(example)},
		{name: "no trailing slash", path: "/b64_body:" + exampleB64, want: []byte(example)},
		{name: "uppercase prefix", path: "/B64_BODY:" + exampleB64 + "/", want: []byte(example)},
		{name: "empty payload", path: "/b64_body:", want: []byte{}},
		{name: "slash in payload", path: "/b64_body:" + slashB64, want: slashPayload},
		{name: "slash in payload with terminator", path: "/b64_body:" + slashB64 + "/", want: slashPayload},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
			req.URL.Path = tt.path
			w := httptest.NewRecorder()
			require.NotPanics(t, func() {
				writeResponseFromDynamicRequest(w, req)
			})
			body, err := io.ReadAll(w.Result().Body)
			require.NoError(t, err)
			require.Equal(t, tt.want, body)
		})
	}
}

// A request is encoded and stored once per unique id it names, for at most
// maxRequestInteractions unique ids, and never for ids of no session.
func TestHTTPInteractionStoredOncePerUniqueID(t *testing.T) {
	const (
		id     = "c6rj61aciaeutn2ae680"
		nonce  = "cg5ugboyyyyyn"
		domain = "example.com"
	)
	uniqueIDs := testUniqueIDs(id+"cg5ugboyyyy", 100)
	suffix := "." + id + nonce + "." + domain
	longHost := testIDShapedText(maxHostLength-len(suffix)) + suffix
	cases := []struct {
		name           string
		host           string
		body           string
		scanEverywhere bool
		expectStored   int
	}{
		{name: "single id", host: id + nonce + "." + domain, expectStored: 1},
		{name: "id with a port", host: id + nonce + "." + domain + ":8080", expectStored: 1},
		{name: "same id in several labels", host: strings.Repeat(id+nonce+".", 5) + domain, expectStored: 1},
		{name: "same correlation id with different nonces", host: uniqueIDs[0] + "." + uniqueIDs[1] + "." + domain, expectStored: 2},
		{name: "id at the end of a 253-byte host", host: longHost, expectStored: 1},
		{name: "id at the end of a 253-byte host with a trailing dot", host: longHost + ".", expectStored: 1},
		{name: "unregistered id-shaped label", host: strings.Repeat("a", 63) + "." + domain, expectStored: 0},
		{name: "scan everywhere, same id in the body", host: domain, body: strings.Repeat(id+nonce+"\n", 5), scanEverywhere: true, expectStored: 1},
		{name: "scan everywhere, more unique ids than the cap", host: domain, body: strings.Join(uniqueIDs, "\n"), scanEverywhere: true, expectStored: maxRequestInteractions},
		{name: "scan everywhere, unregistered id-shaped body", host: domain, body: strings.Repeat("a", 4096), scanEverywhere: true, expectStored: 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := &countingStorage{Storage: newTestStorage(t)}
			registerTestKey(t, store, id)

			h, err := NewHTTPServer(&Options{
				Domains:                  []string{domain},
				Storage:                  store,
				ScanEverywhere:           tc.scanEverywhere,
				OriginURL:                "*",
				CorrelationIdLength:      20,
				CorrelationIdNonceLength: 13,
				Stats:                    &Metrics{},
			})
			require.NoError(t, err)

			req := httptest.NewRequest(http.MethodPost, "http://"+domain+"/", strings.NewReader(tc.body))
			req.Host = tc.host
			h.nontlsserver.Handler.ServeHTTP(httptest.NewRecorder(), req)

			interactions, _, err := store.GetInteractions(id, "secret")
			require.NoError(t, err)
			require.Len(t, interactions, tc.expectStored)
			require.EqualValues(t, tc.expectStored, store.added.Load(), "interactions encoded for ids that are not stored")
		})
	}
}

// A request costs at most maxRequestLookups correlation id lookups for windows
// inside longer tokens and as many for whole tokens, and a Host longer than a
// host name can be is not scanned.
func TestHTTPInteractionLookupsBounded(t *testing.T) {
	const (
		id     = "c6rj61aciaeutn2ae680"
		nonce  = "cg5ugboyyyyyn"
		domain = "example.com"
	)
	text := testIDShapedText(33*300 + 65536)
	tokens := strings.Join(testIDShapedTokens(text[:33*300], 33), " ")
	cases := []struct {
		name           string
		host           string
		body           string
		scanEverywhere bool
		expectStored   int
		expectCalls    int
	}{
		{name: "host longer than 253 bytes", host: id + nonce + "." + testIDShapedText(4096) + "." + domain, expectStored: 0, expectCalls: 0},
		{name: "scan everywhere, id-shaped body", host: domain, body: id + nonce + "\n" + tokens + "\n" + text[33*300:], scanEverywhere: true, expectStored: 1, expectCalls: 2*maxRequestLookups + 1},
		{name: "scan everywhere, one unregistered id repeated", host: domain, body: strings.Repeat("a", 4096), scanEverywhere: true, expectStored: 0, expectCalls: 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := &countingStorage{Storage: newTestStorage(t)}
			registerTestKey(t, store, id)

			h, err := NewHTTPServer(&Options{
				Domains:                  []string{domain},
				Storage:                  store,
				ScanEverywhere:           tc.scanEverywhere,
				OriginURL:                "*",
				CorrelationIdLength:      20,
				CorrelationIdNonceLength: 13,
				Stats:                    &Metrics{},
			})
			require.NoError(t, err)

			req := httptest.NewRequest(http.MethodPost, "http://"+domain+"/", strings.NewReader(tc.body))
			req.Host = tc.host
			h.nontlsserver.Handler.ServeHTTP(httptest.NewRecorder(), req)

			interactions, _, err := store.GetInteractions(id, "secret")
			require.NoError(t, err)
			require.Len(t, interactions, tc.expectStored)
			require.EqualValues(t, tc.expectCalls, store.calls(), "storage calls")
		})
	}
}

// With -scan-everywhere, a long hex or base64 value spends the lookups of
// windows inside a token, not those of an id that is a token of its own.
func TestHTTPInteractionStoredAfterHexBlob(t *testing.T) {
	const (
		id     = "c6rj61aciaeutn2ae680"
		nonce  = "cg5ugboyyyyyn"
		domain = "example.com"
	)
	blob := make([]byte, 32768)
	_, err := mathrand.New(mathrand.NewSource(1)).Read(blob)
	require.NoError(t, err)
	cases := []struct {
		name string
		file string
	}{
		{name: "hex, 4,096 characters", file: hex.EncodeToString(blob[:2048])},
		{name: "base64, 43,692 characters", file: base64.StdEncoding.EncodeToString(blob)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := &countingStorage{Storage: newTestStorage(t)}
			registerTestKey(t, store, id)

			h, err := NewHTTPServer(&Options{
				Domains:                  []string{domain},
				Storage:                  store,
				ScanEverywhere:           true,
				OriginURL:                "*",
				CorrelationIdLength:      20,
				CorrelationIdNonceLength: 13,
				Stats:                    &Metrics{},
			})
			require.NoError(t, err)

			body := `{"file":"` + tc.file + `","callback":"http://` + id + nonce + "." + domain + `/"}`
			req := httptest.NewRequest(http.MethodPost, "http://"+domain+"/api/save", strings.NewReader(body))
			h.nontlsserver.Handler.ServeHTTP(httptest.NewRecorder(), req)

			interactions, _, err := store.GetInteractions(id, "secret")
			require.NoError(t, err)
			require.Len(t, interactions, 1)
		})
	}
}

func TestRegisterHandler_CorrelationIDValidation(t *testing.T) {
	store, err := storage.New(&storage.Options{
		EvictionTTL: 5 * time.Minute,
	})
	require.NoError(t, err)
	defer func() { _ = store.Close() }()

	stats := &Metrics{}
	h := &HTTPServer{
		options: &Options{
			Storage:             store,
			Stats:               stats,
			CorrelationIdLength: 20,
		},
	}

	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	pubBytes, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	require.NoError(t, err)
	pubPem := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubBytes})
	pubB64 := base64.StdEncoding.EncodeToString(pubPem)
	secretKey := uuid.New().String()

	tests := []struct {
		name          string
		correlationID string
		wantStatus    int
	}{
		{
			name:          "valid lowercase xid",
			correlationID: "c6rj61aciaeutn2ae680",
			wantStatus:    http.StatusOK,
		},
		{
			name:          "uppercase rejected (#1490)",
			correlationID: "C6RJ61ACIAEUTN2AE680",
			wantStatus:    http.StatusBadRequest,
		},
		{
			name:          "character w rejected outside xid alphabet (#1490)",
			correlationID: "c6rj61aciaeutn2ae68w",
			wantStatus:    http.StatusBadRequest,
		},
		{
			name:          "character z rejected outside xid alphabet",
			correlationID: "c6rj61aciaeutn2ae68z",
			wantStatus:    http.StatusBadRequest,
		},
		{
			name:          "too short length rejected",
			correlationID: "short",
			wantStatus:    http.StatusBadRequest,
		},
		{
			name:          "too long length rejected",
			correlationID: "c6rj61aciaeutn2ae680123",
			wantStatus:    http.StatusBadRequest,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			regBody, err := json.Marshal(&RegisterRequest{
				PublicKey:     pubB64,
				SecretKey:     secretKey,
				CorrelationID: tt.correlationID,
			})
			require.NoError(t, err)

			req := httptest.NewRequest("POST", "/register", bytes.NewReader(regBody))
			w := httptest.NewRecorder()
			h.registerHandler(w, req)
			require.Equal(t, tt.wantStatus, w.Code)
		})
	}
}

func TestCheckToken(t *testing.T) {
	t.Parallel()

	const token = "s3cret-Token"

	tests := []struct {
		name   string
		auth   bool
		token  string
		header string
		want   bool
	}{
		{"auth off takes no header", false, "", "", true},
		{"auth off ignores a wrong header", false, "secret", "other", true},
		{"exact", true, token, "s3cret-Token", true},
		{"case is significant", true, token, "S3CRET-token", false},
		{"shorter", true, token, "s3cret-Toke", false},
		{"longer", true, token, "s3cret-Token!", false},
		{"non-ascii", true, token, "s3cret-Tokén", false},
		{"no header", true, token, "", false},
		{"empty token and empty header", true, "", "", true},
		{"empty token and a header", true, "", "x", false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			//nolint:exhaustruct,exhaustruct_v5 // only the auth fields are read
			srv := &HTTPServer{options: &Options{Auth: test.auth, Token: test.token}}
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/poll", nil)

			if test.header != "" {
				req.Header.Set("Authorization", test.header)
			}

			require.Equal(t, test.want, srv.checkToken(req))
		})
	}
}
