package storage

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"encoding/json"
	"github.com/google/uuid"
	"github.com/rs/xid"
	"github.com/stretchr/testify/require"
)

// interaction mirrors server.Interaction to avoid circular import
type interaction struct {
	Protocol      string              `json:"protocol"`
	UniqueID      string              `json:"unique-id"`
	FullId        string              `json:"full-id"`
	QType         string              `json:"q-type,omitempty"`
	RawRequest    string              `json:"raw-request,omitempty"`
	RawResponse   string              `json:"raw-response,omitempty"`
	SMTPFrom      string              `json:"smtp-from,omitempty"`
	RemoteAddress string              `json:"remote-address"`
	Timestamp     time.Time           `json:"timestamp"`
	AsnInfo       []map[string]string `json:"asninfo,omitempty"`
}

// Realistic DNS message dump (from miekg/dns String() output)
const dnsRequest = `;; opcode: QUERY, status: NOERROR, id: 12345
;; flags: rd; QUERY: 1, ANSWER: 0, AUTHORITY: 0, ADDITIONAL: 1

;; OPT PSEUDOSECTION:
; EDNS: version 0; flags: ; udp: 4096

;; QUESTION SECTION:
;abc123def456ghi.oast.fun.	IN	 A
`

const dnsResponse = `;; opcode: QUERY, status: NOERROR, id: 12345
;; flags: qr aa rd; QUERY: 1, ANSWER: 1, AUTHORITY: 2, ADDITIONAL: 2

;; QUESTION SECTION:
;abc123def456ghi.oast.fun.	IN	 A

;; ANSWER SECTION:
abc123def456ghi.oast.fun.	3600	IN	A	1.2.3.4

;; AUTHORITY SECTION:
oast.fun.	3600	IN	NS	ns1.oast.fun.
oast.fun.	3600	IN	NS	ns2.oast.fun.

;; ADDITIONAL SECTION:
ns1.oast.fun.	3600	IN	A	1.2.3.4
ns2.oast.fun.	3600	IN	A	1.2.3.4
`

// generateRSAKeyPair returns a test RSA private key and its base64-encoded public PEM.

// waitFor polls cond until it holds or the deadline passes.
//
// A fixed time.Sleep against a short EvictionTTL races the scheduler: on a
// loaded machine the expiry, or the cache's asynchronous removal callback, has
// not run yet when the assertion does, and the test fails on an implementation
// that is right. Polling waits exactly as long as the work takes.
func waitFor(t *testing.T, timeout time.Duration, cond func() bool, format string, args ...any) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		if cond() {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf(format, args...)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func generateRSAKeyPair(t *testing.T) (*rsa.PrivateKey, string) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	pubBytes, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	require.NoError(t, err)
	pubPem := pem.EncodeToMemory(&pem.Block{Type: "RSA PUBLIC KEY", Bytes: pubBytes})
	return priv, base64.StdEncoding.EncodeToString(pubPem)
}

// clientDecrypt decrypts interaction payload data using the client RSA private key.
func clientDecrypt(t *testing.T, priv *rsa.PrivateKey, aesKeyEncrypted string, cipherData string) []byte {
	t.Helper()
	decodedKey, err := base64.StdEncoding.DecodeString(aesKeyEncrypted)
	require.NoError(t, err)
	keyPlaintext, err := rsa.DecryptOAEP(sha256.New(), rand.Reader, priv, decodedKey, nil)
	require.NoError(t, err)
	cipherText, err := base64.StdEncoding.DecodeString(cipherData)
	require.NoError(t, err)
	require.Greater(t, len(cipherText), aes.BlockSize)
	iv := cipherText[:aes.BlockSize]
	cipherText = cipherText[aes.BlockSize:]
	block, err := aes.NewCipher(keyPlaintext)
	require.NoError(t, err)
	stream := cipher.NewCTR(block, iv)
	decoded := make([]byte, len(cipherText))
	stream.XORKeyStream(decoded, cipherText)
	return decoded
}

// TestFullRoundTripInMemory verifies storing and retrieving encrypted interactions in memory.
func TestFullRoundTripInMemory(t *testing.T) {
	mem, err := New(&Options{EvictionTTL: 1 * time.Hour})
	require.NoError(t, err)
	defer func() {
		_ = mem.Close()
	}()

	priv, pubKeyB64 := generateRSAKeyPair(t)
	secret := uuid.New().String()
	correlationID := xid.New().String()

	err = mem.SetIDPublicKey(correlationID, secret, pubKeyB64)
	require.NoError(t, err)

	// Create and store 3 DNS interactions (like dns_server.go does)
	for i := 0; i < 3; i++ {
		inter := &interaction{
			Protocol:      "dns",
			UniqueID:      "abc123def456ghi",
			FullId:        "abc123def456ghi.oast.fun",
			QType:         "A",
			RawRequest:    dnsRequest,
			RawResponse:   dnsResponse,
			RemoteAddress: "10.0.0.1",
			Timestamp:     time.Now(),
		}
		data, err := json.Marshal(inter)
		require.NoError(t, err, "encode interaction %d", i)

		err = mem.AddInteraction(correlationID, data)
		require.NoError(t, err, "add interaction %d", i)
	}

	// Retrieve
	data, aesKey, err := mem.GetInteractions(correlationID, secret)
	require.NoError(t, err)
	require.Len(t, data, 3)

	// Decrypt and unmarshal each (like client.go does)
	for i, d := range data {
		plaintext := clientDecrypt(t, priv, aesKey, d)
		result := &interaction{}
		err = json.Unmarshal(plaintext, result)
		require.NoError(t, err, "unmarshal interaction %d: plaintext=%q", i, string(plaintext[:min(len(plaintext), 100)]))
		require.Equal(t, "dns", result.Protocol)
		require.Equal(t, "abc123def456ghi", result.UniqueID)
		require.Equal(t, dnsRequest, result.RawRequest)
		require.Equal(t, dnsResponse, result.RawResponse)
	}
}

// TestFullRoundTripDisk verifies storing and retrieving encrypted interactions on disk.
func TestFullRoundTripDisk(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "interactsh-test-*")
	require.NoError(t, err)
	defer func() {
		_ = os.RemoveAll(tmpDir)
	}()

	db, err := New(&Options{EvictionTTL: 1 * time.Hour, DbPath: tmpDir})
	require.NoError(t, err)
	defer func() {
		_ = db.Close()
	}()

	priv, pubKeyB64 := generateRSAKeyPair(t)
	secret := uuid.New().String()
	correlationID := xid.New().String()

	err = db.SetIDPublicKey(correlationID, secret, pubKeyB64)
	require.NoError(t, err)

	// Create and store 3 DNS interactions
	for i := 0; i < 3; i++ {
		inter := &interaction{
			Protocol:      "dns",
			UniqueID:      "abc123def456ghi",
			FullId:        "abc123def456ghi.oast.fun",
			QType:         "A",
			RawRequest:    dnsRequest,
			RawResponse:   dnsResponse,
			RemoteAddress: "10.0.0.1",
			Timestamp:     time.Now(),
		}
		data, err := json.Marshal(inter)
		require.NoError(t, err, "encode interaction %d", i)

		err = db.AddInteraction(correlationID, data)
		require.NoError(t, err, "add interaction %d", i)
	}

	// Retrieve
	data, aesKey, err := db.GetInteractions(correlationID, secret)
	require.NoError(t, err)
	require.Len(t, data, 3)

	// Decrypt and unmarshal each
	for i, d := range data {
		plaintext := clientDecrypt(t, priv, aesKey, d)
		result := &interaction{}
		err = json.Unmarshal(plaintext, result)
		require.NoError(t, err, "unmarshal interaction %d: plaintext=%q", i, string(plaintext[:min(len(plaintext), 100)]))
		require.Equal(t, "dns", result.Protocol)
		require.Equal(t, "abc123def456ghi", result.UniqueID)
		require.Equal(t, dnsRequest, result.RawRequest)
		require.Equal(t, dnsResponse, result.RawResponse)
	}
}

// TestPollResponseRoundTrip tests the full flow including the HTTP PollResponse JSON encoding
// TestPollResponseRoundTrip verifies poll responses decrypt to the stored interaction payloads.
func TestPollResponseRoundTrip(t *testing.T) {
	type PollResponse struct {
		Data    []string `json:"data"`
		Extra   []string `json:"extra"`
		AESKey  string   `json:"aes_key"`
		TLDData []string `json:"tlddata,omitempty"`
	}

	mem, err := New(&Options{EvictionTTL: 1 * time.Hour})
	require.NoError(t, err)
	defer func() {
		_ = mem.Close()
	}()

	priv, pubKeyB64 := generateRSAKeyPair(t)
	secret := uuid.New().String()
	correlationID := xid.New().String()

	err = mem.SetIDPublicKey(correlationID, secret, pubKeyB64)
	require.NoError(t, err)

	// Store a DNS interaction
	inter := &interaction{
		Protocol:      "dns",
		UniqueID:      "abc123def456ghi",
		FullId:        "abc123def456ghi.oast.fun",
		QType:         "A",
		RawRequest:    dnsRequest,
		RawResponse:   dnsResponse,
		RemoteAddress: "10.0.0.1",
		Timestamp:     time.Now(),
	}
	interData, err := json.Marshal(inter)
	require.NoError(t, err)
	err = mem.AddInteraction(correlationID, interData)
	require.NoError(t, err)

	// Retrieve (server side)
	data, aesKey, err := mem.GetInteractions(correlationID, secret)
	require.NoError(t, err)

	// Simulate PollResponse JSON encoding/decoding (server→client HTTP)
	response := &PollResponse{Data: data, AESKey: aesKey}
	var responseBuf bytes.Buffer
	err = json.NewEncoder(&responseBuf).Encode(response)
	require.NoError(t, err)

	// Decode on client side
	receivedResponse := &PollResponse{}
	err = json.NewDecoder(&responseBuf).Decode(receivedResponse)
	require.NoError(t, err)

	require.Len(t, receivedResponse.Data, 1)

	// Decrypt and unmarshal
	plaintext := clientDecrypt(t, priv, receivedResponse.AESKey, receivedResponse.Data[0])
	result := &interaction{}
	err = json.Unmarshal(plaintext, result)
	require.NoError(t, err, "unmarshal failed: plaintext[:100]=%q", string(plaintext[:min(len(plaintext), 100)]))
	require.Equal(t, "dns", result.Protocol)
}

// TestTrailingNewlineHandling verifies that the trailing \n from Encode() doesn't cause issues
func TestTrailingNewlineHandling(t *testing.T) {
	inter := &interaction{
		Protocol:      "dns",
		UniqueID:      "test",
		FullId:        "test.example.com",
		RemoteAddress: "1.2.3.4",
		Timestamp:     time.Now(),
	}
	buffer := &bytes.Buffer{}
	err := json.NewEncoder(buffer).Encode(inter)
	require.NoError(t, err)

	encoded := buffer.Bytes()
	t.Logf("Encoded JSON length: %d", len(encoded))
	t.Logf("Last byte: 0x%02x (newline=%v)", encoded[len(encoded)-1], encoded[len(encoded)-1] == '\n')

	// Verify trailing newline is present
	require.Equal(t, byte('\n'), encoded[len(encoded)-1], "Encode() should append trailing newline")

	// Verify json.Unmarshal handles trailing newline
	result := &interaction{}
	err = json.Unmarshal(encoded, result)
	require.NoError(t, err, "Unmarshal should handle trailing newline")
	require.Equal(t, "dns", result.Protocol)
}

// TestControlCharacterEscaping verifies json properly escapes control characters
func TestControlCharacterEscaping(t *testing.T) {
	// DNS message String() output contains tabs and newlines
	inter := &interaction{
		Protocol:      "dns",
		UniqueID:      "test",
		FullId:        "test.example.com",
		RawRequest:    "line1\nline2\ttab\rcarriage",
		RemoteAddress: "1.2.3.4",
		Timestamp:     time.Now(),
	}
	buffer := &bytes.Buffer{}
	err := json.NewEncoder(buffer).Encode(inter)
	require.NoError(t, err)

	encoded := buffer.Bytes()
	// Check that no raw control characters (except the trailing \n) exist in the JSON
	for i, b := range encoded[:len(encoded)-1] { // skip trailing \n
		if b < 0x20 {
			t.Errorf("Found unescaped control character 0x%02x at position %d in JSON: ...%q...",
				b, i, string(encoded[max(0, i-20):min(len(encoded), i+20)]))
		}
	}

	// Verify round-trip
	result := &interaction{}
	err = json.Unmarshal(encoded, result)
	require.NoError(t, err)
	require.Equal(t, "line1\nline2\ttab\rcarriage", result.RawRequest)
}

// TestStaleDataCleanupOnReRegistration verifies that stale LevelDB data from a
// previous registration (encrypted with an old AES key) is purged when the same
// correlation ID is re-registered after cache eviction.
// TestStaleDataCleanupOnReRegistration verifies stale correlation data is removed on re-registration.
func TestStaleDataCleanupOnReRegistration(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "interactsh-stale-*")
	require.NoError(t, err)
	defer func() {
		_ = os.RemoveAll(tmpDir)
	}()

	// The eviction itself is what TestCacheEvictionCleansLevelDB covers. Here it
	// is the cleanup on re-registration, so the entry is evicted explicitly and
	// the TTL is long enough that the second registration cannot expire mid-test
	// on a loaded machine.
	db, err := New(&Options{EvictionTTL: time.Minute, DbPath: tmpDir})
	require.NoError(t, err)
	defer func() {
		_ = db.Close()
	}()

	secret := uuid.New().String()
	correlationID := xid.New().String()

	// First registration
	priv1, pubKey1 := generateRSAKeyPair(t)
	err = db.SetIDPublicKey(correlationID, secret, pubKey1)
	require.NoError(t, err)

	// Store an interaction encrypted with AES key K1
	inter := &interaction{
		Protocol:      "dns",
		UniqueID:      "first-registration",
		FullId:        "first.example.com",
		RemoteAddress: "1.2.3.4",
		Timestamp:     time.Now(),
	}
	data1, err := json.Marshal(inter)
	require.NoError(t, err)
	err = db.AddInteraction(correlationID, data1)
	require.NoError(t, err)

	db.cache.Invalidate(correlationID)

	// Verify cache entry is evicted
	waitFor(t, 10*time.Second, func() bool {
		_, found := db.cache.GetIfPresent(correlationID)
		return !found
	}, "cache entry should be evicted")

	// The invalidation's removal callback drops the synchronous registration
	// record too, and it runs asynchronously: re-registering before it lands is
	// rejected as a duplicate, because the id still looks taken. Wait for the
	// record to go rather than racing the callback.
	waitFor(t, 10*time.Second, func() bool {
		db.registeredMu.Lock()
		defer db.registeredMu.Unlock()
		_, taken := db.registered[correlationID]
		return !taken
	}, "the registration record should be dropped with the cache entry")

	// Re-register with the same correlation ID (simulates session restore)
	// This generates a NEW AES key K2
	priv2, pubKey2 := generateRSAKeyPair(t)
	err = db.SetIDPublicKey(correlationID, secret, pubKey2)
	require.NoError(t, err)

	// Store a new interaction encrypted with K2
	inter2 := &interaction{
		Protocol:      "dns",
		UniqueID:      "second-registration",
		FullId:        "second.example.com",
		RemoteAddress: "5.6.7.8",
		Timestamp:     time.Now(),
	}
	data2, err := json.Marshal(inter2)
	require.NoError(t, err)
	err = db.AddInteraction(correlationID, data2)
	require.NoError(t, err)

	// Retrieve interactions
	interactions, aesKey, err := db.GetInteractions(correlationID, secret)
	require.NoError(t, err)

	// Should only have 1 interaction (the new one), not the stale one
	require.Len(t, interactions, 1, "stale data from first registration should have been purged")

	// Decrypt and verify it's the second interaction
	plaintext := clientDecrypt(t, priv2, aesKey, interactions[0])
	result := &interaction{}
	err = json.Unmarshal(plaintext, result)
	require.NoError(t, err, "should unmarshal successfully with new key")
	require.Equal(t, "second-registration", result.UniqueID)

	// priv1 is no longer useful (old key pair)
	_ = priv1
}

// TestCacheEvictionCleansLevelDB verifies the onCacheRemoval callback properly
// deletes LevelDB entries when cache entries are evicted.
// TestCacheEvictionCleansLevelDB verifies cache eviction removes persisted correlation data.
func TestCacheEvictionCleansLevelDB(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "interactsh-eviction-*")
	require.NoError(t, err)
	defer func() {
		_ = os.RemoveAll(tmpDir)
	}()

	// A fixed TTL, not the default expire-after-access: probing the entry would
	// refresh a sliding TTL and keep it alive, which is what made this test
	// depend on how often it looked rather than on the clock.
	db, err := New(&Options{EvictionTTL: 100 * time.Millisecond, EvictionStrategy: EvictionStrategyFixed, DbPath: tmpDir})
	require.NoError(t, err)
	defer func() {
		_ = db.Close()
	}()

	secret := uuid.New().String()
	correlationID := xid.New().String()

	_, pubKey := generateRSAKeyPair(t)
	err = db.SetIDPublicKey(correlationID, secret, pubKey)
	require.NoError(t, err)

	// Store an interaction
	inter := &interaction{
		Protocol:      "dns",
		UniqueID:      "test",
		FullId:        "test.example.com",
		RemoteAddress: "1.2.3.4",
		Timestamp:     time.Now(),
	}
	data, err := json.Marshal(inter)
	require.NoError(t, err)
	err = db.AddInteraction(correlationID, data)
	require.NoError(t, err)

	// Verify data exists in LevelDB
	raw, err := db.db.Get([]byte(correlationID), nil)
	require.NoError(t, err)
	require.NotEmpty(t, raw)

	// GetIfPresent triggers the lazy eviction, and polling it waits for the TTL
	// to actually pass instead of assuming it did.
	waitFor(t, 10*time.Second, func() bool {
		_, found := db.cache.GetIfPresent(correlationID)
		return !found
	}, "cache entry should be evicted")

	// The removal callback deletes the LevelDB entry asynchronously.
	waitFor(t, 10*time.Second, func() bool {
		_, getErr := db.db.Get([]byte(correlationID), nil)
		return getErr != nil
	}, "LevelDB entry should be deleted after cache eviction")
}

// TestOnRemovalSessionTracking verifies that the OnRemoval callback fires
// exactly once per client session on deregister and TTL eviction, and does
// not fire for non-session entries created via SetID.
func TestOnRemovalSessionTracking(t *testing.T) {
	removed := make(chan struct{}, 10)
	onRemoval := func() { removed <- struct{}{} }

	db, err := New(&Options{
		EvictionTTL:      50 * time.Millisecond,
		EvictionStrategy: EvictionStrategyFixed,
		OnRemoval:        onRemoval,
	})
	require.NoError(t, err)
	defer func() { _ = db.Close() }()

	waitRemoval := func(msg string) {
		t.Helper()
		select {
		case <-removed:
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for OnRemoval: %s", msg)
		}
	}

	// --- Non-session entries (SetID) must not trigger OnRemoval ---
	// Invalidate a SetID entry, then register+deregister a real session as a
	// FIFO barrier: the cache event channel is ordered, so receiving the
	// session's callback proves the SetID invalidation was already processed.
	_ = db.SetID("token-entry")
	db.cache.Invalidate("token-entry")

	secret := uuid.New().String()
	cid := xid.New().String()
	_, pubKey := generateRSAKeyPair(t)
	require.NoError(t, db.SetIDPublicKey(cid, secret, pubKey))
	require.NoError(t, db.RemoveID(cid, secret))
	waitRemoval("deregister barrier")
	select {
	case <-removed:
		t.Fatal("SetID entry should not trigger OnRemoval")
	default:
	}

	// --- TTL eviction must trigger OnRemoval ---
	secret2 := uuid.New().String()
	cid2 := xid.New().String()
	_, pubKey2 := generateRSAKeyPair(t)
	require.NoError(t, db.SetIDPublicKey(cid2, secret2, pubKey2))

	// Periodically access the cache to trigger lazy eviction.
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		ticker := time.NewTicker(10 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				db.cache.GetIfPresent(cid2)
			}
		}
	}()
	waitRemoval("TTL eviction")
}

// A registration that has returned but whose cache insertion is still queued at
// capacity must still be usable: the synchronous registration record answers for
// the cache miss instead of reporting the id as unknown.
func TestCorrelationDataFallsBackToRegistered(t *testing.T) {
	db, err := New(&Options{DbPath: t.TempDir()})
	require.NoError(t, err)
	defer func() { _ = db.Close() }()

	data := &CorrelationData{SecretKey: "secret"}
	db.registeredMu.Lock()
	db.registered["queued"] = &registeredEntry{data: data, at: time.Now()}
	db.registeredMu.Unlock()

	got, found, wrongType := db.correlationData("queued")
	require.True(t, found, "a registration that returned must be found even while its insert is queued")
	require.False(t, wrongType)
	require.Same(t, data, got)

	// an id nobody registered is still unknown
	_, found, wrongType = db.correlationData("never-registered")
	require.False(t, found)
	require.False(t, wrongType)

	// a cache entry of another type is a broken entry, not a missing one
	db.cache.Put("other", "not correlation data")
	_, found, wrongType = db.correlationData("other")
	require.False(t, found)
	require.True(t, wrongType)
}

// An interaction that arrives right after a registration is accepted, not
// reported as an unknown correlation id.
func TestAddInteractionRightAfterRegistration(t *testing.T) {
	db, err := New(&Options{EvictionTTL: time.Minute, DbPath: t.TempDir()})
	require.NoError(t, err)
	defer func() { _ = db.Close() }()

	for i := range 20 {
		correlationID := xid.New().String()
		_, pubKey := generateRSAKeyPair(t)
		require.NoError(t, db.SetIDPublicKey(correlationID, uuid.New().String(), pubKey))
		require.NoError(t, db.AddInteraction(correlationID, []byte(`{"protocol":"dns"}`)),
			"interaction %d: an interaction for a registration that just returned must be stored", i)
	}
}

// The fallback answers for a registration whose cache insert is still queued,
// not for one that has expired and is waiting for its removal callback.
func TestCorrelationDataDoesNotReviveAnExpiredRegistration(t *testing.T) {
	db, err := New(&Options{EvictionTTL: 20 * time.Millisecond, DbPath: t.TempDir()})
	require.NoError(t, err)
	defer func() { _ = db.Close() }()

	data := &CorrelationData{SecretKey: "secret"}
	db.registeredMu.Lock()
	db.registered["expired"] = &registeredEntry{data: data, at: time.Now().Add(-time.Second)}
	db.registeredMu.Unlock()

	_, found, wrongType := db.correlationData("expired")
	require.False(t, found, "an expired registration must not be answered for")
	require.False(t, wrongType)

	require.ErrorIs(t, db.AddInteraction("expired", []byte(`{"protocol":"dns"}`)), ErrCorrelationIdNotFound)
}

// A successful RemoveID drops the synchronous registration record, so a queued
// cache insert cannot leave the id answerable after the removal.
func TestRemoveIDDropsTheRegistrationRecord(t *testing.T) {
	db, err := New(&Options{EvictionTTL: time.Minute, DbPath: t.TempDir()})
	require.NoError(t, err)
	defer func() { _ = db.Close() }()

	secret := uuid.New().String()
	correlationID := xid.New().String()
	_, pubKey := generateRSAKeyPair(t)
	require.NoError(t, db.SetIDPublicKey(correlationID, secret, pubKey))

	require.NoError(t, db.RemoveID(correlationID, secret))

	_, found, _ := db.correlationData(correlationID)
	require.False(t, found, "a removed id must not be answered for")
	require.ErrorIs(t, db.AddInteraction(correlationID, []byte(`{"protocol":"dns"}`)), ErrCorrelationIdNotFound)
	require.ErrorIs(t, db.RemoveID(correlationID, secret), ErrCorrelationIdNotFound)
}

// RemoveID releases the id but keeps it reserved until the cache reports the
// removal: accepting a registration into the invalidated slot would let the
// queued removal delete the replacement and its interactions.
func TestRemovedRegistrationStaysReserved(t *testing.T) {
	db, err := New(&Options{EvictionTTL: 20 * time.Millisecond, DbPath: t.TempDir()})
	require.NoError(t, err)
	defer func() { _ = db.Close() }()

	data := &CorrelationData{SecretKey: "secret"}
	db.registeredMu.Lock()
	// the state RemoveID leaves behind: released, but the cache removal is queued
	db.registered["removed"] = &registeredEntry{data: data, at: time.Now().Add(-time.Second), removed: true}
	db.registeredMu.Unlock()

	_, found, _ := db.correlationData("removed")
	require.False(t, found, "a removed id must not be answered for")

	_, pubKey := generateRSAKeyPair(t)
	err = db.SetIDPublicKey("removed", uuid.New().String(), pubKey)
	require.ErrorContains(t, err, "already exists",
		"the id stays reserved until the cache reports the removal, however old the record is")
}

// A replacement that was accepted and then cancelled must be accounted for: the
// server counted it as a session when SetIDPublicKey returned.
func TestCancelReplacementAccountsForTheSession(t *testing.T) {
	var removals atomic.Int64
	db, err := New(&Options{EvictionTTL: time.Minute, DbPath: t.TempDir(), OnRemoval: func() { removals.Add(1) }})
	require.NoError(t, err)
	defer func() { _ = db.Close() }()

	db.cancelReplacement(&CorrelationData{SecretKey: "secret"})
	require.Equal(t, int64(1), removals.Load(), "a cancelled client session must be accounted for")

	// token and domain entries are not sessions
	db.cancelReplacement(&CorrelationData{})
	require.Equal(t, int64(1), removals.Load())
}

// A registration whose stale-data cleanup fails must not publish over the
// predecessor's bytes: the replacement could not decrypt what it appended to.
func TestSetIDPublicKeyReportsStaleCleanupFailure(t *testing.T) {
	db, err := New(&Options{EvictionTTL: 10 * time.Millisecond, DbPath: t.TempDir()})
	require.NoError(t, err)

	secret := uuid.New().String()
	correlationID := xid.New().String()
	_, pubKey := generateRSAKeyPair(t)
	require.NoError(t, db.SetIDPublicKey(correlationID, secret, pubKey))

	// let the first registration age out, so the second is a re-registration and
	// reaches the stale-data cleanup
	time.Sleep(30 * time.Millisecond)

	// the store can no longer write, so the cleanup of the previous data fails
	require.NoError(t, db.db.Close())

	_, pubKey2 := generateRSAKeyPair(t)
	err = db.SetIDPublicKey(correlationID, secret, pubKey2)
	require.ErrorContains(t, err, "could not clear stale event data")
}
