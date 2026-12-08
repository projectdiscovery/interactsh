package storage

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// Registering the same correlation id must succeed for exactly one caller.
// The existence check and the Put were two separate steps, so concurrent
// registrations all passed the check and the last one silently replaced the
// secret key and AES key of the first, taking over its session.
func TestSetIDPublicKeyConcurrentRegistrationHasOneWinner(t *testing.T) {
	mem, err := New(&Options{EvictionTTL: time.Hour})
	require.NoError(t, err)

	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(priv.Public())
	require.NoError(t, err)
	pub := base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "RSA PUBLIC KEY", Bytes: der}))

	for round := 0; round < 20; round++ {
		id := fmt.Sprintf("corr%016d", round)
		const callers = 16
		var wins int32
		var wg sync.WaitGroup
		start := make(chan struct{})
		for i := 0; i < callers; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				<-start
				if err := mem.SetIDPublicKey(id, fmt.Sprintf("secret-%d", i), pub); err == nil {
					atomic.AddInt32(&wins, 1)
				}
			}(i)
		}
		close(start)
		wg.Wait()
		require.EqualValues(t, 1, atomic.LoadInt32(&wins), "round %d: several callers registered the same correlation id", round)
	}
}

func TestRedisSetIDPublicKeyConcurrentRegistrationHasOneWinner(t *testing.T) {
	store, teardown := newTestRedisStorage(t)
	defer teardown()

	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(priv.Public())
	require.NoError(t, err)
	pub := base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "RSA PUBLIC KEY", Bytes: der}))

	for round := 0; round < 20; round++ {
		id := fmt.Sprintf("corr%016d", round)
		const callers = 16
		var wins int32
		var wg sync.WaitGroup
		start := make(chan struct{})
		for i := 0; i < callers; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				<-start
				if err := store.SetIDPublicKey(id, fmt.Sprintf("secret-%d", i), pub); err == nil {
					atomic.AddInt32(&wins, 1)
				}
			}(i)
		}
		close(start)
		wg.Wait()
		require.EqualValues(t, 1, atomic.LoadInt32(&wins), "round %d: several callers registered the same correlation id", round)
	}
}

// Same race, but with the cache full. At capacity a Put only queues the
// insertion for the policy worker, so the entry is not visible to a second
// registration attempt right away. The registration check must still see the
// first registration and reject the second.
func TestSetIDPublicKeyAtCapacityHasOneWinner(t *testing.T) {
	mem, err := New(&Options{EvictionTTL: time.Hour, MaxSize: 1})
	require.NoError(t, err)

	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(priv.Public())
	require.NoError(t, err)
	pub := base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "RSA PUBLIC KEY", Bytes: der}))

	// Fill the cache so the registration below lands at capacity.
	require.NoError(t, mem.SetIDPublicKey("filler", "filler-secret", pub))

	var wins int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			if err := mem.SetIDPublicKey("contended", fmt.Sprintf("secret-%d", i), pub); err == nil {
				atomic.AddInt32(&wins, 1)
			}
		}(i)
	}
	close(start)
	wg.Wait()
	require.EqualValues(t, 1, wins, "exactly one registration must win at capacity")
}

// With sliding expiry, a keep-alive re-registration (a duplicate) must still
// refresh the entry's access time, or a client that only keeps the session
// alive loses it when the first TTL elapses.
func TestSetIDPublicKeyReRegistrationRefreshesSlidingExpiry(t *testing.T) {
	mem, err := New(&Options{EvictionTTL: 400 * time.Millisecond, EvictionStrategy: EvictionStrategySliding})
	require.NoError(t, err)

	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(priv.Public())
	require.NoError(t, err)
	pub := base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "RSA PUBLIC KEY", Bytes: der}))

	require.NoError(t, mem.SetIDPublicKey("keepalive", "secret", pub))
	for i := 0; i < 6; i++ {
		time.Sleep(150 * time.Millisecond)
		require.Error(t, mem.SetIDPublicKey("keepalive", "secret", pub), "duplicate registration must be rejected")
	}
	// 900ms after the first registration with a 400ms TTL: still here only if
	// each re-registration refreshed the entry.
	_, found := mem.cache.GetIfPresent("keepalive")
	require.True(t, found, "session expired despite keep-alive re-registrations")
}

func TestSetIDPublicKeyReRegisterAfterExpiry(t *testing.T) {
	mem, err := New(&Options{EvictionTTL: 300 * time.Millisecond, EvictionStrategy: EvictionStrategySliding})
	require.NoError(t, err)

	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(priv.Public())
	require.NoError(t, err)
	pub := base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "RSA PUBLIC KEY", Bytes: der}))

	require.NoError(t, mem.SetIDPublicKey("abc", "secret", pub))
	time.Sleep(time.Second)
	// The session expired and the cache no longer has the id; the client
	// re-registering its own evicted id must be accepted.
	require.NoError(t, mem.SetIDPublicKey("abc", "secret", pub), "re-registration after expiry must succeed")

	// A fresh id whose insertion is queued must still reject a duplicate.
	require.Error(t, mem.SetIDPublicKey("abc", "secret", pub), "duplicate registration must still be rejected")
}
