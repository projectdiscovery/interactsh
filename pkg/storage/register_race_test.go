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
