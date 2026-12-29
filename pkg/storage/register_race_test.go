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

func TestSetIDPublicKeyReRegisterSurvivesQueuedExpiryRemoval(t *testing.T) {
	mem, err := New(&Options{EvictionTTL: 300 * time.Millisecond, EvictionStrategy: EvictionStrategySliding})
	require.NoError(t, err)

	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(priv.Public())
	require.NoError(t, err)
	pub := base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "RSA PUBLIC KEY", Bytes: der}))

	require.NoError(t, mem.SetIDPublicKey("doomed", "secret", pub))
	time.Sleep(time.Second)
	// The expired entry's removal is queued by the GetIfPresent inside this
	// call. The replacement must still be live once the removal completes.
	require.NoError(t, mem.SetIDPublicKey("doomed", "secret", pub))

	require.Eventually(t, func() bool {
		_, ok := mem.cache.GetIfPresent("doomed")
		return ok
	}, 3*time.Second, 10*time.Millisecond, "re-registered session lost to the queued expiry removal")

	require.NoError(t, mem.AddInteraction("doomed", []byte(`{"protocol":"dns"}`)))
	data, _, err := mem.GetInteractions("doomed", "secret")
	require.NoError(t, err)
	require.Len(t, data, 1)
}

// The pending-removal path, forced directly: seed the state the stale branch
// produces (expired cache entry gone, replacement waiting in pendingReReg)
// and drive the removal callback.
func TestOnCacheRemovalPublishesPendingReRegistration(t *testing.T) {
	mem, err := New(&Options{EvictionTTL: time.Minute, EvictionStrategy: EvictionStrategySliding})
	require.NoError(t, err)

	oldData := &CorrelationData{SecretKey: "old"}
	newData := &CorrelationData{SecretKey: "new"}
	mem.pendingReReg["abc"] = newData

	mem.onCacheRemoval("abc", oldData)

	// The publish is detached from the event worker, so wait for it to land
	// rather than assuming it is synchronous.
	require.Eventually(t, func() bool {
		mem.registeredMu.Lock()
		entry, ok := mem.registered["abc"]
		mem.registeredMu.Unlock()
		return ok && entry.data == newData
	}, 2*time.Second, time.Millisecond, "pending replacement not recorded")
	require.Eventually(t, func() bool {
		mem.pendingMu.Lock()
		defer mem.pendingMu.Unlock()
		_, pending := mem.pendingReReg["abc"]
		return !pending
	}, 2*time.Second, time.Millisecond, "the handoff left the replacement pending")
	require.Eventually(t, func() bool {
		v, found := mem.cache.GetIfPresent("abc")
		return found && v.(*CorrelationData) == newData
	}, 2*time.Second, time.Millisecond, "pending replacement not published to the cache")
}

// A concurrent registration during the removal callback's handoff must not
// slip between the pending delete and the record: exactly one registration
// wins and the map and the cache agree on the winner.
func TestOnCacheRemovalHandoffRejectsConcurrentRegistration(t *testing.T) {
	for i := 0; i < 50; i++ {
		mem, err := New(&Options{EvictionTTL: time.Minute, EvictionStrategy: EvictionStrategySliding})
		require.NoError(t, err)

		priv, err := rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)
		der, err := x509.MarshalPKIXPublicKey(priv.Public())
		require.NoError(t, err)
		pub := base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "RSA PUBLIC KEY", Bytes: der}))

		pendingData := &CorrelationData{SecretKey: "pending"}
		mem.pendingReReg["abc"] = pendingData

		regErr := make(chan error, 1)
		go func() { regErr <- mem.SetIDPublicKey("abc", "secret", pub) }()
		mem.onCacheRemoval("abc", &CorrelationData{SecretKey: "old"})

		err = <-regErr
		// The pending replacement is published on a detached goroutine, so the
		// recorded entry may land just after the callback returns.
		var entry *registeredEntry
		require.Eventually(t, func() bool {
			mem.registeredMu.Lock()
			defer mem.registeredMu.Unlock()
			var ok bool
			entry, ok = mem.registered["abc"]
			return ok
		}, 2*time.Second, time.Millisecond, "no registration recorded")
		// The cache publish may be detached; wait for it, then the map and
		// the cache must agree on the single winner.
		require.Eventually(t, func() bool {
			v, found := mem.cache.GetIfPresent("abc")
			return found && v.(*CorrelationData) == entry.data
		}, 2*time.Second, time.Millisecond, "map and cache disagree on the winner")
		if err == nil {
			// The direct registration won; it must be the recorded one.
			require.NotSame(t, pendingData, entry.data)
		} else {
			// The pending replacement won; it must be the recorded one.
			require.Same(t, pendingData, entry.data)
		}
	}
}

// A registration whose cache insert is still in flight cannot be stale: a
// second registration for the same id must be rejected even when the
// recorded registration is older than the eviction TTL.
func TestSetIDPublicKeyRejectsWhilePublicationInFlight(t *testing.T) {
	mem, err := New(&Options{EvictionTTL: time.Hour})
	require.NoError(t, err)
	t.Cleanup(func() { _ = mem.Close() })

	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(priv.Public())
	require.NoError(t, err)
	pub := base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "RSA PUBLIC KEY", Bytes: der}))

	mem.registeredMu.Lock()
	mem.registered["abc"] = &registeredEntry{data: &CorrelationData{SecretKey: "first"}, at: time.Now().Add(-2 * time.Hour)}
	mem.publishing["abc"] = struct{}{}
	mem.registeredMu.Unlock()

	require.Error(t, mem.SetIDPublicKey("abc", "second", pub), "an unpublished registration must stay authoritative")
}

// The resources an eviction releases are keyed by the correlation-id - the
// upload directory is - so a replacement must not be usable until that cleanup
// has actually finished. Publishing it first lets it write into the resources
// being removed, and the write goes with them.
func TestReplacementHeldUntilEvictionCleanupFinishes(t *testing.T) {
	cleanupDone := make(chan struct{})
	var asked atomic.Bool
	mem, err := New(&Options{
		EvictionTTL:      time.Minute,
		EvictionStrategy: EvictionStrategySliding,
		OnEviction:       func(string, *CorrelationData) {},
		OnEvictionDone: func(string) <-chan struct{} {
			asked.Store(true)
			return cleanupDone
		},
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = mem.Close() })

	replacement := &CorrelationData{SecretKey: "new"}
	mem.pendingReReg["abc"] = replacement
	mem.onCacheRemoval("abc", &CorrelationData{SecretKey: "old"})

	require.Eventually(t, asked.Load, 2*time.Second, time.Millisecond, "the cleanup's completion was never asked for")

	// Held: the id is reserved but unusable, so no interaction can be written
	// for a session whose predecessor's files are still being deleted.
	require.ErrorIs(t, mem.AddInteraction("abc", []byte(`{"protocol":"dns"}`)), ErrCorrelationIdNotFound)
	_, found := mem.cache.GetIfPresent("abc")
	require.False(t, found, "replacement became visible before the cleanup finished")

	close(cleanupDone)

	require.Eventually(t, func() bool {
		v, found := mem.cache.GetIfPresent("abc")
		return found && v.(*CorrelationData) == replacement
	}, 2*time.Second, time.Millisecond, "replacement was never published after the cleanup finished")
	require.NoError(t, mem.AddInteraction("abc", []byte(`{"protocol":"dns"}`)))

	// The reservation is cleared after the Put, so wait for it to clear rather
	// than reading the flag in the instant the cache became visible.
	require.Eventually(t, func() bool {
		mem.registeredMu.Lock()
		defer mem.registeredMu.Unlock()
		_, inflight := mem.publishing["abc"]
		return !inflight
	}, 2*time.Second, time.Millisecond, "the reservation must be released once the replacement is published")
}

// A replacement whose id was released while the cleanup ran stays gone: the
// reservation is dropped and nothing is published.
func TestReplacementDroppedWhenReleasedDuringCleanup(t *testing.T) {
	cleanupDone := make(chan struct{})
	mem, err := New(&Options{
		EvictionTTL:      time.Minute,
		EvictionStrategy: EvictionStrategySliding,
		OnEviction:       func(string, *CorrelationData) {},
		OnEvictionDone:   func(string) <-chan struct{} { return cleanupDone },
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = mem.Close() })

	mem.pendingReReg["abc"] = &CorrelationData{SecretKey: "new"}
	mem.onCacheRemoval("abc", &CorrelationData{SecretKey: "old"})

	mem.pendingMu.Lock()
	delete(mem.pendingReReg, "abc")
	mem.pendingMu.Unlock()
	close(cleanupDone)

	// The publish runs on its own goroutine, so wait for it to reach its
	// decision before judging what it decided.
	require.Eventually(t, func() bool {
		mem.registeredMu.Lock()
		defer mem.registeredMu.Unlock()
		_, inflight := mem.publishing["abc"]
		return !inflight
	}, 2*time.Second, time.Millisecond, "reservation left behind")
	_, found := mem.cache.GetIfPresent("abc")
	require.False(t, found, "a cancelled replacement must not be published")
}
