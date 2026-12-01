package storage

import (
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

func newMiniredisStorage(t *testing.T, evictionTTL time.Duration, maxShared int) (*StorageRedis, *miniredis.Miniredis) {
	t.Helper()
	mr := miniredis.RunT(t)
	store, err := NewRedis(&RedisOptions{
		Client:                redis.NewClient(&redis.Options{Addr: mr.Addr()}),
		EvictionTTL:           evictionTTL,
		EvictionStrategy:      EvictionStrategySliding,
		MaxSharedInteractions: maxShared,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	return store, mr
}

// TestRedisEvictsIdleConsumers checks that a consumer that stopped polling is
// evicted under the sliding strategy, where the TTL refresh of the shared
// keys outlives the consumer's own state, so the bucket is dropped once the
// last live consumer leaves.
func TestRedisEvictsIdleConsumers(t *testing.T) {
	const ttl = 200 * time.Millisecond
	store, mr := newMiniredisStorage(t, ttl, 0)
	require.NoError(t, store.SetID("bucket"))
	require.NoError(t, store.AddInteractionWithId("bucket", []byte("interaction")))

	// Wall clock for the scripts, TTL clock for miniredis.
	elapse := func(d time.Duration) {
		time.Sleep(d)
		mr.FastForward(d)
	}

	_, err := store.GetInteractionsWithIdForConsumer("bucket", "gone")
	require.NoError(t, err)
	elapse(ttl * 6 / 10)
	_, err = store.GetInteractionsWithIdForConsumer("bucket", "live")
	require.NoError(t, err)
	elapse(ttl * 6 / 10)

	// "gone" has been idle for longer than the TTL; "live" polls again.
	_, err = store.GetInteractionsWithIdForConsumer("bucket", "live")
	require.NoError(t, err)
	require.NoError(t, store.RemoveConsumer("bucket", "live"))
	require.False(t, mr.Exists(store.dataKey("bucket")), "an idle consumer kept the shared data alive")
}
