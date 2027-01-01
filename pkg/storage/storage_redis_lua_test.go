package storage

import (
	"fmt"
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
// evicted under the sliding strategy while another consumer keeps the shared
// keys alive, so the bucket is dropped once the last live consumer leaves.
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

// TestRedisConsumerScriptsDoNotWalkConsumers checks that the number of Redis
// commands run by a poll and by a deregister of a shared id does not depend on
// how many consumers the id has.
func TestRedisConsumerScriptsDoNotWalkConsumers(t *testing.T) {
	commands := func(t *testing.T, consumers int) (poll, remove int) {
		store, mr := newMiniredisStorage(t, time.Hour, 4)
		require.NoError(t, store.SetID("bucket"))
		for i := range consumers {
			_, err := store.GetInteractionsWithIdForConsumer("bucket", fmt.Sprintf("c%d", i))
			require.NoError(t, err)
		}
		// More than MaxSharedInteractions, so the poll also trims.
		for range 8 {
			require.NoError(t, store.AddInteractionWithId("bucket", []byte("interaction")))
		}

		before := mr.CommandCount()
		unseen, err := store.GetInteractionsWithIdForConsumer("bucket", "c0")
		require.NoError(t, err)
		require.Len(t, unseen, 8)
		poll = mr.CommandCount() - before

		before = mr.CommandCount()
		require.NoError(t, store.RemoveConsumer("bucket", "c0"))
		remove = mr.CommandCount() - before
		return poll, remove
	}

	poll, remove := commands(t, 2)
	pollMany, removeMany := commands(t, 500)
	require.Equal(t, poll, pollMany, "poll cost grows with the number of consumers")
	require.Equal(t, remove, removeMany, "deregister cost grows with the number of consumers")
}

// TestRedisRemoveConsumerWithoutOffsets checks that a deregister still
// succeeds, and keeps the shared data, when consumers are left in the
// last-seen set but the offsets set is gone (for example after the two keys
// expired a moment apart).
func TestRedisRemoveConsumerWithoutOffsets(t *testing.T) {
	store, mr := newMiniredisStorage(t, time.Hour, 0)
	require.NoError(t, store.SetID("bucket"))
	require.NoError(t, store.AddInteractionWithId("bucket", []byte("interaction")))
	for _, consumer := range []string{"a", "b"} {
		_, err := store.GetInteractionsWithIdForConsumer("bucket", consumer)
		require.NoError(t, err)
	}
	mr.Del(store.offsetsKey("bucket"))

	require.NoError(t, store.RemoveConsumer("bucket", "a"))
	require.True(t, mr.Exists(store.dataKey("bucket")), "shared data dropped while a consumer is left")
}

// TestRedisFixedEvictionExpiresConsumerKeys checks that consumer tracking keys
// (lastseen, offsets, head) expire with the session under EvictionStrategyFixed
// instead of persisting in Redis without a TTL.
func TestRedisFixedEvictionExpiresConsumerKeys(t *testing.T) {
	const ttl = 200 * time.Millisecond
	mr := miniredis.RunT(t)
	store, err := NewRedis(&RedisOptions{
		Client:                redis.NewClient(&redis.Options{Addr: mr.Addr()}),
		EvictionTTL:           ttl,
		EvictionStrategy:      EvictionStrategyFixed,
		MaxSharedInteractions: 1,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })

	require.NoError(t, store.SetID("fixed-bucket"))
	require.NoError(t, store.AddInteractionWithId("fixed-bucket", []byte("one")))
	require.NoError(t, store.AddInteractionWithId("fixed-bucket", []byte("two")))

	// Polling creates lastseen, offsets, and (because total > maxBuffer) head.
	unseen, err := store.GetInteractionsWithIdForConsumer("fixed-bucket", "c1")
	require.NoError(t, err)
	require.Len(t, unseen, 2)

	mr.FastForward(ttl * 2)

	require.False(t, mr.Exists(store.metaKey("fixed-bucket")), "meta key should have expired")
	require.False(t, mr.Exists(store.lastSeenKey("fixed-bucket")), "lastseen key leaked without TTL under fixed eviction")
	require.False(t, mr.Exists(store.offsetsKey("fixed-bucket")), "offsets key leaked without TTL under fixed eviction")
	require.False(t, mr.Exists(store.headKey("fixed-bucket")), "head key leaked without TTL under fixed eviction")
}

// TestRedisFixedEvictionSetIDRenewsConsumerKeys checks that calling SetID on an
// existing bucket under fixed eviction renews consumer tracking key TTLs along
// with metaKey so consumer state does not expire while metaKey stays alive.
func TestRedisFixedEvictionSetIDRenewsConsumerKeys(t *testing.T) {
	const ttl = 300 * time.Millisecond
	mr := miniredis.RunT(t)
	store, err := NewRedis(&RedisOptions{
		Client:                redis.NewClient(&redis.Options{Addr: mr.Addr()}),
		EvictionTTL:           ttl,
		EvictionStrategy:      EvictionStrategyFixed,
		MaxSharedInteractions: 1,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })

	require.NoError(t, store.SetID("renew-bucket"))
	require.NoError(t, store.AddInteractionWithId("renew-bucket", []byte("one")))
	require.NoError(t, store.AddInteractionWithId("renew-bucket", []byte("two")))

	unseen, err := store.GetInteractionsWithIdForConsumer("renew-bucket", "c1")
	require.NoError(t, err)
	require.Len(t, unseen, 2)

	mr.FastForward(200 * time.Millisecond)
	require.NoError(t, store.SetID("renew-bucket"))
	mr.FastForward(200 * time.Millisecond)

	require.True(t, mr.Exists(store.metaKey("renew-bucket")), "meta key should still be alive after SetID renewal")
	require.True(t, mr.Exists(store.lastSeenKey("renew-bucket")), "lastseen key expired early after SetID renewal")
	require.True(t, mr.Exists(store.offsetsKey("renew-bucket")), "offsets key expired early after SetID renewal")
	require.True(t, mr.Exists(store.headKey("renew-bucket")), "head key expired early after SetID renewal")

	mr.FastForward(200 * time.Millisecond)
	require.False(t, mr.Exists(store.metaKey("renew-bucket")))
	require.False(t, mr.Exists(store.lastSeenKey("renew-bucket")))
	require.False(t, mr.Exists(store.offsetsKey("renew-bucket")))
	require.False(t, mr.Exists(store.headKey("renew-bucket")))
}
