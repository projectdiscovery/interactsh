package storage

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/syndtr/goleveldb/leveldb/util"
)

// Shared buckets created by SetID have no secret. A client must not be able
// to deregister, poll or upload to them with an empty secret.
func testSharedBucketGuard(t *testing.T, store Storage) {
	t.Helper()
	for _, id := range []string{"oast.test", "teamtoken"} {
		require.NoError(t, store.SetID(id))
		require.NoError(t, store.AddInteractionWithId(id, []byte(`{"protocol":"http"}`)))

		require.Error(t, store.RemoveID(id, ""), "shared bucket deregistered with an empty secret")
		_, _, err := store.GetInteractions(id, "")
		require.Error(t, err, "shared bucket polled with an empty secret")

		// the bucket still works for the server
		require.NoError(t, store.AddInteractionWithId(id, []byte(`{"protocol":"dns"}`)))
		data, err := store.GetInteractionsWithIdForConsumer(id, "consumer")
		require.NoError(t, err)
		require.Len(t, data, 2)
	}
}

func TestSharedBucketGuardInMemory(t *testing.T) {
	store, err := New(&Options{EvictionTTL: time.Hour})
	require.NoError(t, err)
	defer store.Close() //nolint:errcheck
	testSharedBucketGuard(t, store)

	require.Error(t, store.UpdateUploads("teamtoken", "", func(f []UploadedFile) ([]UploadedFile, error) { return f, nil }))
}

func TestSharedBucketGuardRedis(t *testing.T) {
	store, teardown := newTestRedisStorage(t)
	defer teardown()
	testSharedBucketGuard(t, store)
}

func TestEmptySecretNeverMatches(t *testing.T) {
	require.False(t, secretMatches("", ""))
	require.False(t, secretMatches("s", ""))
	require.False(t, secretMatches("", "s"))
	require.True(t, secretMatches("Secret", "secret"))
}

// sharedTestRecords returns the records "msg-from" to "msg-to" (excluded), each
// padded to size bytes.
func sharedTestRecords(from, to, size int) []string {
	var records []string
	for i := from; i < to; i++ {
		record := fmt.Sprintf("msg-%02d", i)
		records = append(records, record+strings.Repeat(".", size-len(record)))
	}
	return records
}

// The -wildcard domain and the server token buckets are filled by
// unauthenticated traffic, so they must stay within their limits between two
// polls, and a new consumer must not receive more than the limits.
func TestSharedBucketIsBoundedBetweenPolls(t *testing.T) {
	for _, disk := range []bool{false, true} {
		name := "memory"
		if disk {
			name = "disk"
		}
		newStore := func(t *testing.T, maxCount, maxBytes int) *StorageDB {
			opts := &Options{EvictionTTL: time.Hour, MaxSharedInteractions: maxCount, MaxSharedBytes: maxBytes}
			if disk {
				opts.DbPath = t.TempDir()
			}
			store, err := New(opts)
			require.NoError(t, err)
			t.Cleanup(func() { _ = store.Close() })
			require.NoError(t, store.SetID("oast.test"))
			return store
		}
		add := func(t *testing.T, store *StorageDB, records []string) {
			for _, record := range records {
				require.NoError(t, store.AddInteractionWithId("oast.test", []byte(record)))
			}
		}

		t.Run(name, func(t *testing.T) {
			t.Run("count limit applies before the first poll", func(t *testing.T) {
				store := newStore(t, 10, 0)
				add(t, store, sharedTestRecords(0, 25, 8))

				data, err := store.GetInteractionsWithIdForConsumer("oast.test", "a")
				require.NoError(t, err)
				require.Equal(t, sharedTestRecords(15, 25, 8), data)
			})

			t.Run("byte limit applies before the first poll", func(t *testing.T) {
				store := newStore(t, 0, 1000)
				add(t, store, sharedTestRecords(0, 25, 100))

				data, err := store.GetInteractionsWithIdForConsumer("oast.test", "a")
				require.NoError(t, err)
				require.Equal(t, sharedTestRecords(15, 25, 100), data)
			})

			t.Run("consumers keep their place when old records are dropped", func(t *testing.T) {
				store := newStore(t, 10, 0)
				add(t, store, sharedTestRecords(0, 5, 8))
				data, err := store.GetInteractionsWithIdForConsumer("oast.test", "a")
				require.NoError(t, err)
				require.Equal(t, sharedTestRecords(0, 5, 8), data)

				add(t, store, sharedTestRecords(5, 25, 8))
				data, err = store.GetInteractionsWithIdForConsumer("oast.test", "a")
				require.NoError(t, err)
				require.Equal(t, sharedTestRecords(15, 25, 8), data)
				data, err = store.GetInteractionsWithIdForConsumer("oast.test", "b")
				require.NoError(t, err)
				require.Equal(t, sharedTestRecords(15, 25, 8), data)

				add(t, store, sharedTestRecords(25, 26, 8))
				data, err = store.GetInteractionsWithIdForConsumer("oast.test", "a")
				require.NoError(t, err)
				require.Equal(t, sharedTestRecords(25, 26, 8), data)
			})

			t.Run("GetInteractionsWithId drains the bucket", func(t *testing.T) {
				store := newStore(t, 10, 0)
				add(t, store, sharedTestRecords(0, 3, 8))

				data, err := store.GetInteractionsWithId("oast.test")
				require.NoError(t, err)
				require.Equal(t, sharedTestRecords(0, 3, 8), data)
				data, err = store.GetInteractionsWithId("oast.test")
				require.NoError(t, err)
				require.Nil(t, data)
			})
		})
	}
}

// With disk storage, the records of a shared bucket must leave the disk with
// the bucket.
func TestSharedBucketEvictionCleansLevelDB(t *testing.T) {
	store, err := New(&Options{EvictionTTL: 100 * time.Millisecond, DbPath: t.TempDir()})
	require.NoError(t, err)
	defer store.Close() //nolint:errcheck

	require.NoError(t, store.SetID("oast.test"))
	for _, record := range sharedTestRecords(0, 3, 8) {
		require.NoError(t, store.AddInteractionWithId("oast.test", []byte(record)))
	}

	countRecords := func() int {
		iter := store.db.NewIterator(util.BytesPrefix([]byte("oast.test")), nil)
		defer iter.Release()
		count := 0
		for iter.Next() {
			count++
		}
		return count
	}
	require.Equal(t, 3, countRecords())

	time.Sleep(200 * time.Millisecond)
	store.cache.GetIfPresent("oast.test") // triggers the expiry
	require.Eventually(t, func() bool { return countRecords() == 0 }, time.Second, 10*time.Millisecond)
}

// If the byte count of a shared bucket ever disagrees with its records,
// storing must not index past the records, and the bucket must recover once
// it has been emptied.
func TestSharedBucketSizeDriftDoesNotPanic(t *testing.T) {
	for _, disk := range []bool{false, true} {
		name := "memory"
		if disk {
			name = "disk"
		}
		t.Run(name, func(t *testing.T) {
			opts := &Options{EvictionTTL: time.Hour, MaxSharedBytes: 1000}
			if disk {
				opts.DbPath = t.TempDir()
			}
			store, err := New(opts)
			require.NoError(t, err)
			defer store.Close() //nolint:errcheck

			require.NoError(t, store.SetID("oast.test"))
			for _, record := range sharedTestRecords(0, 3, 8) {
				require.NoError(t, store.AddInteractionWithId("oast.test", []byte(record)))
			}
			item, ok := store.cache.GetIfPresent("oast.test")
			require.True(t, ok)
			value := item.(*CorrelationData)
			value.Lock()
			value.sharedSize += 2000
			value.Unlock()

			require.NoError(t, store.AddInteractionWithId("oast.test", []byte(sharedTestRecords(3, 4, 8)[0])))
			require.NoError(t, store.AddInteractionWithId("oast.test", []byte(sharedTestRecords(4, 5, 8)[0])))
			data, err := store.GetInteractionsWithIdForConsumer("oast.test", "a")
			require.NoError(t, err)
			require.Equal(t, sharedTestRecords(4, 5, 8), data)
		})
	}
}

// With disk storage, records that could not be deleted must stay part of the
// bucket rather than be left on disk untracked.
func TestSharedBucketTrimKeepsRecordsOnWriteError(t *testing.T) {
	store, err := New(&Options{EvictionTTL: time.Hour, DbPath: t.TempDir()})
	require.NoError(t, err)
	defer store.Close() //nolint:errcheck

	require.NoError(t, store.SetID("oast.test"))
	for _, record := range sharedTestRecords(0, 3, 8) {
		require.NoError(t, store.AddInteractionWithId("oast.test", []byte(record)))
	}
	item, ok := store.cache.GetIfPresent("oast.test")
	require.True(t, ok)
	value := item.(*CorrelationData)

	require.NoError(t, store.db.Close()) // every write fails from here on
	value.Lock()
	defer value.Unlock()
	store.applyTrim(value, "oast.test", 2)
	require.Equal(t, 3, store.dataLen(value))
	require.Equal(t, 24, value.sharedSize)
	require.Zero(t, value.sharedHead)
}
