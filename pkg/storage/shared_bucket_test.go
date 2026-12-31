package storage

import (
	"fmt"
	"maps"
	"strings"
	"sync"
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

func TestSecretMatchesFoldsCase(t *testing.T) {
	t.Parallel()

	const (
		stored = "9d5c2f1e-aa"
		secret = "secret"
	)

	tests := []struct {
		name, stored, secret string
		want                 bool
	}{
		{"same", stored, stored, true},
		{"ascii case", "9D5C2F1E-aa", "9d5c2f1e-AA", true},
		{"different", stored, "9d5c2f1e-ab", false},
		{"shorter", stored, "9d5c2f1e-a", false},
		{"longer", stored, "9d5c2f1e-aab", false},
		{"prefix of stored", stored, "9d5c2f1e", false},
		{"non-ascii after a right prefix", stored, "9d5c2f1é-aa", false},
		{"non-ascii right after the first digit", stored, "9é5c2f1e-aa", false},
		{"non-ascii case", "ÉCOLE", "école", true},
		{"kelvin sign is a k", "kk", "K\u212a", true},
		{"long s is an s", "sss", "S\u017fs", true},
		{"sharp s", "stra\u00dfe", "STRA\u1e9eE", true},
		{"invalid utf-8 reads as the replacement rune", "a\xffb", "A\ufffdB", true},
		{"two invalid bytes are two runes", "a\xff\xfeb", "a\ufffdb", false},
		{"empty stored", "", secret, false},
		{"empty secret", secret, "", false},
		{"both empty", "", "", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			require.Equal(t, tt.want, secretMatches(tt.stored, tt.secret))
		})
	}
}

// secretMatches folds case like strings.EqualFold, so the two must agree on every
// pair of short strings over an alphabet of case-folding corner cases.
func TestSecretMatchesAgreesWithEqualFold(t *testing.T) {
	t.Parallel()

	alphabet := []string{
		"a", "A", "k", "K", "\u212a", "s", "\u017f", "\u00df", "\u1e9e",
		"\u00e9", "\u00c9", "\u03c3", "\u03c2", "\u03a3", "1", "\xff", "\ufffd",
	}
	words := make([]string, 0, 1+(1+len(alphabet))*len(alphabet))
	words = append(words, "")

	for _, x := range alphabet {
		words = append(words, x)

		for _, y := range alphabet {
			words = append(words, x+y)
		}
	}

	for _, stored := range words {
		for _, secret := range words {
			want := stored != "" && secret != "" && strings.EqualFold(stored, secret)
			require.Equal(t, want, secretMatches(stored, secret), "%q %q", stored, secret)
		}
	}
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

			t.Run("interaction larger than byte limit is kept and keeps the newest", func(t *testing.T) {
				store := newStore(t, 0, 100)
				add(t, store, sharedTestRecords(0, 1, 8))
				add(t, store, sharedTestRecords(1, 2, 120))

				data, err := store.GetInteractionsWithIdForConsumer("oast.test", "a")
				require.NoError(t, err)
				require.Equal(t, sharedTestRecords(1, 2, 120), data)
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
	// Fixed TTL: probing the bucket must not refresh a sliding one, or this test
	// measures how often it looks instead of whether the eviction cleaned up.
	store, err := New(&Options{EvictionTTL: 100 * time.Millisecond, EvictionStrategy: EvictionStrategyFixed, DbPath: t.TempDir()})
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

	// The probe is what triggers the expiry, so poll it: a fixed wait against a
	// 100ms TTL is the flake, not the behaviour under test.
	require.Eventually(t, func() bool {
		_, found := store.cache.GetIfPresent("oast.test")
		return !found
	}, 10*time.Second, 10*time.Millisecond)
	require.Eventually(t, func() bool { return countRecords() == 0 }, 10*time.Second, 10*time.Millisecond)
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

// newSharedTestStore returns a store with the shared bucket "oast.test",
// limited to maxCount interactions, in memory or on disk.
func newSharedTestStore(t *testing.T, disk bool, maxCount int) *StorageDB {
	t.Helper()
	opts := &Options{EvictionTTL: time.Hour, MaxSharedInteractions: maxCount}
	if disk {
		opts.DbPath = t.TempDir()
	}
	store, err := New(opts)
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	require.NoError(t, store.SetID("oast.test"))
	return store
}

func addSharedTestRecords(t *testing.T, store *StorageDB, records []string) {
	t.Helper()
	for _, record := range records {
		require.NoError(t, store.AddInteractionWithId("oast.test", []byte(record)))
	}
}

func pollShared(t *testing.T, store *StorageDB, consumer string) []string {
	t.Helper()
	data, err := store.GetInteractionsWithIdForConsumer("oast.test", consumer)
	require.NoError(t, err)
	return data
}

// A bucket with a live consumer stays at its limit, so every stored
// interaction drops the oldest one. That must not touch the state of each
// consumer: anyone can add consumers with /register and /poll, and a store
// would then cost more with every consumer added.
func TestSharedBucketTrimCostIsIndependentOfConsumers(t *testing.T) {
	const limit, stores = 10, 50
	for _, disk := range []bool{false, true} {
		name := "memory"
		if disk {
			name = "disk"
		}
		t.Run(name, func(t *testing.T) {
			// rewrittenOffsets fills a bucket polled by n consumers, stores more
			// interactions than it holds and returns how many consumer offsets
			// changed while doing so.
			rewrittenOffsets := func(n int) int {
				store := newSharedTestStore(t, disk, limit)
				addSharedTestRecords(t, store, sharedTestRecords(0, limit, 8))
				for i := range n {
					require.Len(t, pollShared(t, store, fmt.Sprintf("consumer-%d", i)), limit)
				}
				value, err := store.GetCacheItem("oast.test")
				require.NoError(t, err)
				value.Lock()
				before := maps.Clone(value.ReadOffsets)
				value.Unlock()

				addSharedTestRecords(t, store, sharedTestRecords(limit, limit+stores, 8))

				value.Lock()
				defer value.Unlock()
				require.Equal(t, limit, store.dataLen(value))
				rewritten := 0
				for cid, pos := range before {
					if value.ReadOffsets[cid] != pos {
						rewritten++
					}
				}
				return rewritten
			}
			require.Equal(t, []int{0, 0}, []int{rewrittenOffsets(2), rewrittenOffsets(500)},
				"consumer offsets rewritten by %d stores into a full bucket, at 2 and at 500 consumers", stores)
		})
	}
}

// Consumers read from their own position whether the records they have not
// seen yet are all still there, partly dropped or all dropped, and a consumer
// that first polls after records were dropped gets what the bucket holds.
func TestSharedBucketPositionsSurviveTrims(t *testing.T) {
	for _, disk := range []bool{false, true} {
		name := "memory"
		if disk {
			name = "disk"
		}
		t.Run(name, func(t *testing.T) {
			t.Run("slow consumer whose records were dropped", func(t *testing.T) {
				store := newSharedTestStore(t, disk, 10)
				addSharedTestRecords(t, store, sharedTestRecords(0, 12, 8))
				require.Equal(t, sharedTestRecords(2, 12, 8), pollShared(t, store, "slow"))
				require.Equal(t, sharedTestRecords(2, 12, 8), pollShared(t, store, "fast"))

				// part of what slow has not seen is dropped
				addSharedTestRecords(t, store, sharedTestRecords(12, 17, 8))
				require.Equal(t, sharedTestRecords(12, 17, 8), pollShared(t, store, "fast"))
				addSharedTestRecords(t, store, sharedTestRecords(17, 25, 8))
				require.Equal(t, sharedTestRecords(15, 25, 8), pollShared(t, store, "slow"))
				require.Equal(t, sharedTestRecords(17, 25, 8), pollShared(t, store, "fast"))

				// none of the records slow had not seen is left
				addSharedTestRecords(t, store, sharedTestRecords(25, 60, 8))
				require.Equal(t, sharedTestRecords(50, 60, 8), pollShared(t, store, "slow"))
				require.Nil(t, pollShared(t, store, "slow"))
			})

			t.Run("consumer that registers after trims", func(t *testing.T) {
				store := newSharedTestStore(t, disk, 10)
				addSharedTestRecords(t, store, sharedTestRecords(0, 30, 8))
				require.Equal(t, sharedTestRecords(20, 30, 8), pollShared(t, store, "early"))
				addSharedTestRecords(t, store, sharedTestRecords(30, 33, 8))

				require.Equal(t, sharedTestRecords(23, 33, 8), pollShared(t, store, "late"))
				require.Nil(t, pollShared(t, store, "late"))
				addSharedTestRecords(t, store, sharedTestRecords(33, 35, 8))
				require.Equal(t, sharedTestRecords(33, 35, 8), pollShared(t, store, "late"))
				require.Equal(t, sharedTestRecords(30, 35, 8), pollShared(t, store, "early"))
			})

			t.Run("removing a consumer drops what the others have read", func(t *testing.T) {
				store := newSharedTestStore(t, disk, 10)
				addSharedTestRecords(t, store, sharedTestRecords(0, 20, 8))
				require.Equal(t, sharedTestRecords(10, 20, 8), pollShared(t, store, "b"))
				addSharedTestRecords(t, store, sharedTestRecords(20, 25, 8))
				require.Equal(t, sharedTestRecords(15, 25, 8), pollShared(t, store, "a"))

				require.NoError(t, store.RemoveConsumer("oast.test", "a"))
				value, err := store.GetCacheItem("oast.test")
				require.NoError(t, err)
				value.Lock()
				require.Equal(t, 5, store.dataLen(value))
				value.Unlock()
				require.Equal(t, sharedTestRecords(20, 25, 8), pollShared(t, store, "b"))
			})

			t.Run("draining the bucket keeps consumers in place", func(t *testing.T) {
				store := newSharedTestStore(t, disk, 10)
				addSharedTestRecords(t, store, sharedTestRecords(0, 3, 8))
				require.Equal(t, sharedTestRecords(0, 3, 8), pollShared(t, store, "a"))
				addSharedTestRecords(t, store, sharedTestRecords(3, 5, 8))
				data, err := store.GetInteractionsWithId("oast.test")
				require.NoError(t, err)
				require.Equal(t, sharedTestRecords(0, 5, 8), data)

				addSharedTestRecords(t, store, sharedTestRecords(5, 7, 8))
				require.Equal(t, sharedTestRecords(5, 7, 8), pollShared(t, store, "a"))
			})
		})
	}
}

// Stores and polls of a shared bucket run concurrently. Every consumer must
// get each record at most once and in the order it was stored, also while
// old records are being dropped, and must have seen what the bucket holds
// once the stores are done.
func TestSharedBucketConcurrentPollsSeeRecordsOnceInOrder(t *testing.T) {
	const writers, perWriter, consumers = 4, 300, 8
	for _, disk := range []bool{false, true} {
		name := "memory"
		if disk {
			name = "disk"
		}
		t.Run(name, func(t *testing.T) {
			store := newSharedTestStore(t, disk, 50)
			// poll is called from several goroutines, so it reports errors
			// with t.Error rather than stopping the test
			poll := func(consumer string) []string {
				data, err := store.GetInteractionsWithIdForConsumer("oast.test", consumer)
				if err != nil {
					t.Error(err)
				}
				return data
			}

			var writersDone sync.WaitGroup
			for w := range writers {
				writersDone.Go(func() {
					for i := range perWriter {
						if err := store.AddInteractionWithId("oast.test", fmt.Appendf(nil, "%d/%04d", w, i)); err != nil {
							t.Error(err)
						}
					}
				})
			}
			done := make(chan struct{})
			seen := make([][]string, consumers)
			var consumersDone sync.WaitGroup
			for c := range consumers {
				consumersDone.Go(func() {
					for {
						select {
						case <-done:
							seen[c] = append(seen[c], poll(fmt.Sprint(c))...)
							return
						default:
							seen[c] = append(seen[c], poll(fmt.Sprint(c))...)
						}
					}
				})
			}
			writersDone.Wait()
			close(done)
			consumersDone.Wait()

			value, err := store.GetCacheItem("oast.test")
			require.NoError(t, err)
			value.Lock()
			held, err := store.sharedRecords(value, "oast.test", 0)
			value.Unlock()
			require.NoError(t, err)
			require.Len(t, held, 50)

			for c, records := range seen {
				unique := make(map[string]bool, len(records))
				last := make(map[string]string, writers)
				for _, record := range records {
					require.False(t, unique[record], "consumer %d got %s twice", c, record)
					unique[record] = true
					writer, seq, _ := strings.Cut(record, "/")
					require.Greater(t, seq, last[writer], "consumer %d got %s out of order", c, record)
					last[writer] = seq
				}
				for _, record := range held {
					require.True(t, unique[record], "consumer %d never got %s", c, record)
				}
			}
		})
	}
}
