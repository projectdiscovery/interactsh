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
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/goburrow/cache"
	"github.com/google/uuid"
	"github.com/rs/xid"
	"github.com/stretchr/testify/require"
	"github.com/syndtr/goleveldb/leveldb"      //nolint:depguard // the tests inspect the LevelDB the store uses
	"github.com/syndtr/goleveldb/leveldb/opt"  //nolint:depguard // the tests inspect the LevelDB the store uses
	"github.com/syndtr/goleveldb/leveldb/util" //nolint:depguard // the tests inspect the LevelDB the store uses
)

func TestStorageSetIDPublicKey(t *testing.T) {
	mem, err := New(&Options{EvictionTTL: 1 * time.Hour})
	require.Nil(t, err)

	secret := uuid.New().String()
	correlationID := xid.New().String()

	// Generate a 2048-bit private-key
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	require.Nil(t, err, "could not generate rsa key")

	pub := priv.Public()

	pubkeyBytes, err := x509.MarshalPKIXPublicKey(pub)
	require.Nil(t, err, "could not marshal public key")

	pubkeyPem := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PUBLIC KEY",
		Bytes: pubkeyBytes,
	})

	encoded := base64.StdEncoding.EncodeToString(pubkeyPem)

	err = mem.SetIDPublicKey(correlationID, secret, encoded)
	require.Nil(t, err, "could not set correlation-id and rsa public key in storage")

	item, ok := mem.cache.GetIfPresent(correlationID)
	require.True(t, ok, "could not assert item value presence")
	require.NotNil(t, item, "could not get correlation-id item from storage")

	value, ok := item.(*CorrelationData)
	require.True(t, ok, "could not assert item value type as correlation data")

	require.Equal(t, secret, value.SecretKey, "could not get correct secret key")
}

func TestStorageAddGetInteractions(t *testing.T) {
	mem, err := New(&Options{EvictionTTL: 1 * time.Hour})
	require.Nil(t, err)

	secret := uuid.New().String()
	correlationID := xid.New().String()

	// Generate a 2048-bit private-key
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	require.Nil(t, err, "could not generate rsa key")

	pub := priv.Public()

	pubkeyBytes, err := x509.MarshalPKIXPublicKey(pub)
	require.Nil(t, err, "could not marshal public key")

	pubkeyPem := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PUBLIC KEY",
		Bytes: pubkeyBytes,
	})

	encoded := base64.StdEncoding.EncodeToString(pubkeyPem)

	err = mem.SetIDPublicKey(correlationID, secret, encoded)
	require.Nil(t, err, "could not set correlation-id and rsa public key in storage")

	dataOriginal := []byte("hello world, this is unencrypted interaction")
	err = mem.AddInteraction(correlationID, dataOriginal)
	require.Nil(t, err, "could not add interaction to storage")

	data, key, err := mem.GetInteractions(correlationID, secret)
	require.Nil(t, err, "could not get interaction from storage")

	decodedKey, err := base64.StdEncoding.DecodeString(key)
	require.Nil(t, err, "could not decode key")

	// Decrypt the key plaintext first
	keyPlaintext, err := rsa.DecryptOAEP(sha256.New(), rand.Reader, priv, decodedKey, nil)
	require.Nil(t, err, "could not decrypt key to plaintext")

	cipherText, err := base64.StdEncoding.DecodeString(data[0])
	require.Nil(t, err, "could not decode ciphertext")

	block, err := aes.NewCipher(keyPlaintext)
	require.Nil(t, err, "could not create aes cipher")

	if len(cipherText) < aes.BlockSize {
		require.Fail(t, "Cipher text is less than block size")
	}

	// IV is at the start of the Ciphertext
	iv := cipherText[:aes.BlockSize]
	cipherText = cipherText[aes.BlockSize:]

	// XORKeyStream can work in-place if the two arguments are the same.
	stream := cipher.NewCTR(block, iv)
	decoded := make([]byte, len(cipherText))
	stream.XORKeyStream(decoded, cipherText)

	require.Equal(t, dataOriginal, decoded, "could not get correct decrypted interaction")
}

func BenchmarkCacheParallelOther(b *testing.B) {
	cache := cache.New(cache.WithMaximumSize(DefaultOptions.MaxSize), cache.WithExpireAfterWrite(24*7*time.Hour))

	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			doStuffWithOtherCache(cache)
		}
	})
}

func doStuffWithOtherCache(cache cache.Cache) {
	for i := 0; i < 1e2; i++ {
		cache.Put(strconv.Itoa(i), "test")
		_, _ = cache.GetIfPresent(strconv.Itoa(i))
	}
}

// TestGetInteractionsWithIdForConsumer verifies per-consumer interaction polling and compaction behavior.
func TestGetInteractionsWithIdForConsumer(t *testing.T) {
	t.Run("two consumers independently receive all interactions", func(t *testing.T) {
		mem, err := New(&Options{EvictionTTL: 1 * time.Hour})
		require.NoError(t, err)
		defer func() {
			_ = mem.Close()
		}()

		require.NoError(t, mem.SetID("shared"))
		require.NoError(t, mem.AddInteractionWithId("shared", []byte("interaction-1")))
		require.NoError(t, mem.AddInteractionWithId("shared", []byte("interaction-2")))

		dataA, err := mem.GetInteractionsWithIdForConsumer("shared", "consumer-a")
		require.NoError(t, err)
		require.Equal(t, []string{"interaction-1", "interaction-2"}, dataA)

		dataB, err := mem.GetInteractionsWithIdForConsumer("shared", "consumer-b")
		require.NoError(t, err)
		require.Equal(t, []string{"interaction-1", "interaction-2"}, dataB)
	})

	t.Run("subsequent poll returns only unseen data", func(t *testing.T) {
		mem, err := New(&Options{EvictionTTL: 1 * time.Hour})
		require.NoError(t, err)
		defer func() {
			_ = mem.Close()
		}()

		require.NoError(t, mem.SetID("shared"))
		require.NoError(t, mem.AddInteractionWithId("shared", []byte("msg-1")))

		dataA, err := mem.GetInteractionsWithIdForConsumer("shared", "consumer-a")
		require.NoError(t, err)
		require.Equal(t, []string{"msg-1"}, dataA)

		require.NoError(t, mem.AddInteractionWithId("shared", []byte("msg-2")))
		require.NoError(t, mem.AddInteractionWithId("shared", []byte("msg-3")))

		// consumer-a should only see new data
		dataA2, err := mem.GetInteractionsWithIdForConsumer("shared", "consumer-a")
		require.NoError(t, err)
		require.Equal(t, []string{"msg-2", "msg-3"}, dataA2)

		// consumer-b sees everything on first poll
		dataB, err := mem.GetInteractionsWithIdForConsumer("shared", "consumer-b")
		require.NoError(t, err)
		require.Equal(t, []string{"msg-1", "msg-2", "msg-3"}, dataB)
	})

	t.Run("empty poll returns nil", func(t *testing.T) {
		mem, err := New(&Options{EvictionTTL: 1 * time.Hour})
		require.NoError(t, err)
		defer func() {
			_ = mem.Close()
		}()

		require.NoError(t, mem.SetID("shared"))

		data, err := mem.GetInteractionsWithIdForConsumer("shared", "consumer-a")
		require.NoError(t, err)
		require.Nil(t, data)
	})

	t.Run("RemoveConsumer compacts data read by remaining consumers", func(t *testing.T) {
		mem, err := New(&Options{EvictionTTL: 1 * time.Hour})
		require.NoError(t, err)
		defer func() {
			_ = mem.Close()
		}()

		require.NoError(t, mem.SetID("shared"))
		require.NoError(t, mem.AddInteractionWithId("shared", []byte("msg-1")))
		require.NoError(t, mem.AddInteractionWithId("shared", []byte("msg-2")))

		// Both consumers read all data
		_, err = mem.GetInteractionsWithIdForConsumer("shared", "consumer-a")
		require.NoError(t, err)
		_, err = mem.GetInteractionsWithIdForConsumer("shared", "consumer-b")
		require.NoError(t, err)

		// Remove consumer-a — consumer-b already read all, so data is compacted
		require.NoError(t, mem.RemoveConsumer("shared", "consumer-a"))

		item, _ := mem.cache.GetIfPresent("shared")
		value := item.(*CorrelationData)
		value.Lock()
		require.Nil(t, value.Data)
		_, hasA := value.ReadOffsets["consumer-a"]
		require.False(t, hasA)
		value.Unlock()
	})

	t.Run("RemoveConsumer partial compaction", func(t *testing.T) {
		mem, err := New(&Options{EvictionTTL: 1 * time.Hour})
		require.NoError(t, err)
		defer func() {
			_ = mem.Close()
		}()

		require.NoError(t, mem.SetID("shared"))
		for i := range 5 {
			require.NoError(t, mem.AddInteractionWithId("shared", []byte("msg-"+strconv.Itoa(i))))
		}

		// consumer-a reads all 5
		dataA, err := mem.GetInteractionsWithIdForConsumer("shared", "consumer-a")
		require.NoError(t, err)
		require.Len(t, dataA, 5)

		// consumer-b reads 3 (of the 5 total, offset advances to 5 as well since it reads all)
		// Actually, consumer-b also reads all 5
		dataB, err := mem.GetInteractionsWithIdForConsumer("shared", "consumer-b")
		require.NoError(t, err)
		require.Len(t, dataB, 5)

		// Remove consumer-a — consumer-b at offset 5, trim data[:5]
		require.NoError(t, mem.RemoveConsumer("shared", "consumer-a"))

		item, _ := mem.cache.GetIfPresent("shared")
		value := item.(*CorrelationData)
		value.Lock()
		require.Nil(t, value.Data)
		// positions are sequence numbers: consumer-b stays at 5, the head moves up to it
		require.Equal(t, uint64(5), value.ReadOffsets["consumer-b"])
		require.Equal(t, uint64(5), value.sharedHead)
		value.Unlock()
	})

	t.Run("stale consumer eviction", func(t *testing.T) {
		// Use long cache TTL but short consumer staleness check
		mem, err := New(&Options{EvictionTTL: 1 * time.Hour})
		require.NoError(t, err)
		defer func() {
			_ = mem.Close()
		}()

		require.NoError(t, mem.SetID("shared"))
		require.NoError(t, mem.AddInteractionWithId("shared", []byte("msg-1")))

		// consumer-a reads data
		_, err = mem.GetInteractionsWithIdForConsumer("shared", "consumer-a")
		require.NoError(t, err)

		// Manually backdate consumer-a's LastSeen to simulate staleness
		item, _ := mem.cache.GetIfPresent("shared")
		value := item.(*CorrelationData)
		value.Lock()
		value.LastSeen["consumer-a"] = time.Now().Add(-2 * time.Hour)
		value.Unlock()

		require.NoError(t, mem.AddInteractionWithId("shared", []byte("msg-2")))

		// consumer-b polls — stale consumer-a should be evicted
		dataB, err := mem.GetInteractionsWithIdForConsumer("shared", "consumer-b")
		require.NoError(t, err)
		require.Contains(t, dataB, "msg-2")

		value.Lock()
		_, hasStale := value.ReadOffsets["consumer-a"]
		require.False(t, hasStale, "stale consumer should be evicted")
		value.Unlock()
	})

	t.Run("max buffer cap enforced", func(t *testing.T) {
		bufferCap := 100
		mem, err := New(&Options{EvictionTTL: 1 * time.Hour, MaxSharedInteractions: bufferCap})
		require.NoError(t, err)
		defer func() {
			_ = mem.Close()
		}()

		require.NoError(t, mem.SetID("shared"))

		total := bufferCap + 50
		for i := range total {
			require.NoError(t, mem.AddInteractionWithId("shared", []byte("msg-"+strconv.Itoa(i))))
		}

		// First poll triggers buffer cap enforcement
		_, err = mem.GetInteractionsWithIdForConsumer("shared", "consumer-a")
		require.NoError(t, err)

		// Verify buffer was capped after the read
		item, _ := mem.cache.GetIfPresent("shared")
		value := item.(*CorrelationData)
		value.Lock()
		require.LessOrEqual(t, len(value.Data), bufferCap)
		value.Unlock()
	})

	t.Run("RemoveConsumer last consumer discards all data", func(t *testing.T) {
		mem, err := New(&Options{EvictionTTL: 1 * time.Hour})
		require.NoError(t, err)
		defer func() {
			_ = mem.Close()
		}()

		require.NoError(t, mem.SetID("shared"))
		require.NoError(t, mem.AddInteractionWithId("shared", []byte("msg-1")))

		_, err = mem.GetInteractionsWithIdForConsumer("shared", "consumer-a")
		require.NoError(t, err)

		// Remove the only consumer — all data should be discarded
		require.NoError(t, mem.RemoveConsumer("shared", "consumer-a"))

		item, _ := mem.cache.GetIfPresent("shared")
		value := item.(*CorrelationData)
		value.Lock()
		require.Nil(t, value.Data)
		require.Empty(t, value.ReadOffsets)
		value.Unlock()
	})
}

// TestSlidingEvictionStrategy verifies cache entries expire after TTL from last access.
func TestSlidingEvictionStrategy(t *testing.T) {
	testTTL := 100 * time.Millisecond
	smallDelay := 10 * time.Millisecond
	mem, err := New(&Options{EvictionTTL: testTTL, EvictionStrategy: EvictionStrategySliding})
	require.Nil(t, err)
	defer func() {
		_ = mem.Close()
	}()

	err = mem.SetID("test-sliding")
	require.Nil(t, err)

	// Access after half TTL - should extend expiration
	time.Sleep(testTTL / 2)
	_, ok := mem.cache.GetIfPresent("test-sliding")
	require.True(t, ok)

	// Still present after original TTL due to sliding window
	time.Sleep(testTTL/2 + smallDelay)
	_, ok = mem.cache.GetIfPresent("test-sliding")
	require.True(t, ok)

	// Should be expired after full TTL despite access
	time.Sleep(testTTL + smallDelay)
	_, ok = mem.cache.GetIfPresent("test-sliding")
	require.False(t, ok)
}

// TestFixedEvictionStrategy verifies cache entries expire after TTL from initial insertion.
func TestFixedEvictionStrategy(t *testing.T) {
	testTTL := 100 * time.Millisecond
	mem, err := New(&Options{EvictionTTL: testTTL, EvictionStrategy: EvictionStrategyFixed})
	require.Nil(t, err)
	defer func() {
		_ = mem.Close()
	}()

	err = mem.SetID("test-fixed")
	require.Nil(t, err)

	// Access after half TTL - should NOT extend expiration
	time.Sleep(testTTL / 2)
	_, ok := mem.cache.GetIfPresent("test-fixed")
	require.True(t, ok)

	// Should be expired after full TTL despite access
	time.Sleep(testTTL/2 + 10*time.Millisecond)
	_, ok = mem.cache.GetIfPresent("test-fixed")
	require.False(t, ok)
}

// TestStorageSessionSizeLimit verifies that a correlation-id that is not
// polled cannot buffer more than MaxSessionSize bytes of interactions, in
// memory and on disk, and that a poll makes room again.
func TestStorageSessionSizeLimit(t *testing.T) {
	tests := []struct {
		name   string
		dbPath string
	}{
		{name: "memory"},
		{name: "disk", dbPath: t.TempDir()},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			db, err := New(&Options{EvictionTTL: time.Hour, DbPath: tt.dbPath, MaxSessionSize: 4096})
			require.NoError(t, err)
			defer func() {
				_ = db.Close()
			}()

			priv, pub := generateRSAKeyPair(t)
			secret := uuid.New().String()
			correlationID := xid.New().String()
			require.NoError(t, db.SetIDPublicKey(correlationID, secret, pub))

			// four interactions of 1000 bytes fit in 4096, the rest do not
			interaction := bytes.Repeat([]byte("a"), 1000)
			for i := 0; i < 4; i++ {
				require.NoError(t, db.AddInteraction(correlationID, interaction))
			}
			for i := 0; i < 6; i++ {
				require.ErrorIs(t, db.AddInteraction(correlationID, interaction), ErrSessionBufferFull)
			}

			data, key, err := db.GetInteractions(correlationID, secret)
			require.NoError(t, err)
			require.Len(t, data, 4)
			require.Equal(t, interaction, clientDecrypt(t, priv, key, data[0]))

			require.NoError(t, db.AddInteraction(correlationID, interaction), "a poll must free the buffer")
		})
	}
}

// TestStorageSessionSizeLimitTakesOneLargeInteraction verifies that an empty
// buffer takes one interaction larger than MaxSessionSize, so that raising
// -max-body-size past it does not drop exactly those bodies, and that nothing
// else is buffered until a poll.
func TestStorageSessionSizeLimitTakesOneLargeInteraction(t *testing.T) {
	tests := []struct {
		name   string
		dbPath string
	}{
		{name: "memory"},
		{name: "disk", dbPath: t.TempDir()},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			db, err := New(&Options{EvictionTTL: time.Hour, DbPath: tt.dbPath, MaxSessionSize: 4096})
			require.NoError(t, err)
			defer func() {
				_ = db.Close()
			}()

			priv, pub := generateRSAKeyPair(t)
			secret := uuid.New().String()
			correlationID := xid.New().String()
			require.NoError(t, db.SetIDPublicKey(correlationID, secret, pub))

			large := bytes.Repeat([]byte("a"), 10000)
			require.NoError(t, db.AddInteraction(correlationID, large))
			require.ErrorIs(t, db.AddInteraction(correlationID, []byte("b")), ErrSessionBufferFull)
			require.ErrorIs(t, db.AddInteraction(correlationID, large), ErrSessionBufferFull)

			data, key, err := db.GetInteractions(correlationID, secret)
			require.NoError(t, err)
			require.Len(t, data, 1)
			require.Equal(t, large, clientDecrypt(t, priv, key, data[0]))

			require.NoError(t, db.AddInteraction(correlationID, large), "a poll must free the buffer")
		})
	}
}

func TestEmptySecretRejectedForSharedBuckets(t *testing.T) {
	mem, err := New(&Options{EvictionTTL: time.Hour})
	require.Nil(t, err)
	defer func() {
		_ = mem.Close()
	}()

	sharedID := "shared-bucket"
	require.NoError(t, mem.SetID(sharedID))

	// GetInteractions with empty secret must fail
	_, _, err = mem.GetInteractions(sharedID, "")
	require.Error(t, err, "empty secret must not allow polling shared bucket")

	// RemoveID with empty secret must fail
	err = mem.RemoveID(sharedID, "")
	require.Error(t, err, "empty secret must not allow deregistering shared bucket")

	// UpdateUploads with empty secret must fail
	err = mem.UpdateUploads(sharedID, "", func(f []UploadedFile) ([]UploadedFile, error) {
		return f, nil
	})
	require.ErrorIs(t, err, ErrInvalidSecretKey, "empty secret must not allow uploads to shared bucket")
}

// newDiskStore returns a disk store and a public key to register sessions with.
func newDiskStore(t *testing.T) (*StorageDB, string) {
	t.Helper()
	//nolint:exhaustruct,exhaustruct_v5 // only the options under test
	store, err := New(&Options{EvictionTTL: time.Hour, DbPath: t.TempDir()})
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })

	_, pub := generateRSAKeyPair(t)

	return store, pub
}

// addRecords stores n interactions of size bytes for a session.
func addRecords(t *testing.T, store *StorageDB, correlationID string, n, size int) {
	t.Helper()

	record := bytes.Repeat([]byte("x"), size)

	for range n {
		require.NoError(t, store.AddInteraction(correlationID, record))
	}
}

// countKeys returns the number of records in the database.
func countKeys(t *testing.T, store *StorageDB) int {
	t.Helper()

	iter := store.db.NewIterator(nil, nil)

	defer iter.Release()

	count := 0
	for iter.Next() {
		count++
	}

	require.NoError(t, iter.Error())

	return count
}

// coldDB moves everything the store holds into table files and reopens the
// database without a block cache, so that IORead counts every block a later
// lookup reads.
func coldDB(t *testing.T, store *StorageDB) {
	t.Helper()
	//nolint:exhaustruct,exhaustruct_v5 // the zero range is the whole database
	require.NoError(t, store.db.CompactRange(util.Range{}))
	require.NoError(t, store.db.Close())

	//nolint:exhaustruct,exhaustruct_v5 // only the cache is turned off
	db, err := leveldb.OpenFile(store.dbpath, &opt.Options{DisableBlockCache: true})
	require.NoError(t, err)

	store.db = db
}

func bytesRead(t *testing.T, store *StorageDB) uint64 {
	t.Helper()

	var stats leveldb.DBStats

	require.NoError(t, store.db.Stats(&stats))

	return stats.IORead
}

// A session with nothing stored must not touch the disk, whatever its
// neighbours hold. Its id sorts right below a session with a large backlog,
// which is where a lookup of an absent key used to load the whole backlog.
func TestDiskEmptySessionNeverReadsDatabase(t *testing.T) {
	t.Parallel()

	store, pub := newDiskStore(t)

	const backlog = 300 << 10

	for _, id := range []string{"id-0", "id-a", "id-a1", "id-b"} {
		require.NoError(t, store.SetIDPublicKey(id, "secret-"+id, pub))
	}

	addRecords(t, store, "id-0", 1, 10)
	addRecords(t, store, "id-b", backlog>>10, 1<<10)
	coldDB(t, store)

	before := bytesRead(t, store)
	data, _, err := store.GetInteractions("id-a", "secret-id-a")
	require.NoError(t, err)
	require.Empty(t, data)
	require.NoError(t, store.AddInteraction("id-a1", []byte("first")))
	require.Equal(t, before, bytesRead(t, store), "polling and appending for an empty session must not read the database")
}

// The lookups of a session read its own records and nothing else, so a
// neighbour's backlog is neither returned nor loaded.
func TestDiskPollReadsOnlyOwnRecords(t *testing.T) {
	t.Parallel()

	store, pub := newDiskStore(t)

	const backlog = 300 << 10

	require.NoError(t, store.SetIDPublicKey("id-a", "secret-a", pub))
	require.NoError(t, store.SetIDPublicKey("id-b", "secret-b", pub))
	require.NoError(t, store.SetIDPublicKey("id-c", "secret-c", pub))
	addRecords(t, store, "id-a", backlog>>10, 1<<10)
	addRecords(t, store, "id-b", 2, 100)
	addRecords(t, store, "id-c", backlog>>10, 1<<10)
	coldDB(t, store)

	before := bytesRead(t, store)
	data, _, err := store.GetInteractions("id-b", "secret-b")
	require.NoError(t, err)
	require.Len(t, data, 2)
	require.Less(t, bytesRead(t, store)-before, uint64(backlog/4), "a poll must not load the records of its neighbours")

	data, _, err = store.GetInteractions("id-a", "secret-a")
	require.NoError(t, err)
	require.Len(t, data, backlog>>10, "the neighbours' records are still there")
}

func TestDiskPollKeepsOrderAndDeletesAfterRead(t *testing.T) {
	t.Parallel()

	store, _ := newDiskStore(t)
	priv, pub := generateRSAKeyPair(t)
	require.NoError(t, store.SetIDPublicKey("id-a", "secret-a", pub))

	const total = 40

	for i := range total {
		require.NoError(t, store.AddInteraction("id-a", []byte(strconv.Itoa(i))))
	}

	data, key, err := store.GetInteractions("id-a", "secret-a")
	require.NoError(t, err)
	require.Len(t, data, total)

	for i, d := range data {
		require.Equal(t, strconv.Itoa(i), string(clientDecrypt(t, priv, key, d)))
	}

	require.Zero(t, countKeys(t, store), "a poll deletes what it returned")

	data, _, err = store.GetInteractions("id-a", "secret-a")
	require.NoError(t, err)
	require.Empty(t, data)

	require.NoError(t, store.AddInteraction("id-a", []byte("again")))

	data, key, err = store.GetInteractions("id-a", "secret-a")
	require.NoError(t, err)
	require.Len(t, data, 1)
	require.Equal(t, "again", string(clientDecrypt(t, priv, key, data[0])))
}

// A failed read returns the error, keeps the interactions and keeps counting
// them against the session size limit.
func TestDiskPollKeepsInteractionsOnReadError(t *testing.T) {
	t.Parallel()

	store, pub := newDiskStore(t)
	store.Options.MaxSessionSize = 40

	require.NoError(t, store.SetIDPublicKey("id-a", "secret-a", pub))
	addRecords(t, store, "id-a", 3, 10)

	require.NoError(t, store.db.Close())

	_, _, err := store.GetInteractions("id-a", "secret-a")
	require.Error(t, err)

	reopened, err := leveldb.OpenFile(store.dbpath, nil)
	require.NoError(t, err)

	store.db = reopened

	over := bytes.Repeat([]byte("x"), 20)
	require.ErrorIs(t, store.AddInteraction("id-a", over), ErrSessionBufferFull)

	data, _, err := store.GetInteractions("id-a", "secret-a")
	require.NoError(t, err)
	require.Len(t, data, 3)
	require.NoError(t, store.AddInteraction("id-a", over), "a poll that returns them frees the buffer")
}

// Re-registering an id after its session was dropped starts from an empty
// session, and the old session's records are gone.
func TestDiskReRegistrationDoesNotSeeThePredecessor(t *testing.T) {
	t.Parallel()

	store, pub := newDiskStore(t)
	require.NoError(t, store.SetIDPublicKey("id-a", "secret-a", pub))
	addRecords(t, store, "id-a", 3, 10)
	require.NoError(t, store.RemoveID("id-a", "secret-a"))
	require.Zero(t, countKeys(t, store))

	waitFor(t, 10*time.Second, func() bool {
		store.registeredMu.Lock()
		defer store.registeredMu.Unlock()

		_, taken := store.registered["id-a"]

		return !taken
	}, "the registration record should be dropped with the cache entry")

	require.NoError(t, store.SetIDPublicKey("id-a", "secret-a", pub))

	data, _, err := store.GetInteractions("id-a", "secret-a")
	require.NoError(t, err)
	require.Empty(t, data)
}

// An AddInteraction that already holds the session can run after the session
// was removed. It must not leave a record that nothing will ever read.
func TestDiskAddAfterRemovalLeavesNoRecord(t *testing.T) {
	t.Parallel()

	store, pub := newDiskStore(t)
	require.NoError(t, store.SetIDPublicKey("id-a", "secret-a", pub))
	addRecords(t, store, "id-a", 1, 10)

	value, err := store.GetCacheItem("id-a")
	require.NoError(t, err)

	store.onCacheRemoval("id-a", value)
	require.Zero(t, countKeys(t, store))

	// the cache entry is still there, as it is for a caller that looked it up
	// before the removal ran
	require.ErrorIs(t, store.AddInteraction("id-a", []byte("late")), ErrCorrelationIdNotFound)

	require.Zero(t, countKeys(t, store))
}

// The removal callback runs on the cache's only event goroutine, so it must
// not wait for the session lock, which an upload holds while it writes files.
func TestDiskRemovalDoesNotWaitForSessionLock(t *testing.T) {
	t.Parallel()

	store, pub := newDiskStore(t)
	require.NoError(t, store.SetIDPublicKey("id-a", "secret-a", pub))
	addRecords(t, store, "id-a", 2, 10)

	value, err := store.GetCacheItem("id-a")
	require.NoError(t, err)

	done := make(chan struct{})

	value.Lock()

	go func() {
		store.onCacheRemoval("id-a", value)
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(10 * time.Second):
		value.Unlock()
		t.Fatal("onCacheRemoval is blocked on the session lock")
	}

	value.Unlock()

	require.Zero(t, countKeys(t, store))
}

// Adders and a poller race the removal of a session.
func TestDiskAddVersusRemoveLeavesNoRecord(t *testing.T) {
	t.Parallel()

	store, pub := newDiskStore(t)

	for round := range 30 {
		correlationID := "id-" + strconv.Itoa(round)
		require.NoError(t, store.SetIDPublicKey(correlationID, "secret", pub))

		var adders sync.WaitGroup

		for range 4 {
			adders.Go(func() {
				for range 20 {
					_ = store.AddInteraction(correlationID, []byte("data"))
				}
			})
		}

		adders.Go(func() {
			for range 5 {
				_, _, _ = store.GetInteractions(correlationID, "secret")
			}
		})
		adders.Go(func() {
			_ = store.RemoveID(correlationID, "secret")
		})
		adders.Wait()

		require.Zero(t, countKeys(t, store), "round %d", round)
	}
}

// Both RemoveID and the removal callback drop a session. The second drop must
// find nothing left to delete.
func TestDiskDropSessionRecordsTheDeletion(t *testing.T) {
	t.Parallel()

	store, _ := newDiskStore(t)

	var session CorrelationData

	session.diskKey.Store(1)
	session.diskNext.Store(3)

	require.NoError(t, store.dropSession(&session))
	require.Equal(t, uint64(3), session.diskFirst.Load())
}

// Close deletes the database directory and New always opens a fresh one, so
// no database written by an earlier layout is ever read.
func TestDiskCloseRemovesTheDatabase(t *testing.T) {
	t.Parallel()

	store, pub := newDiskStore(t)
	require.NoError(t, store.SetIDPublicKey("id-a", "secret-a", pub))
	addRecords(t, store, "id-a", 1, 10)
	require.DirExists(t, store.dbpath)
	require.NoError(t, store.Close())
	require.NoDirExists(t, store.dbpath)
}
