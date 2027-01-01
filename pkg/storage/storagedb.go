// storage implements a encrypted memory mechanism
package storage

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/goburrow/cache"
	"github.com/pkg/errors"
	fileutil "github.com/projectdiscovery/utils/file"
	permissionutil "github.com/projectdiscovery/utils/permission"
	"github.com/rs/xid"
	"github.com/syndtr/goleveldb/leveldb"
	"github.com/syndtr/goleveldb/leveldb/opt"
	"github.com/syndtr/goleveldb/leveldb/util"
	"go.uber.org/multierr"
)

// Storage is an storage for interactsh interaction data as well
// as correlation-id -> rsa-public-key data.
type StorageDB struct {
	Options *Options
	cache   cache.Cache
	db      *leveldb.DB
	dbpath  string
	// registerMu makes "id is free" and "store the id" one step, so two
	// concurrent registrations of the same correlation id cannot both win.
	registerMu sync.Mutex
	// registered tracks the ids handed out by SetIDPublicKey. The cache does
	// not make a new entry visible synchronously when it is at capacity (the
	// insertion is queued for its policy worker), so the registration check
	// cannot rely on the cache alone. An id is dropped again only when the
	// cache reports the removal of that exact registration.
	registeredMu sync.Mutex
	registered   map[string]*registeredEntry
	// pendingReReg holds re-registrations of expired ids whose cache entry
	// removal has not completed yet. Publishing the replacement before the
	// removal runs lands it on the doomed cache entry (goburrow/cache reuses
	// the slot for Put and the queued delete then drops the new value), so
	// the removal callback completes the publish.
	pendingMu    sync.Mutex
	pendingReReg map[string]*CorrelationData
	// publishing holds ids whose promoted registration is recorded in
	// registered but whose cache insert has not completed yet. Such an id
	// cannot be expired, so the stale check must not treat it as expired.
	publishing map[string]struct{}
	// sessionKeys hands out the number that names the disk records of a
	// session, see sessionRecordKey.
	sessionKeys atomic.Uint64
}

// New creates a new storage instance for interactsh data.
func New(options *Options) (*StorageDB, error) {
	if options.MaxSharedInteractions <= 0 {
		options.MaxSharedInteractions = defaultMaxSharedInteractions
	}
	if options.MaxSharedBytes <= 0 {
		options.MaxSharedBytes = defaultMaxSharedBytes
	}
	if options.MaxSessionSize <= 0 {
		options.MaxSessionSize = defaultMaxSessionSize
	}
	storageDB := &StorageDB{Options: options, registered: map[string]*registeredEntry{}, pendingReReg: map[string]*CorrelationData{}, publishing: map[string]struct{}{}}
	cacheOptions := []cache.Option{
		cache.WithMaximumSize(options.MaxSize),
	}
	if options.EvictionTTL > 0 {
		switch options.EvictionStrategy {
		case EvictionStrategyFixed:
			cacheOptions = append(cacheOptions, cache.WithExpireAfterWrite(options.EvictionTTL))
		case EvictionStrategySliding:
			fallthrough
		default:
			cacheOptions = append(cacheOptions, cache.WithExpireAfterAccess(options.EvictionTTL))
		}
	}
	cacheOptions = append(cacheOptions, cache.WithRemovalListener(storageDB.onCacheRemoval))
	cacheDb := cache.New(cacheOptions...)
	storageDB.cache = cacheDb

	if options.UseDisk() {
		// if the path exists we create a random temporary subfolder
		if !fileutil.FolderExists(options.DbPath) {
			return nil, errors.New("folder doesn't exist")
		}
		dbpath := filepath.Join(options.DbPath, xid.New().String())

		if err := os.MkdirAll(dbpath, permissionutil.ConfigFolderPermission); err != nil {
			return nil, err
		}
		levDb, err := leveldb.OpenFile(dbpath, &opt.Options{})
		if err != nil {
			return nil, err
		}
		storageDB.dbpath = dbpath
		storageDB.db = levDb
	}

	return storageDB, nil
}

func (s *StorageDB) onCacheRemoval(key cache.Key, value cache.Value) {
	k, ok := key.(string)
	if !ok {
		return
	}
	// Forget the registration, but only if the removed value is the one we
	// recorded: a stale removal event must not clobber a re-registration.
	var replacement *CorrelationData
	if cd, isCorrelation := value.(*CorrelationData); isCorrelation {
		s.registeredMu.Lock()
		if cur, ok := s.registered[k]; ok && cur.data == cd {
			delete(s.registered, k)
		}
		// The handoff from pendingReReg to registered stays inside
		// registeredMu so a concurrent SetIDPublicKey either sees the id as
		// taken or publishes first; it can never slip into the gap.
		s.pendingMu.Lock()
		data, pending := s.pendingReReg[k]
		s.pendingMu.Unlock()
		if pending {
			replacement = data
		}
		s.registeredMu.Unlock()
	}
	if s.Options.UseDisk() && s.db != nil {
		if cd, isCorrelation := value.(*CorrelationData); isCorrelation {
			_ = s.dropSession(cd)
		}
		s.deleteSharedRecords(k)
	}
	// The replacement can take the id - unless it was cancelled meanwhile
	// (RemoveID drops it from pendingReReg), in which case it must stay gone.
	// Never Put from the cache's event worker: the events channel
	// (64 entries) can fill under polling load and a blocked send would deadlock
	// the worker. The expired entry is out of the store, so a detached Put lands
	// on a fresh slot.
	publish := false
	if replacement != nil {
		s.registeredMu.Lock()
		s.pendingMu.Lock()
		current, stillPending := s.pendingReReg[k]
		publish = stillPending && current == replacement
		if publish {
			delete(s.pendingReReg, k)
			s.registered[k] = &registeredEntry{data: replacement, at: time.Now()}
			s.publishing[k] = struct{}{}
		}
		s.pendingMu.Unlock()
		s.registeredMu.Unlock()
	}
	if replacement != nil && !publish {
		s.cancelReplacement(replacement)
	}
	if publish {
		go func() {
			s.cache.Put(k, replacement)
			s.registeredMu.Lock()
			delete(s.publishing, k)
			s.registeredMu.Unlock()
		}()
	}
	cd, _ := value.(*CorrelationData)
	// Only fire for client sessions (entries with a SecretKey),
	// not for token/domain entries created via SetID.
	if s.Options.OnRemoval != nil {
		if cd != nil && cd.SecretKey != "" {
			s.Options.OnRemoval()
		}
	}
	if s.Options.OnEviction != nil {
		s.Options.OnEviction(k, cd)
	}
}

// cancelReplacement accounts for a replacement registration that was accepted
// but never published, because the id was removed while its predecessor's
// cleanup ran. The server counted it as a session when SetIDPublicKey returned,
// so the count has to come down here or it stays up for good.
func (s *StorageDB) cancelReplacement(replacement *CorrelationData) {
	if s.Options.OnRemoval != nil && replacement != nil && replacement.SecretKey != "" {
		s.Options.OnRemoval()
	}
}

func (s *StorageDB) GetCacheMetrics() (*CacheMetrics, error) {
	info := &cache.Stats{}
	s.cache.Stats(info)

	cacheMetrics := &CacheMetrics{
		HitCount:         info.HitCount,
		MissCount:        info.MissCount,
		LoadSuccessCount: info.LoadSuccessCount,
		LoadErrorCount:   info.LoadErrorCount,
		TotalLoadTime:    info.TotalLoadTime,
		EvictionCount:    info.EvictionCount,
	}

	return cacheMetrics, nil
}

// registeredEntry records when an id was registered so a cache miss can tell
// an expired registration (re-register is the client restoring its session)
// from a fresh one whose insertion is still queued at capacity (re-register
// would be a duplicate).
type registeredEntry struct {
	data *CorrelationData
	at   time.Time
	// removed marks an id RemoveID has released: the cache's removal is still
	// queued, so the id stays reserved (and unusable) until the removal
	// callback drops this record. Accepting a new registration before then
	// would put it in the invalidated slot, and the queued removal would delete
	// the replacement.
	removed bool
}

// correlationData returns the registration data recorded for an id. A cache miss
// is not proof that the id is unknown: the cache does not make a new entry
// visible synchronously when it is at capacity (the insertion is queued for its
// policy worker), so a registration that has just returned can still be missing
// from it. registered is the synchronous record of the same value and answers
// for a cache miss.
//
// wrongType reports that the cache holds a value of another type for the id,
// which is a broken entry rather than a missing one.
func (s *StorageDB) correlationData(id string) (data *CorrelationData, found, wrongType bool) {
	if item, ok := s.cache.GetIfPresent(id); ok {
		value, isCorrelation := item.(*CorrelationData)
		if !isCorrelation {
			return nil, false, true
		}
		return value, true, false
	}
	s.registeredMu.Lock()
	defer s.registeredMu.Unlock()
	if entry, ok := s.registered[id]; ok {
		if entry.removed {
			return nil, false, false
		}
		// An entry old enough to have expired is on its way out: the removal
		// callback has not run yet, and answering for it would revive a session
		// the store has already dropped.
		if s.Options.EvictionTTL > 0 && time.Since(entry.at) > s.Options.EvictionTTL {
			return nil, false, false
		}
		return entry.data, true, false
	}
	return nil, false, false
}

// SetIDPublicKey sets the correlation ID and publicKey into the cache for further operations.
func (s *StorageDB) SetIDPublicKey(correlationID, secretKey, publicKey string) error {
	s.registerMu.Lock()
	defer s.registerMu.Unlock()
	// Refresh the cache entry first: with sliding expiry a keep-alive
	// re-registration is what keeps the session alive, and a cache hit must
	// record the access before the duplicate is rejected.
	_, found := s.cache.GetIfPresent(correlationID)
	// The synchronous registered map stays authoritative on a cache miss: at
	// capacity a cache Put only queues the insertion, so a cache miss here
	// does not prove the id is free.
	s.registeredMu.Lock()
	entry, taken := s.registered[correlationID]
	stale := taken && !entry.removed && s.Options.EvictionTTL > 0 && time.Since(entry.at) > s.Options.EvictionTTL
	if _, inflight := s.publishing[correlationID]; inflight {
		// The replacement is recorded but not yet in the cache; an id that
		// was never published cannot be expired, and a second registration
		// must not pass on its age.
		stale = false
	}
	if !found && !taken {
		// A re-registration already waiting on the removal of the expired
		// entry is still a duplicate; publishing over it would race the same
		// doomed slot.
		s.pendingMu.Lock()
		_, waiting := s.pendingReReg[correlationID]
		s.pendingMu.Unlock()
		taken = waiting
	}
	s.registeredMu.Unlock()
	if found || (taken && !stale) {
		return errors.New("correlation-id provided already exists")
	}
	publicKeyData, err := ParseB64RSAPublicKeyFromPEM(publicKey)
	if err != nil {
		return errors.Wrap(err, "could not read public Key")
	}
	aesKey := make([]byte, 32)
	if _, err := rand.Read(aesKey); err != nil {
		return errors.Wrap(err, "could not generate AES key")
	}

	ciphertext, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, publicKeyData, aesKey, []byte(""))
	if err != nil {
		return errors.New("could not encrypt event data")
	}

	data := &CorrelationData{
		SecretKey:       secretKey,
		AESKey:          aesKey,
		AESKeyEncrypted: base64.StdEncoding.EncodeToString(ciphertext),
	}
	if stale {
		// The expired cache entry's removal is queued but has not run; hand
		// the replacement to the removal callback instead of publishing over
		// the doomed slot. If the removal already completed, publish directly.
		s.registeredMu.Lock()
		if _, still := s.registered[correlationID]; still {
			delete(s.registered, correlationID)
			s.pendingMu.Lock()
			s.pendingReReg[correlationID] = data
			s.pendingMu.Unlock()
			s.registeredMu.Unlock()
			return nil
		}
		s.registeredMu.Unlock()
	}
	// Record the registration before the cache Put so a competing caller sees
	// it even while the insertion is still queued at capacity.
	s.registeredMu.Lock()
	s.registered[correlationID] = &registeredEntry{data: data, at: time.Now()}
	s.registeredMu.Unlock()
	s.cache.Put(correlationID, data)
	return nil
}

func (s *StorageDB) SetID(ID string) error {
	data := &CorrelationData{}

	s.cache.Put(ID, data)
	return nil
}

// AddInteraction adds an interaction data to the correlation ID after encrypting
// it with Public Key for the provided correlation ID.
func (s *StorageDB) AddInteraction(correlationID string, data []byte) error {
	if len(data) == 0 {
		return nil
	}

	value, found, wrongType := s.correlationData(correlationID)
	if wrongType {
		return errors.New("invalid correlation-id cache value found")
	}
	if !found {
		return ErrCorrelationIdNotFound
	}

	if s.Options.UseDisk() {
		ct := string(data)
		if len(value.AESKey) > 0 {
			var err error
			ct, err = AESEncrypt(value.AESKey, data)
			if err != nil {
				return errors.Wrap(err, "could not encrypt event data")
			}
		}

		value.Lock()
		defer value.Unlock()
		if value.dataSize > 0 && value.dataSize+len(data) > s.Options.MaxSessionSize {
			return ErrSessionBufferFull
		}

		sessionKey := value.diskKey.Load()
		if sessionKey == 0 {
			sessionKey = s.sessionKeys.Add(1)
			value.diskKey.Store(sessionKey)
		}

		seq := value.diskNext.Load()
		recordKey := sessionRecordKey(sessionKey, seq)

		err := s.db.Put(recordKey, []byte(ct), nil)
		if err != nil {
			return errors.Wrap(err, "could not store event data")
		}

		value.diskNext.Store(seq + 1)

		// Pairs with dropSession: either it sees the record, or this sees removed.
		if value.removed.Load() {
			_ = s.db.Delete(recordKey, nil)

			return ErrCorrelationIdNotFound
		}
	} else {
		value.Lock()
		defer value.Unlock()
		if value.dataSize > 0 && value.dataSize+len(data) > s.Options.MaxSessionSize {
			return ErrSessionBufferFull
		}
		value.Data = append(value.Data, string(data))
	}
	value.dataSize += len(data)

	return nil
}

// AddInteractionWithId adds an interaction data to the id bucket. The bucket
// keeps at most MaxSharedInteractions interactions and MaxSharedBytes bytes,
// dropping the oldest ones, whether or not anyone polls it.
func (s *StorageDB) AddInteractionWithId(id string, data []byte) error {
	if len(data) == 0 {
		return nil
	}

	value, found, wrongType := s.correlationData(id)
	if wrongType {
		return errors.New("invalid correlation-id cache value found")
	}
	if !found {
		return ErrCorrelationIdNotFound
	}

	if s.Options.UseDisk() {
		ct := string(data)
		if len(value.AESKey) > 0 {
			var err error
			ct, err = AESEncrypt(value.AESKey, data)
			if err != nil {
				return errors.Wrap(err, "could not encrypt event data")
			}
		}

		value.Lock()
		defer value.Unlock()
		// Each record has its own key, so that storing one does not
		// rewrite the whole bucket.
		seq := value.sharedHead + uint64(len(value.sharedSizes))
		if err := s.db.Put(sharedRecordKey(id, seq), []byte(ct), nil); err != nil {
			return errors.Wrap(err, "could not store event data")
		}
		value.sharedSizes = append(value.sharedSizes, len(ct))
		value.sharedSize += len(ct)
	} else {
		value.Lock()
		defer value.Unlock()
		value.Data = append(value.Data, string(data))
		value.sharedSize += len(data)
	}
	s.enforceMaxBuffer(value, id)
	return nil
}

// GetInteractions returns the interactions for a correlationID and removes
// it from the storage. It also returns AES Encrypted Key for the IDs.
func (s *StorageDB) GetInteractions(correlationID, secret string) ([]string, string, error) {
	value, found, wrongType := s.correlationData(correlationID)
	if wrongType {
		return nil, "", errors.New("invalid correlation-id cache value found")
	}
	if !found {
		return nil, "", ErrCorrelationIdNotFound
	}
	if !secretMatches(value.SecretKey, secret) {
		return nil, "", errors.New("invalid secret key passed for user")
	}

	data, err := s.getInteractions(value)

	return data, value.AESKeyEncrypted, err
}

// GetInteractions returns the interactions for a id and empty the cache
func (s *StorageDB) GetInteractionsWithId(id string) ([]string, error) {
	value, found, wrongType := s.correlationData(id)
	if wrongType {
		return nil, errors.New("invalid id cache value found")
	}
	if !found {
		return nil, errors.New("could not get id from cache")
	}

	value.Lock()
	defer value.Unlock()

	data, err := s.sharedRecords(value, id, 0)
	if err != nil {
		return nil, err
	}
	s.applyTrim(value, id, s.dataLen(value))
	return data, nil
}

// GetInteractionsWithIdForConsumer returns unseen interactions for a consumer
// using per-consumer read positions.
func (s *StorageDB) GetInteractionsWithIdForConsumer(id, consumerID string) ([]string, error) {
	value, found, wrongType := s.correlationData(id)
	if wrongType {
		return nil, errors.New("invalid id cache value found")
	}
	if !found {
		return nil, errors.New("could not get id from cache")
	}

	value.Lock()
	defer value.Unlock()

	if value.ReadOffsets == nil {
		value.ReadOffsets = make(map[string]uint64)
	}
	if value.LastSeen == nil {
		value.LastSeen = make(map[string]time.Time)
	}

	// A position below the head, including the zero position of a new
	// consumer, means its next records were dropped: read from the oldest.
	from := 0
	if pos := value.ReadOffsets[consumerID]; pos > value.sharedHead {
		from = int(pos - value.sharedHead)
	}

	unseen, err := s.sharedRecords(value, id, from)
	if err != nil {
		return nil, err
	}

	value.ReadOffsets[consumerID] = value.sharedHead + uint64(s.dataLen(value))
	value.LastSeen[consumerID] = time.Now()

	s.evictAndEnforceBuffer(value, id)

	return unseen, nil
}

// RemoveConsumer removes a consumer's read position and compacts consumed data.
func (s *StorageDB) RemoveConsumer(id, consumerID string) error {
	value, found, wrongType := s.correlationData(id)
	if wrongType || !found {
		return nil
	}

	value.Lock()
	defer value.Unlock()

	delete(value.ReadOffsets, consumerID)
	delete(value.LastSeen, consumerID)

	s.compactConsumedData(value, id)
	return nil
}

func (s *StorageDB) evictAndEnforceBuffer(value *CorrelationData, id string) {
	s.evictStaleConsumers(value, id)
	s.enforceMaxBuffer(value, id)
}

func (s *StorageDB) compactConsumedData(value *CorrelationData, id string) {
	s.evictStaleConsumers(value, id)
	if len(value.ReadOffsets) == 0 {
		return
	}

	minPos := uint64(math.MaxUint64)
	for _, pos := range value.ReadOffsets {
		minPos = min(minPos, pos)
	}
	if minPos > value.sharedHead {
		s.applyTrim(value, id, int(minPos-value.sharedHead))
	}
	s.enforceMaxBuffer(value, id)
}

const (
	// evictionScanThreshold is the number of consumers up to which stale ones
	// are looked for on every call.
	evictionScanThreshold = 1024
	// evictionScanInterval is how often larger buckets are checked.
	evictionScanInterval = time.Minute
)

func (s *StorageDB) evictStaleConsumers(value *CorrelationData, id string) {
	now := time.Now()
	// Checking every consumer is O(consumers) and happens on each poll, under
	// the bucket lock. Large buckets are therefore checked once per interval.
	due := len(value.LastSeen) <= evictionScanThreshold ||
		now.Sub(value.lastEvictionScan) >= min(evictionScanInterval, s.Options.EvictionTTL)
	if s.Options.EvictionTTL > 0 && due {
		value.lastEvictionScan = now
		for cid, lastSeen := range value.LastSeen {
			if now.Sub(lastSeen) > s.Options.EvictionTTL {
				delete(value.ReadOffsets, cid)
				delete(value.LastSeen, cid)
			}
		}
	}

	if len(value.ReadOffsets) == 0 {
		s.applyTrim(value, id, s.dataLen(value))
	}
}

// enforceMaxBuffer drops the oldest interactions of a shared bucket until it
// holds at most MaxSharedInteractions interactions and MaxSharedBytes bytes.
// The newest interaction is kept even if it alone exceeds MaxSharedBytes, so
// storing it never empties the bucket.
func (s *StorageDB) enforceMaxBuffer(value *CorrelationData, id string) {
	dataLen := s.dataLen(value)
	size := value.sharedSize
	trimCount := 0
	for ; trimCount+1 < dataLen && (dataLen-trimCount > s.Options.MaxSharedInteractions || size > s.Options.MaxSharedBytes); trimCount++ {
		size -= s.recordSize(value, trimCount)
	}
	if trimCount > 0 {
		s.applyTrim(value, id, trimCount)
	}
}

// applyTrim drops the trimCount oldest interactions of a shared bucket. It
// only advances the head: consumer positions are sequence numbers, so they
// stay valid without being touched.
func (s *StorageDB) applyTrim(value *CorrelationData, id string, trimCount int) {
	trimCount = min(trimCount, s.dataLen(value))

	switch {
	case s.Options.UseDisk():
		batch := new(leveldb.Batch)
		for i := range trimCount {
			batch.Delete(sharedRecordKey(id, value.sharedHead+uint64(i)))
		}
		// keep the records and their accounting if they could not be
		// deleted, so that none is left on disk without being tracked
		if err := s.db.Write(batch, nil); err != nil {
			return
		}
		for i := range trimCount {
			value.sharedSize -= value.sharedSizes[i]
		}
		value.sharedSizes = value.sharedSizes[trimCount:]
		if len(value.sharedSizes) == 0 {
			value.sharedSizes = nil
		}
	default:
		for _, d := range value.Data[:trimCount] {
			value.sharedSize -= len(d)
		}
		// clear the dropped strings so the backing array does not keep them alive
		clear(value.Data[:trimCount])
		value.Data = value.Data[trimCount:]
		if len(value.Data) == 0 {
			value.Data = nil
		}
	}
	value.sharedHead += uint64(trimCount)
	if s.dataLen(value) == 0 {
		value.sharedSize = 0
	}
}

// dataLen returns the number of interactions in a shared bucket.
func (s *StorageDB) dataLen(value *CorrelationData) int {
	if s.Options.UseDisk() {
		return len(value.sharedSizes)
	}
	return len(value.Data)
}

// recordSize returns the size in bytes of interaction i of a shared bucket.
func (s *StorageDB) recordSize(value *CorrelationData, i int) int {
	if s.Options.UseDisk() {
		return value.sharedSizes[i]
	}
	return len(value.Data[i])
}

// sharedRecords returns the interactions of a shared bucket from index from
// on, or nil when there are none.
func (s *StorageDB) sharedRecords(value *CorrelationData, id string, from int) ([]string, error) {
	dataLen := s.dataLen(value)
	if from >= dataLen {
		return nil, nil
	}
	if !s.Options.UseDisk() {
		data := make([]string, dataLen-from)
		copy(data, value.Data[from:])
		return data, nil
	}

	iter := s.db.NewIterator(&util.Range{
		Start: sharedRecordKey(id, value.sharedHead+uint64(from)),
		Limit: sharedRecordKey(id, value.sharedHead+uint64(dataLen)),
	}, nil)
	defer iter.Release()

	data := make([]string, 0, dataLen-from)
	for iter.Next() {
		data = append(data, string(iter.Value()))
	}
	return data, iter.Error()
}

// sharedRecordKey returns the disk key of interaction seq of shared bucket id.
// Ids never contain a NUL byte, so these keys do not collide with the key
// under which the interactions of a correlation-id are stored.
func sharedRecordKey(id string, seq uint64) []byte {
	key := append([]byte(id), 0)
	return binary.BigEndian.AppendUint64(key, seq)
}

// deleteSharedRecords removes the interactions of shared bucket id from disk.
func (s *StorageDB) deleteSharedRecords(id string) {
	iter := s.db.NewIterator(util.BytesPrefix(append([]byte(id), 0)), nil)
	defer iter.Release()

	batch := new(leveldb.Batch)
	for iter.Next() {
		batch.Delete(bytes.Clone(iter.Key()))
	}
	if batch.Len() > 0 {
		_ = s.db.Write(batch, nil)
	}
}

// sessionRecordKey returns the disk key of interaction seq of the session
// numbered sessionKey. The server assigns the number, so key order says nothing
// about correlation-ids. The key is fixed-width hex without a NUL byte, and the
// keys of shared buckets always contain one (see sharedRecordKey), so the two
// never collide.
func sessionRecordKey(sessionKey, seq uint64) []byte {
	return fmt.Appendf(nil, "%016x%016x", sessionKey, seq)
}

// RemoveID removes data for a correlation ID and data related to it.
func (s *StorageDB) RemoveID(correlationID, secret string) error {
	value, found, wrongType := s.correlationData(correlationID)
	if wrongType {
		return errors.New("invalid correlation-id cache value found")
	}
	if !found {
		return ErrCorrelationIdNotFound
	}
	if !secretMatches(value.SecretKey, secret) {
		return errors.New("invalid secret key passed for deregister")
	}
	value.Lock()
	value.Data = nil
	value.Unlock()
	s.cache.Invalidate(correlationID)
	// Release the synchronous record, and only if it still holds this
	// registration: Invalidate only marks an entry the cache already holds, so a
	// queued insert would otherwise leave the id answerable after a successful
	// removal. The record stays as a reservation until the removal callback
	// drops it, so a new registration cannot take the invalidated slot and be
	// deleted by the removal that is still queued.
	s.registeredMu.Lock()
	if cur, ok := s.registered[correlationID]; ok && cur.data == value {
		cur.removed = true
	}
	s.registeredMu.Unlock()
	s.pendingMu.Lock()
	delete(s.pendingReReg, correlationID)
	s.pendingMu.Unlock()

	if s.Options.UseDisk() {
		return s.dropSession(value)
	}
	return nil
}

// UpdateUploads verifies the secret key for a correlation-id and then runs fn
// while holding that correlation-id's lock, replacing the upload metadata with
// whatever fn returns. Callers perform their disk writes inside fn so that the
// quota check and the commit are atomic with respect to concurrent uploads
// against the same session.
func (s *StorageDB) UpdateUploads(correlationID, secret string, fn func([]UploadedFile) ([]UploadedFile, error)) error {
	value, found, wrongType := s.correlationData(correlationID)
	if wrongType {
		return errors.New("invalid correlation-id cache value found")
	}
	if !found {
		return ErrCorrelationIdNotFound
	}
	if !secretMatches(value.SecretKey, secret) {
		return ErrInvalidSecretKey
	}
	value.Lock()
	defer value.Unlock()

	updated, err := fn(value.Files)
	if err != nil {
		return err
	}
	value.Files = updated
	return nil
}

// ListUploads returns the upload metadata for a correlation-id. No secret is
// required: this backs the file-serving path, where possession of the
// correlation-id is the only credential.
func (s *StorageDB) ListUploads(correlationID string) ([]UploadedFile, bool) {
	value, found, wrongType := s.correlationData(correlationID)
	if wrongType || !found {
		return nil, false
	}
	value.Lock()
	defer value.Unlock()

	if len(value.Files) == 0 {
		return nil, true
	}
	files := make([]UploadedFile, len(value.Files))
	copy(files, value.Files)
	return files, true
}

// GetCacheItem returns an item as is, or ErrCorrelationIdNotFound on a miss.
func (s *StorageDB) GetCacheItem(token string) (*CorrelationData, error) {
	value, found, wrongType := s.correlationData(token)
	if wrongType || !found {
		return nil, ErrCorrelationIdNotFound
	}
	return value, nil
}

//nolint:funcorder // the function was here before; only its signature changed
func (s *StorageDB) getInteractions(correlationData *CorrelationData) ([]string, error) {
	correlationData.Lock()
	defer correlationData.Unlock()

	switch {
	case s.Options.UseDisk():
		return s.sessionRecords(correlationData)
	default:
		// in memory data
		correlationData.dataSize = 0

		var errs []error
		data := correlationData.Data
		correlationData.Data = nil
		if len(data) == 0 {
			return nil, nil
		}

		for i, dataItem := range data {
			encryptedDataItem, err := AESEncrypt(correlationData.AESKey, []byte(dataItem))
			if err != nil {
				errs = append(errs, errors.Wrap(err, "could not encrypt event data"))
				data[i] = dataItem
			} else {
				data[i] = encryptedDataItem
			}
		}
		return data, multierr.Combine(errs...)
	}
}

func (s *StorageDB) Close() error {
	var errdbClosed error
	if s.db != nil {
		errdbClosed = s.db.Close()
	}
	return multierr.Combine(
		s.cache.Close(),
		errdbClosed,
		os.RemoveAll(s.dbpath),
	)
}

// sessionRecords returns the interactions stored for a session in the order they
// were added and deletes them. It reads only the session's own records, and
// not the disk at all when it has none. The caller holds the session lock.
func (s *StorageDB) sessionRecords(value *CorrelationData) ([]string, error) {
	first, next := value.diskFirst.Load(), value.diskNext.Load()
	if first == next {
		value.dataSize = 0

		return nil, nil
	}

	sessionKey := value.diskKey.Load()
	iter := s.db.NewIterator(&util.Range{
		Start: sessionRecordKey(sessionKey, first),
		Limit: sessionRecordKey(sessionKey, next),
	}, nil)

	defer iter.Release()

	// Counting the records instead of running the iterator dry keeps it from
	// stepping to the key after the last one, which belongs to another session.
	data := make([]string, 0, next-first)
	batch := new(leveldb.Batch)

	for i := first; i < next && iter.Next(); i++ {
		data = append(data, string(iter.Value()))
		batch.Delete(iter.Key())
	}

	err := iter.Error()
	if err != nil {
		return nil, errors.Wrap(err, "could not read event data")
	}

	// If the records cannot be deleted they stay, and stay counted against the
	// session size, and the next poll returns them again.
	err = s.db.Write(batch, nil)
	if err == nil {
		value.diskFirst.Store(next)
		value.dataSize = 0
	}

	return data, nil
}

// dropSession deletes the records of a removed session without taking the
// session lock, which UpdateUploads holds while it writes files: it runs on the
// cache's event goroutine.
//
// AddInteraction stores diskNext after its write and then loads removed, and
// this stores removed and then loads diskNext. Atomics are sequentially
// consistent, so one sees the other: a record in flight is either inside
// [first, next) or deleted by its writer. A stale first only repeats deletes,
// since a poll advances it after deleting.
func (s *StorageDB) dropSession(value *CorrelationData) error {
	value.removed.Store(true)

	first, next := value.diskFirst.Load(), value.diskNext.Load()
	if first >= next {
		return nil
	}

	// diskKey is stored before the first record, so it is set when next > 0.
	sessionKey := value.diskKey.Load()
	batch := new(leveldb.Batch)

	for seq := first; seq < next; seq++ {
		batch.Delete(sessionRecordKey(sessionKey, seq))
	}

	err := s.db.Write(batch, nil)
	if err != nil {
		return errors.Wrap(err, "could not delete event data")
	}

	// RemoveID and the removal callback both drop a session, so record that the
	// records are gone. The swap fails only if a poll has moved first already.
	value.diskFirst.CompareAndSwap(first, next)

	return nil
}

var _ UploadStorage = (*StorageDB)(nil)
