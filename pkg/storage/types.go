package storage

import (
	"sync"
	"sync/atomic"
	"time"
)

type GetInteractionsFunc func() []string

type CacheMetrics struct {
	HitCount         uint64        `json:"hit-count"`
	MissCount        uint64        `json:"miss-count"`
	LoadSuccessCount uint64        `json:"load-success-count"`
	LoadErrorCount   uint64        `json:"load-error-count"`
	TotalLoadTime    time.Duration `json:"total-load-time"`
	EvictionCount    uint64        `json:"eviction-count"`
}

// UploadedFile is metadata for a file uploaded by the owner of a correlation-id.
// The bytes themselves live on disk, managed by the server's upload store; this
// record exists so that cache eviction and deregistration can drive file cleanup.
type UploadedFile struct {
	Name      string    `json:"name"`
	Size      int64     `json:"size"`
	SHA256    string    `json:"sha256"`
	Timestamp time.Time `json:"timestamp"`
}

// CorrelationData is the data for a correlation-id.
type CorrelationData struct {
	sync.Mutex
	// data contains data for a correlation-id in AES encrypted json format.
	Data []string `json:"data"`
	// dataSize is the number of interaction bytes stored for the
	// correlation-id since its last poll. Guarded by the embedded Mutex.
	dataSize int
	// secretkey is a secret key for original user verification
	SecretKey string `json:"-"`
	// AESKey is the AES encryption key in encrypted format.
	AESKeyEncrypted string `json:"aes-key"`
	// decrypted AES key for signing
	AESKey []byte `json:"-"`
	// ReadOffsets holds, for each consumer of a shared bucket, the sequence
	// number of the next interaction it has not read. Positions are absolute,
	// so dropping old interactions only advances sharedHead.
	ReadOffsets map[string]uint64    `json:"-"`
	LastSeen    map[string]time.Time `json:"-"`
	// Files is metadata for files uploaded against this correlation-id.
	// Guarded by the embedded Mutex. Not persisted: only interaction blobs
	// are written to disk, and uploads do not survive a restart.
	Files []UploadedFile `json:"-"`
	// sharedSize is the number of bytes held by a shared bucket and
	// sharedHead the sequence number of its oldest record. With disk
	// storage, sharedSizes holds the size of each record. Guarded by the
	// embedded Mutex.
	sharedSize  int
	sharedSizes []int
	sharedHead  uint64
	// With disk storage each interaction is one record, see sessionRecordKey.
	// diskKey names the session and is set when its first record is stored.
	// diskFirst and diskNext bound the live records, and removed marks a dropped
	// session. dropSession uses them without the Mutex; everything else holds it.
	diskKey   atomic.Uint64
	diskFirst atomic.Uint64
	diskNext  atomic.Uint64
	removed   atomic.Bool
	// lastEvictionScan is when the consumers were last checked for staleness.
	// Guarded by the embedded Mutex.
	lastEvictionScan time.Time
}
