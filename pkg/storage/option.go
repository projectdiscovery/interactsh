package storage

import "time"

type EvictionStrategy int

const (
	EvictionStrategySliding EvictionStrategy = iota // expire-after-access
	EvictionStrategyFixed                           // expire-after-write
)

type Options struct {
	DbPath                string
	EvictionTTL           time.Duration
	MaxSize               int
	MaxSharedInteractions int
	// MaxSharedBytes caps the size in bytes of a shared bucket, as
	// MaxSharedInteractions caps its length. The oldest interactions are
	// dropped first.
	MaxSharedBytes   int
	EvictionStrategy EvictionStrategy
	// MaxSessionSize caps the bytes of interaction data buffered for one
	// correlation-id until it is polled. An interaction that would take a
	// non-empty buffer past it is rejected with ErrSessionBufferFull; an
	// empty buffer always takes one, so a session holds at most
	// MaxSessionSize plus one interaction. Zero or less means
	// defaultMaxSessionSize.
	MaxSessionSize int
	// OnRemoval is called for each client session removed from cache
	// (deregistration, TTL expiry, size eviction, or cache close).
	OnRemoval func()
	// OnEviction is invoked when a correlation-id leaves the cache for any
	// reason: explicit removal, TTL expiry, capacity eviction or Close.
	// Unlike OnRemoval it fires for every entry, not just client sessions, and
	// receives the evicted data so callers can release resources keyed off it.
	// It runs on the cache's single event goroutine and must not block.
	OnEviction func(correlationID string, data *CorrelationData)
	// OnEvictionDone, when set, is called right after OnEviction for the same
	// id and returns a channel that is closed once that eviction's cleanup has
	// actually finished. A replacement that re-registered the id is held, and
	// unusable, until then: the resources cleaned up on eviction are keyed by
	// the correlation-id, so publishing first would let the replacement write
	// into them and lose the writes to the cleanup. Return nil when the cleanup
	// started by OnEviction is already complete.
	OnEvictionDone func(correlationID string) <-chan struct{}
}

func (options *Options) UseDisk() bool {
	return options.DbPath != ""
}

const (
	defaultMaxSharedInteractions = 10000
	defaultMaxSharedBytes        = 32 << 20 // 32 MiB
)

const defaultMaxSessionSize = 32 << 20

var DefaultOptions = Options{
	MaxSize:               2500000,
	MaxSharedInteractions: defaultMaxSharedInteractions,
	MaxSharedBytes:        defaultMaxSharedBytes,
	MaxSessionSize:        defaultMaxSessionSize,
	EvictionStrategy:      EvictionStrategySliding,
}
