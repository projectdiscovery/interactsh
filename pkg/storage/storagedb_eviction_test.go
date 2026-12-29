package storage

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestEvictStaleConsumersIsThrottledForLargeBuckets(t *testing.T) {
	s := &StorageDB{Options: &Options{EvictionTTL: time.Hour}}
	bucket := func(n int) *CorrelationData {
		value := &CorrelationData{ReadOffsets: map[string]uint64{}, LastSeen: map[string]time.Time{}, lastEvictionScan: time.Now()}
		for i := range n {
			id := fmt.Sprint(i)
			value.ReadOffsets[id] = 0
			value.LastSeen[id] = time.Now().Add(-2 * time.Hour)
		}
		return value
	}

	small := bucket(evictionScanThreshold)
	s.evictStaleConsumers(small, "tok")
	require.Empty(t, small.LastSeen, "a small bucket is checked on every call")

	large := bucket(evictionScanThreshold + 1)
	s.evictStaleConsumers(large, "tok")
	require.Len(t, large.LastSeen, evictionScanThreshold+1, "checked less than an interval ago")

	large.lastEvictionScan = time.Now().Add(-evictionScanInterval)
	s.evictStaleConsumers(large, "tok")
	require.Empty(t, large.LastSeen)
	require.Empty(t, large.ReadOffsets)
}
