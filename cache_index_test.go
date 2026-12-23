package ldap

import (
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newIndexedCache(t *testing.T) *LRUCache {
	t.Helper()
	cache, err := NewLRUCache(&CacheConfig{Enabled: true, TTL: time.Minute, MaxSize: 10, MaxMemoryMB: 1}, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = cache.Close() })
	return cache
}

// A key that is registered while the entries of its DN are being deleted stays
// in the index, so that the next write finds the entry stored under it. Not
// parallel: it looks for the one goroutine that is deleting.
func TestCache_EntryStoredDuringInvalidationStaysIndexed(t *testing.T) {
	cache := newIndexedCache(t)
	require.NoError(t, cache.SetWithPrimaryKey("user", "old", time.Minute, stalledUserDN))

	cache.mu.Lock() // holds the invalidation back in its delete
	var both sync.WaitGroup
	both.Go(func() { cache.InvalidateByPrimaryKey(stalledUserDN) })
	require.Eventually(t, func() bool {
		buf := make([]byte, 1<<20)
		return strings.Contains(string(buf[:runtime.Stack(buf, true)]), "(*LRUCache).Delete(")
	}, 5*time.Second, time.Millisecond)
	both.Go(func() { cache.RegisterCacheKey(stalledUserDN, "user") }) // the second half of a store
	time.Sleep(20 * time.Millisecond)
	cache.mu.Unlock()
	both.Wait()

	assert.Equal(t, []string{"user"}, cache.GetRelatedKeys(stalledUserDN))
}

// An invalidation returns only when the entries of the DN are gone, also when
// another one is already deleting them: a read after the write must not find
// the old user.
func TestCache_InvalidationWaitsForARunningOne(t *testing.T) {
	t.Parallel()

	cache := newIndexedCache(t)
	require.NoError(t, cache.SetWithPrimaryKey("user", "old", time.Minute, stalledUserDN))

	cache.mu.Lock() // holds the first invalidation back in its delete
	done := make(chan struct{}, 2)
	for range 2 {
		go func() { cache.InvalidateByPrimaryKey(stalledUserDN); done <- struct{}{} }()
	}
	select {
	case <-done:
		t.Error("an invalidation returned before the entry was deleted")
	case <-time.After(100 * time.Millisecond):
	}
	cache.mu.Unlock()
	<-done
	_, found := cache.Get("user")
	assert.False(t, found)
}
