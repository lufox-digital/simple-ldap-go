package ldap

import (
	"log/slog"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// An entry that is stored while its DN is being invalidated stays in the index,
// so the next write finds it.
func TestCache_EntryStoredDuringInvalidationStaysIndexed(t *testing.T) {
	t.Parallel()

	// The hook runs in each delete, which holds the cache's lock. A store starts
	// during the first delete and waits for that lock; the first two deletes
	// last long enough for it to get the lock before the last one, which waits
	// for its end.
	var (
		cache *LRUCache
		err   error
	)
	stored := make(chan error, 1)
	store := func(key string) error { return cache.SetWithPrimaryKey(key, "value", time.Minute, stalledUserDN) }
	deletes := 0
	logger := slog.New(onMessage{"cache_delete", func() {
		switch deletes++; deletes {
		case 1:
			go func() { stored <- store("first") }()
			time.Sleep(50 * time.Millisecond)
		case 2, 3:
			time.Sleep(50 * time.Millisecond)
		case 4:
			select {
			case err := <-stored:
				assert.NoError(t, err)
			case <-time.After(5 * time.Second):
				t.Error("the store did not run between the deletes")
			}
		}
	}})
	cache, err = NewLRUCache(&CacheConfig{Enabled: true, TTL: time.Minute, MaxSize: 10, MaxMemoryMB: 1}, logger)
	require.NoError(t, err)
	t.Cleanup(func() { _ = cache.Close() })
	for _, key := range []string{"first", "second", "third", "fourth"} {
		require.NoError(t, store(key))
	}
	cache.InvalidateByPrimaryKey(stalledUserDN)

	_, found := cache.Get("first")
	require.True(t, found)
	assert.Equal(t, 1, cache.InvalidateByPrimaryKey(stalledUserDN), "the next write does not find the entry")
}
