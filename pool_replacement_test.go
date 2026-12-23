package ldap

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newReplacementPool returns a pool of up to three connections, of which it
// keeps two, on a server that answers every search. The background tasks do
// not run during a test, which calls them itself.
func newReplacementPool(t *testing.T) *ConnectionPool {
	t.Helper()
	server := newFakeLDAPServer(t, func(fakeSearch) fakeResult { return fakeResult{} })
	pool, err := NewConnectionPool(&PoolConfig{
		MaxConnections: 3, MinConnections: 2, GetTimeout: 200 * time.Millisecond,
		HealthCheckInterval: time.Hour, MaxIdleTime: time.Hour,
		EnableSelfHealing: true, LeakDetectionThreshold: time.Hour, LeakEvictionThreshold: 2 * time.Hour,
	}, Config{Server: server.url(), BaseDN: "DC=example,DC=com"}, setupUser, setupPassword, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = pool.Close() })
	return pool
}

// poolCounts is what a pool holds, by its own records and by its statistics.
type poolCounts struct {
	tracked, checkedOut, waiting int
	total, active, idle          int32
}

func countPool(p *ConnectionPool) poolCounts {
	p.mu.RLock()
	c := poolCounts{tracked: len(p.connections), waiting: len(p.available)}
	p.mu.RUnlock()
	p.connMapMu.RLock()
	c.checkedOut = len(p.connMap)
	p.connMapMu.RUnlock()
	stats := p.Stats()
	c.total, c.active, c.idle = stats.TotalConnections, stats.ActiveConnections, stats.IdleConnections
	return c
}

func assertPoolBecomes(t *testing.T, pool *ConnectionPool, want poolCounts) {
	t.Helper()
	if !assert.Eventually(t, func() bool { return countPool(pool) == want }, 2*time.Second, 5*time.Millisecond) {
		assert.Equal(t, want, countPool(pool))
	}
}

var twoIdle = poolCounts{tracked: 2, waiting: 2, total: 2, idle: 2}

// A health check replaces the idle connections it closes, and the
// replacements are ready for the next callers.
func TestPool_HealthCheckReplacementIsAvailable(t *testing.T) {
	t.Parallel()

	pool := newReplacementPool(t)
	require.Equal(t, twoIdle, countPool(pool))
	pool.mu.RLock()
	for _, conn := range pool.connections {
		_ = conn.conn.Close() // the server went away
	}
	pool.mu.RUnlock()

	pool.performHealthChecks()
	assertPoolBecomes(t, pool, twoIdle)

	created := pool.Stats().ConnectionsCreated
	conn, err := pool.Get(context.Background())
	require.NoError(t, err)
	assert.Equal(t, created, pool.Stats().ConnectionsCreated, "the replacement was not handed out")
	require.NoError(t, pool.Put(conn))
}

// The replacement of a leaked connection is one connection in the pool's
// records, and ready for the next caller.
func TestPool_LeakReplacementIsAvailable(t *testing.T) {
	t.Parallel()

	pool := newReplacementPool(t)
	conn, err := pool.Get(context.Background())
	require.NoError(t, err)
	pool.connMapMu.RLock()
	leaked := pool.connMap[conn]
	pool.connMapMu.RUnlock()

	require.NoError(t, pool.recoverFromLeak(leaked))
	assertPoolBecomes(t, pool, twoIdle)
	assert.Equal(t, int64(1), pool.Stats().ConnectionsClosed)
}

// Get counts an idle connection it finds unusable as gone.
func TestPool_GetReplacesAnUnusableConnection(t *testing.T) {
	t.Parallel()

	pool := newReplacementPool(t)
	pool.mu.RLock()
	for _, conn := range pool.connections {
		_ = conn.conn.Close()
	}
	pool.mu.RUnlock()

	_, err := pool.Get(context.Background())
	require.NoError(t, err)
	assert.Equal(t, poolCounts{tracked: 2, checkedOut: 1, waiting: 1, total: 2, active: 1, idle: 1}, countPool(pool))
}
