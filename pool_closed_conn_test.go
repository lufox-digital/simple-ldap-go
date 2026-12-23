package ldap

import (
	"context"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A caller that closes its connection instead of giving it back does not use up
// the pool, and may still give it back later.
func TestPoolGet_TakesBackThePlacesOfClosedConnections(t *testing.T) {
	t.Parallel()

	forEachGetter(t, func(t *testing.T, get func(*ConnectionPool, context.Context) (*ldap.Conn, error)) {
		server := answeringServer(t)
		pool := growingPool(t, server, 0, 2, 10*time.Second)
		held, err := get(pool, context.Background())
		require.NoError(t, err)

		start := time.Now()
		var closed []*ldap.Conn
		for range 6 {
			conn, err := get(pool, context.Background())
			require.NoError(t, err)
			require.NoError(t, conn.Close())
			closed = append(closed, conn)
		}
		last, err := get(pool, context.Background())
		require.NoError(t, err)
		assert.Less(t, time.Since(start), 5*time.Second, "waited for the GetTimeout of 10s")

		for _, conn := range closed {
			assert.NoError(t, pool.Put(conn))
		}
		assert.False(t, held.IsClosing(), "a connection in use was closed")
		assert.Equal(t, poolCounts{tracked: 2, checkedOut: 2, total: 2, active: 2}, countPool(pool))
		assert.Equal(t, int64(6), pool.Stats().ConnectionsClosed)
		assert.Equal(t, 8, server.dials())

		require.NoError(t, pool.Put(held))
		require.NoError(t, pool.Put(last))
		assert.Equal(t, poolCounts{tracked: 2, waiting: 2, total: 2, idle: 2}, countPool(pool))
	})
}

// The pool is not told that a caller closes its connection, so a caller that
// waits already looks for it.
func TestPoolGet_WaiterGetsThePlaceOfAClosedConnection(t *testing.T) {
	t.Parallel()

	forEachGetter(t, func(t *testing.T, get func(*ConnectionPool, context.Context) (*ldap.Conn, error)) {
		pool := growingPool(t, answeringServer(t), 0, 1, 10*time.Second)
		conn, err := get(pool, context.Background())
		require.NoError(t, err)

		waiting := make(chan error, 1)
		start := time.Now()
		go func() {
			_, err := get(pool, context.Background())
			waiting <- err
		}()
		waitBlockedIn(t, "(*ConnectionPool).waitForIdle")
		require.NoError(t, conn.Close())
		require.NoError(t, <-waiting)
		assert.Less(t, time.Since(start), 5*time.Second)
		assert.Equal(t, poolCounts{tracked: 1, checkedOut: 1, total: 1, active: 1}, countPool(pool))
	})
}
