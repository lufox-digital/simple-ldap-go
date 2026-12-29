package ldap

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// returnWithEndedContext takes count connections and gives them back after the
// context of the caller has ended, which makes the pool close them.
func returnWithEndedContext(t *testing.T, pool *ConnectionPool, count int) {
	t.Helper()
	conns := make([]*ldap.Conn, 0, count)
	for range count {
		conn, err := pool.Get(context.Background())
		require.NoError(t, err)
		conns = append(conns, conn)
	}
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	for _, conn := range conns {
		// The answer of the server can be there before the pool looks at the
		// context, and then the connection stays.
		for idle := true; idle; {
			var err error
			idle, err = pool.checkIn(ended, conn)
			require.NoError(t, err)
			if idle {
				conn, err = pool.Get(context.Background())
				require.NoError(t, err)
			}
		}
	}
}

// A health check opens what the pool lost below MinConnections, also when it
// closes no connection itself.
func TestPool_HealthCheckRefillsAfterEndedContexts(t *testing.T) {
	t.Parallel()

	for name, lost := range map[string]int{"one of two": 1, "both": 2} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			pool := growingPool(t, answeringServer(t), 2, 4, time.Second)
			returnWithEndedContext(t, pool, lost)
			require.Equal(t, int32(2-lost), pool.Stats().TotalConnections)

			pool.performHealthChecks()

			assertPoolBecomes(t, pool, twoIdle)
		})
	}
}

// A refill that fails while the server is down leaves the only place of the
// pool to the next caller.
func TestPool_RefillLeavesThePlaceFreeAfterAnOutage(t *testing.T) {
	t.Parallel()

	server := answeringServer(t)
	var down atomic.Bool
	var refused atomic.Int32
	server.onBind(func(string, string) int64 {
		if down.Load() {
			refused.Add(1)
			return ldap.LDAPResultUnavailable
		}
		return ldap.LDAPResultSuccess
	})
	pool := growingPool(t, server, 1, 1, time.Second)
	returnWithEndedContext(t, pool, 1)

	down.Store(true)
	pool.performHealthChecks()
	require.Eventually(t, func() bool { return refused.Load() == 1 }, 2*time.Second, 5*time.Millisecond)
	down.Store(false)

	conn, err := pool.Get(context.Background())
	require.NoError(t, err)
	assert.NoError(t, pool.Put(conn))
}
