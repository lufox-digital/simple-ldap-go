package ldap

import (
	"context"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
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

// The pool is not told that a caller closes its connection, so it looks for
// closed ones while other callers wait, also without the leak monitor.
func TestPoolGet_WaiterGetsThePlaceOfAClosedConnection(t *testing.T) {
	t.Parallel()

	forEachGetter(t, func(t *testing.T, get func(*ConnectionPool, context.Context) (*ldap.Conn, error)) {
		pool, err := NewConnectionPool(&PoolConfig{
			MaxConnections: 1, GetTimeout: 10 * time.Second, HealthCheckInterval: time.Hour, MaxIdleTime: time.Hour,
		}, Config{Server: answeringServer(t).url(), BaseDN: "DC=example,DC=com"}, setupUser, setupPassword, nil)
		require.NoError(t, err)
		t.Cleanup(func() { _ = pool.Close() })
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

// waitingCallersOf counts the goroutines started by the test named test that
// wait for a connection.
func waitingCallersOf(test string) int {
	buf := make([]byte, 1<<20)
	n := 0
	for g := range strings.SplitSeq(string(buf[:runtime.Stack(buf, true)]), "\n\n") {
		if strings.Contains(g, "[select") && strings.Contains(g, ").waitForIdle(") && strings.Contains(g, test) {
			n++
		}
	}
	return n
}

// Callers that wait get the connection in the order in which they came,
// however long they wait.
func TestPoolGet_ServesWaitersInOrder(t *testing.T) {
	t.Parallel()

	const callers = 10
	pool := growingPool(t, answeringServer(t), 1, 1, 20*time.Second)
	held, err := pool.Get(context.Background())
	require.NoError(t, err)

	served := make(chan int, callers)
	var wg sync.WaitGroup
	for i := range callers {
		wg.Go(func() {
			conn, err := pool.Get(context.Background())
			if assert.NoError(t, err) {
				served <- i
				assert.NoError(t, pool.Put(conn))
			}
		})
		require.Eventually(t, func() bool { return waitingCallersOf("TestPoolGet_ServesWaitersInOrder") == i+1 },
			5*time.Second, time.Millisecond)
		time.Sleep(closedCheckInterval / callers)
	}
	time.Sleep(closedCheckInterval / 2)
	require.NoError(t, pool.Put(held))
	wg.Wait()
	close(served)

	var order []int
	for i := range served {
		order = append(order, i)
	}
	assert.Equal(t, []int{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}, order)
}

// While connections come back all the time, no caller waits until GetTimeout. A
// caller waits about 250 ms for its turn; the limit leaves room for a busy
// machine, and the rounds take longer than it, so that a starving caller shows.
func TestPoolGet_NoCallerStarvesUnderLoad(t *testing.T) {
	t.Parallel()

	const maximum, callers, rounds = 4, 100, 30
	pool := growingPool(t, answeringServer(t), 0, maximum, 3*time.Second)
	var exhausted atomic.Int32
	var wg sync.WaitGroup
	for range callers {
		wg.Go(func() {
			for range rounds {
				conn, err := pool.Get(context.Background())
				if err != nil {
					assert.ErrorIs(t, err, ErrPoolExhausted)
					exhausted.Add(1)
					continue
				}
				time.Sleep(10 * time.Millisecond)
				assert.NoError(t, pool.Put(conn))
			}
		})
	}
	wg.Wait()
	assert.Zero(t, exhausted.Load(), "callers that got no connection")
}
