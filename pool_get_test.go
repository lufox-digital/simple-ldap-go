package ldap

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// growingPool returns a pool on server that opens connections on demand. The
// background tasks do not run during a test.
func growingPool(t *testing.T, server *fakeLDAPServer, minimum, maximum int, getTimeout time.Duration) *ConnectionPool {
	t.Helper()
	pool, err := NewConnectionPool(&PoolConfig{
		MaxConnections: maximum, MinConnections: minimum, GetTimeout: getTimeout,
		HealthCheckInterval: time.Hour, MaxIdleTime: time.Hour,
		EnableSelfHealing: true, LeakDetectionThreshold: time.Hour, LeakEvictionThreshold: 2 * time.Hour,
	}, Config{Server: server.url(), BaseDN: "DC=example,DC=com"}, setupUser, setupPassword, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = pool.Close() })
	return pool
}

func answeringServer(t *testing.T) *fakeLDAPServer {
	t.Helper()
	return newFakeLDAPServer(t, func(fakeSearch) fakeResult { return fakeResult{} })
}

// poolGetters are the two calls that take a connection out of a pool.
var poolGetters = map[string]func(*ConnectionPool, context.Context) (*ldap.Conn, error){
	"Get": (*ConnectionPool).Get,
	"GetWithCredentials": func(p *ConnectionPool, ctx context.Context) (*ldap.Conn, error) {
		return p.GetWithCredentials(ctx, "CN=alice,DC=example,DC=com", "pw")
	},
}

func forEachGetter(t *testing.T, test func(t *testing.T, get func(*ConnectionPool, context.Context) (*ldap.Conn, error))) {
	for name, get := range poolGetters {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			test(t, get)
		})
	}
}

// Below the maximum nobody waits for a connection to come back.
func TestPoolGet_OpensAConnectionBelowTheMaximum(t *testing.T) {
	t.Parallel()

	forEachGetter(t, func(t *testing.T, get func(*ConnectionPool, context.Context) (*ldap.Conn, error)) {
		pool := growingPool(t, answeringServer(t), 0, 3, 10*time.Second)
		start := time.Now()
		for range 3 {
			_, err := get(pool, context.Background())
			require.NoError(t, err)
		}
		assert.Less(t, time.Since(start), 5*time.Second, "waited for the GetTimeout of 10s")
		assert.Equal(t, poolCounts{tracked: 3, checkedOut: 3, total: 3, active: 3}, countPool(pool))
		assert.Equal(t, int64(3), pool.Stats().PoolMisses)
		assert.Zero(t, pool.Stats().PoolHits)
	})
}

// A password check holds one connection while it looks the user up on another.
func TestPoolGet_PasswordCheckWithOneIdleConnection(t *testing.T) {
	t.Parallel()

	server := newFakeLDAPServer(t, answerUserAndGroup)
	client, err := New(Config{Server: server.url(), BaseDN: "DC=example,DC=com",
		Pool: &PoolConfig{MaxConnections: 5, MinConnections: 1}}, setupUser, setupPassword)
	require.NoError(t, err)
	defer func() { _ = client.Close() }()

	start := time.Now()
	_, err = client.CheckPasswordForSAMAccountName("jdoe", setupPassword)
	require.NoError(t, err)
	assert.Less(t, time.Since(start), 5*time.Second, "waited for the GetTimeout of 10s")
}

// Callers that open connections at the same time stay within the maximum. The
// server holds each bind back until every caller has had its chance to dial.
func TestPoolGet_NeverExceedsTheMaximum(t *testing.T) {
	t.Parallel()

	forEachGetter(t, func(t *testing.T, get func(*ConnectionPool, context.Context) (*ldap.Conn, error)) {
		server := answeringServer(t)
		server.onBind(func(string, string) int64 {
			time.Sleep(50 * time.Millisecond)
			return ldap.LDAPResultSuccess
		})
		const maximum, callers = 4, 40
		pool := growingPool(t, server, 0, maximum, 20*time.Second)

		var inUse, peak atomic.Int32
		var wg sync.WaitGroup
		for range callers {
			wg.Go(func() {
				conn, err := get(pool, context.Background())
				if !assert.NoError(t, err) {
					return
				}
				now := inUse.Add(1)
				for old := peak.Load(); now > old && !peak.CompareAndSwap(old, now); old = peak.Load() {
				}
				time.Sleep(time.Millisecond)
				inUse.Add(-1)
				assert.NoError(t, pool.Put(conn))
			})
		}
		wg.Wait()
		assert.LessOrEqual(t, peak.Load(), int32(maximum))
		assert.Equal(t, maximum, server.dials(), "connections opened")
		assert.Equal(t, poolCounts{tracked: maximum, waiting: maximum, total: maximum, idle: maximum}, countPool(pool))
		stats := pool.Stats()
		assert.Equal(t, int64(callers), stats.PoolHits+stats.PoolMisses)
		assert.Equal(t, int64(maximum), stats.PoolMisses)
	})
}

// At the maximum a caller waits for GetTimeout.
func TestPoolGet_ExhaustedAfterGetTimeout(t *testing.T) {
	t.Parallel()

	forEachGetter(t, func(t *testing.T, get func(*ConnectionPool, context.Context) (*ldap.Conn, error)) {
		server := answeringServer(t)
		pool := growingPool(t, server, 1, 1, 150*time.Millisecond)
		_, err := pool.Get(context.Background())
		require.NoError(t, err)

		start := time.Now()
		_, err = get(pool, context.Background())
		require.ErrorIs(t, err, ErrPoolExhausted)
		assert.GreaterOrEqual(t, time.Since(start), 150*time.Millisecond)
		assert.Equal(t, 1, server.dials())
		assert.Equal(t, poolCounts{tracked: 1, checkedOut: 1, total: 1, active: 1}, countPool(pool))
	})
}

// A caller whose context ends while it waits returns the context's error, and
// takes nothing from the pool.
func TestPoolGet_ContextEndsWhileWaiting(t *testing.T) {
	t.Parallel()

	forEachGetter(t, func(t *testing.T, get func(*ConnectionPool, context.Context) (*ldap.Conn, error)) {
		pool := growingPool(t, answeringServer(t), 1, 1, 10*time.Second)
		held, err := get(pool, context.Background())
		require.NoError(t, err)

		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		start := time.Now()
		_, err = get(pool, ctx)
		require.ErrorIs(t, err, context.DeadlineExceeded)
		assert.Less(t, time.Since(start), 3*time.Second)

		require.NoError(t, pool.Put(held))
		conn, err := get(pool, context.Background())
		require.NoError(t, err)
		require.NoError(t, pool.Put(conn))
		assert.Equal(t, poolCounts{tracked: 1, waiting: 1, total: 1, idle: 1}, countPool(pool))
	})
}

// newFirstBindFailsServer starts a server that holds the first bind back until
// fail is closed and then refuses it. dialling is closed when that bind has
// arrived.
func newFirstBindFailsServer(t *testing.T) (server *fakeLDAPServer, dialling <-chan struct{}, fail func()) {
	t.Helper()
	server = answeringServer(t)
	arrived, release := make(chan struct{}), make(chan struct{})
	fail = sync.OnceFunc(func() { close(release) })
	t.Cleanup(fail)
	var binds atomic.Int32
	server.onBind(func(string, string) int64 {
		if binds.Add(1) > 1 {
			return ldap.LDAPResultSuccess
		}
		close(arrived)
		<-release
		return ldap.LDAPResultInvalidCredentials
	})
	return server, arrived, fail
}

// A dial that fails, or whose context ends, gives its place to a caller that
// waits at the maximum.
func TestPoolGet_FailedDialLetsAWaiterDial(t *testing.T) {
	t.Parallel()

	for name, refused := range map[string]bool{"refused": true, "context ends": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			forEachGetter(t, func(t *testing.T, get func(*ConnectionPool, context.Context) (*ldap.Conn, error)) {
				server, dialling, fail := newFirstBindFailsServer(t)
				pool := growingPool(t, server, 0, 1, 10*time.Second)
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()

				first, second := make(chan error, 1), make(chan error, 1)
				go func() { _, err := get(pool, ctx); first <- err }()
				<-dialling
				go func() { _, err := get(pool, context.Background()); second <- err }()
				waitBlockedIn(t, "(*ConnectionPool).waitForIdle")
				assert.Equal(t, 1, server.dials(), "a second dial would exceed the maximum")
				if refused {
					fail()
				} else {
					cancel()
				}

				require.Error(t, <-first)
				select {
				case err := <-second:
					require.NoError(t, err)
				case <-time.After(5 * time.Second):
					t.Fatal("the waiting caller did not dial after the first dial failed")
				}
				assert.Equal(t, poolCounts{tracked: 1, checkedOut: 1, total: 1, active: 1}, countPool(pool))
			})
		})
	}
}

// A connection that is closed on its return, or evicted as leaked, makes room
// for a caller that waits at the maximum.
func TestPoolGet_ClosedConnectionLetsAWaiterDial(t *testing.T) {
	t.Parallel()

	for name, remove := range map[string]func(*testing.T, *ConnectionPool, *ldap.Conn){
		"unusable on return": func(t *testing.T, pool *ConnectionPool, conn *ldap.Conn) {
			require.NoError(t, conn.Close())
			require.NoError(t, pool.Put(conn))
		},
		"leaked": func(t *testing.T, pool *ConnectionPool, conn *ldap.Conn) {
			pool.connMapMu.Lock()
			pool.connMap[conn].checkedOutAt = time.Now().Add(-3 * time.Hour)
			pool.connMapMu.Unlock()
			pool.monitorLeaks()
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			server := answeringServer(t)
			pool := growingPool(t, server, 1, 1, 10*time.Second)
			conn, err := pool.Get(context.Background())
			require.NoError(t, err)

			waiting := make(chan error, 1)
			start := time.Now()
			go func() {
				_, err := pool.Get(context.Background())
				waiting <- err
			}()
			waitBlockedIn(t, "(*ConnectionPool).Get")
			remove(t, pool, conn)
			require.NoError(t, <-waiting)
			assert.Less(t, time.Since(start), 5*time.Second)
			assertPoolBecomes(t, pool, poolCounts{tracked: 1, checkedOut: 1, total: 1, active: 1})
			assert.Equal(t, 2, server.dials())
		})
	}
}

// repeatUntil runs do again and again, with pause in between, until stop is
// closed.
func repeatUntil(stop <-chan struct{}, pause time.Duration, do func()) {
	for {
		select {
		case <-stop:
			return
		case <-time.After(pause):
			do()
		}
	}
}

// mistreat gives conn back in the way that use names: broken, not at all, or
// as it should be.
func mistreat(t *testing.T, pool *ConnectionPool, conn *ldap.Conn, use int) {
	t.Helper()
	switch use % 5 {
	case 0: // the server went away
		_ = conn.Close()
		assert.NoError(t, pool.Put(conn))
	case 1: // never given back
		pool.connMapMu.Lock()
		pool.connMap[conn].checkedOutAt = time.Now().Add(-3 * time.Hour)
		pool.connMapMu.Unlock()
	default:
		assert.NoError(t, pool.Put(conn))
	}
}

// Replacements of the health check and of the leak monitor count towards the
// maximum together with the connections that callers open.
func TestPoolGet_ReplacementsStayWithinTheMaximum(t *testing.T) {
	t.Parallel()

	const maximum = 3
	server := answeringServer(t)
	server.onBind(func(string, string) int64 {
		time.Sleep(5 * time.Millisecond)
		return ldap.LDAPResultSuccess
	})
	pool := growingPool(t, server, 2, maximum, 20*time.Second)

	stop := make(chan struct{})
	var exceeded atomic.Int32
	var background, callers sync.WaitGroup
	background.Go(func() {
		repeatUntil(stop, 100*time.Microsecond, func() {
			if c := countPool(pool); c.tracked > maximum || c.total > maximum {
				exceeded.Add(1)
			}
		})
	})
	background.Go(func() {
		repeatUntil(stop, 3*time.Millisecond, func() {
			pool.performHealthChecks()
			pool.monitorLeaks()
		})
	})
	for i := range 8 {
		callers.Go(func() {
			for j := range 15 {
				conn, err := pool.Get(context.Background())
				if !assert.NoError(t, err) {
					return
				}
				mistreat(t, pool, conn, i+j)
			}
		})
	}
	callers.Wait()
	close(stop)
	background.Wait()
	pool.monitorLeaks()

	assert.Zero(t, exceeded.Load(), "the pool held more than its maximum")
	assert.Eventually(t, func() bool {
		n := len(pool.available)
		return countPool(pool) == poolCounts{tracked: n, waiting: n, total: int32(n), idle: int32(n)}
	}, 5*time.Second, 5*time.Millisecond)
}
