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

// switchedServer answers each bind with a result code that the test can change,
// after a delay, or not at all. It counts the binds, and how many it held at
// the same time.
type switchedServer struct {
	*fakeLDAPServer
	code   atomic.Int64
	delay  atomic.Int64 // nanoseconds
	silent atomic.Bool
	// failChecks lets each search fail after 10 ms, and so each health check.
	failChecks atomic.Bool

	binds, open, peak atomic.Int32
}

func newSwitchedServer(t *testing.T) *switchedServer {
	t.Helper()
	s := &switchedServer{}
	s.fakeLDAPServer = newFakeLDAPServer(t, func(fakeSearch) fakeResult {
		if s.failChecks.Load() {
			time.Sleep(10 * time.Millisecond)
			return fakeResult{resultCode: ldap.LDAPResultUnavailable}
		}
		return fakeResult{}
	})
	ended := make(chan struct{})
	t.Cleanup(func() { close(ended) })
	s.onBind(func(string, string) int64 {
		s.binds.Add(1)
		now := s.open.Add(1)
		defer s.open.Add(-1)
		for old := s.peak.Load(); now > old && !s.peak.CompareAndSwap(old, now); {
			old = s.peak.Load()
		}
		if s.silent.Load() {
			<-ended
		}
		time.Sleep(time.Duration(s.delay.Load()))
		return s.code.Load()
	})
	return s
}

// emptiedPool returns a pool on server that lost its minimum connections
// through ended contexts. The counters of the server start at zero.
func emptiedPool(t *testing.T, server *switchedServer, minimum, maximum int, getTimeout time.Duration) *ConnectionPool {
	t.Helper()
	pool := growingPool(t, server.fakeLDAPServer, minimum, maximum, getTimeout)
	returnWithEndedContext(t, pool, minimum)
	require.Equal(t, poolCounts{}, countPool(pool))
	server.binds.Store(0)
	server.peak.Store(0)
	return pool
}

// healthChecks runs count health checks with a pause after each, in which a
// refill can reach the server.
func healthChecks(pool *ConnectionPool, count int) {
	for range count {
		pool.performHealthChecks()
		time.Sleep(20 * time.Millisecond)
	}
}

// waitForBinds waits until count binds have reached the server.
func (s *switchedServer) waitForBinds(t *testing.T, count int32) {
	t.Helper()
	require.Eventually(t, func() bool { return s.binds.Load() == count }, 5*time.Second, time.Millisecond)
}

// breakIdle ends count of the connections of pool, as a server does that goes
// away.
func breakIdle(pool *ConnectionPool, count int) {
	pool.mu.RLock()
	defer pool.mu.RUnlock()
	for _, conn := range pool.connections[:count] {
		_ = conn.conn.Close()
	}
}

// One refused login is enough: a directory can lock an account after a few. The
// pool tries again when a caller has logged in.
func TestPool_RefillWaitsForACallerAfterARefusedLogin(t *testing.T) {
	t.Parallel()

	for name, code := range map[string]int64{
		"invalid credentials":          ldap.LDAPResultInvalidCredentials,
		"inappropriate authentication": ldap.LDAPResultInappropriateAuthentication,
		"unwilling to perform":         ldap.LDAPResultUnwillingToPerform,
		"constraint violation":         ldap.LDAPResultConstraintViolation,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			server := newSwitchedServer(t)
			pool := emptiedPool(t, server, 2, 4, time.Second)

			server.code.Store(code)
			healthChecks(pool, 1)
			server.waitForBinds(t, 1)
			healthChecks(pool, 4)
			assert.Equal(t, int32(1), server.binds.Load(), "binds of the pool with refused credentials")

			server.code.Store(ldap.LDAPResultSuccess)
			healthChecks(pool, 1)
			assert.Equal(t, int32(1), server.binds.Load(), "no caller has logged in yet")

			_, err := pool.Get(context.Background())
			require.NoError(t, err)
			pool.performHealthChecks()
			assertPoolBecomes(t, pool, poolCounts{tracked: 2, checkedOut: 1, waiting: 1, total: 2, active: 1, idle: 1})
		})
	}
}

// The refused login of a caller counts as well.
func TestPool_NoRefillAfterTheRefusedLoginOfACaller(t *testing.T) {
	t.Parallel()

	server := newSwitchedServer(t)
	pool := emptiedPool(t, server, 2, 4, time.Second)
	server.code.Store(ldap.LDAPResultInvalidCredentials)
	_, err := pool.Get(context.Background())
	require.True(t, ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials), "%v", err)

	healthChecks(pool, 3)
	assert.Equal(t, int32(1), server.binds.Load(), "the bind of the caller only")
}

// The logins of other accounts say nothing about the credentials of the pool.
func TestPool_RefillIgnoresTheLoginsOfOtherAccounts(t *testing.T) {
	t.Parallel()

	const alice = "CN=alice,DC=example,DC=com"
	refuse := func(t *testing.T, refused string) (*ConnectionPool, *atomic.Int32) {
		server, binds := answeringServer(t), new(atomic.Int32)
		pool := growingPool(t, server, 2, 4, time.Second)
		returnWithEndedContext(t, pool, 2)
		server.onBind(func(dn, _ string) int64 {
			if dn == setupUser {
				binds.Add(1)
			}
			if dn == refused {
				return ldap.LDAPResultInvalidCredentials
			}
			return ldap.LDAPResultSuccess
		})
		return pool, binds
	}

	t.Run("refused", func(t *testing.T) {
		t.Parallel()
		pool, _ := refuse(t, alice)
		_, err := pool.GetWithCredentials(context.Background(), alice, "wrong")
		require.Error(t, err)
		pool.performHealthChecks()
		assertPoolBecomes(t, pool, twoIdle)
	})
	t.Run("accepted", func(t *testing.T) {
		t.Parallel()
		pool, binds := refuse(t, setupUser)
		healthChecks(pool, 1)
		require.Eventually(t, func() bool { return binds.Load() == 1 }, 5*time.Second, time.Millisecond)
		_, err := pool.GetWithCredentials(context.Background(), alice, "pw")
		require.NoError(t, err)
		healthChecks(pool, 3)
		assert.Equal(t, int32(1), binds.Load())
	})
}

// A health check that closes several connections logs in once when the
// directory refuses the credentials.
func TestPool_RefusedLoginAfterAllConnectionsEnded(t *testing.T) {
	t.Parallel()

	server := newSwitchedServer(t)
	pool := growingPool(t, server.fakeLDAPServer, 3, 4, time.Second)
	server.binds.Store(0)
	server.code.Store(ldap.LDAPResultInvalidCredentials)
	breakIdle(pool, 3)

	healthChecks(pool, 1)
	server.waitForBinds(t, 1)
	healthChecks(pool, 3)
	assert.Equal(t, int32(1), server.binds.Load())
}

// The leak monitor logs in once as well, however many connections it evicts.
func TestPool_RefusedLoginEndsTheReplacementOfLeakedConnections(t *testing.T) {
	t.Parallel()

	server := newSwitchedServer(t)
	pool := growingPool(t, server.fakeLDAPServer, 3, 4, time.Second)
	for range 3 {
		conn, err := pool.Get(context.Background())
		require.NoError(t, err)
		mistreat(t, pool, conn, 1)
	}
	server.binds.Store(0)
	server.code.Store(ldap.LDAPResultInvalidCredentials)

	pool.monitorLeaks()
	assert.Equal(t, poolCounts{}, countPool(pool), "the leaked connections are evicted")
	healthChecks(pool, 2)
	assert.Equal(t, int32(1), server.binds.Load())
}

// An answer that says nothing about the credentials does not stop the refill.
func TestPool_RefillGoesOnWhileTheServerIsUnavailable(t *testing.T) {
	t.Parallel()

	for name, code := range map[string]int64{"busy": ldap.LDAPResultBusy, "unavailable": ldap.LDAPResultUnavailable} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			server := newSwitchedServer(t)
			pool := emptiedPool(t, server, 2, 4, time.Second)
			server.code.Store(code)
			require.Eventually(t, func() bool {
				healthChecks(pool, 1)
				return server.binds.Load() >= 4
			}, 5*time.Second, time.Millisecond)

			server.code.Store(ldap.LDAPResultSuccess)
			healthChecks(pool, 1)
			assertPoolBecomes(t, pool, twoIdle)
		})
	}
}

// silentDials are the two ways in which the pool dials on its own. Each leaves
// a pool with one place that is taken by a dial without an answer.
var silentDials = map[string]func(*testing.T, *switchedServer, time.Duration) *ConnectionPool{
	"refill": func(t *testing.T, server *switchedServer, getTimeout time.Duration) *ConnectionPool {
		pool := emptiedPool(t, server, 1, 1, getTimeout)
		pool.performHealthChecks() // an earlier refill that succeeds
		assertPoolBecomes(t, pool, poolCounts{tracked: 1, waiting: 1, total: 1, idle: 1})
		returnWithEndedContext(t, pool, 1)
		server.binds.Store(0)
		server.silent.Store(true)
		pool.performHealthChecks()
		return pool
	},
	"replacement of a leaked connection": func(t *testing.T, server *switchedServer, getTimeout time.Duration) *ConnectionPool {
		pool := growingPool(t, server.fakeLDAPServer, 1, 1, getTimeout)
		conn, err := pool.Get(context.Background())
		require.NoError(t, err)
		mistreat(t, pool, conn, 1)
		server.binds.Store(0)
		server.silent.Store(true)
		go pool.monitorLeaks()
		return pool
	},
}

// A dial of the pool itself that gets no answer leaves its place to a caller
// after fillPatience.
func TestPoolGet_TakesThePlaceOfASilentDial(t *testing.T) {
	t.Parallel()

	for name, dial := range silentDials {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			forEachGetter(t, func(t *testing.T, get func(*ConnectionPool, context.Context) (*ldap.Conn, error)) {
				server := newSwitchedServer(t)
				pool := dial(t, server, 2*fillPatience)
				server.waitForBinds(t, 1)
				server.silent.Store(false)

				_, err := get(pool, context.Background())
				require.NoError(t, err)
				assertPoolBecomes(t, pool, poolCounts{tracked: 1, checkedOut: 1, total: 1, active: 1})
			})
		})
	}
}

// A caller that has waited for a dial of the pool whose connection went to
// another caller goes on with the next one.
func TestPoolGet_TakesThePlaceOfTheSecondDial(t *testing.T) {
	t.Parallel()

	server, ended := answeringServer(t), make(chan struct{})
	t.Cleanup(func() { close(ended) })
	pool := growingPool(t, server, 2, 2, 2*fillPatience)
	returnWithEndedContext(t, pool, 2)
	var binds atomic.Int32
	server.onBind(func(string, string) int64 {
		switch binds.Add(1) {
		case 1:
			time.Sleep(500 * time.Millisecond)
		case 2:
			<-ended
		}
		return ldap.LDAPResultSuccess
	})
	go func() { _ = pool.addIdleConnection(context.Background()) }()
	require.Eventually(t, func() bool { return binds.Load() == 1 }, 5*time.Second, time.Millisecond)
	pool.performHealthChecks()
	require.Eventually(t, func() bool { return binds.Load() == 2 }, 5*time.Second, time.Millisecond)

	served := make(chan error, 2)
	for range 2 {
		go func() { _, err := pool.Get(context.Background()); served <- err }()
	}
	require.NoError(t, <-served)
	require.NoError(t, <-served)
}

// The limit for a dial of the pool that has succeeded meanwhile does not cost the
// waiting callers their turn: the first of them gets the next connection that
// comes back.
func TestPoolGet_WaitingCallersKeepTheirTurn(t *testing.T) {
	t.Parallel()

	server := newSwitchedServer(t)
	pool := growingPool(t, server.fakeLDAPServer, 2, 2, time.Minute)
	held, err := pool.Get(context.Background())
	require.NoError(t, err)
	returnWithEndedContext(t, pool, 1)
	server.binds.Store(0)
	server.delay.Store(int64(300 * time.Millisecond))
	started := time.Now()
	pool.performHealthChecks()
	server.waitForBinds(t, 1)

	served := make(chan string, 3)
	get := func(caller string) {
		if _, err := pool.Get(context.Background()); err == nil {
			served <- caller
		}
	}
	go get("early")
	go get("early")
	require.Equal(t, "early", <-served, "the connection of the refill")
	time.Sleep(time.Second)
	go get("late")
	time.Sleep(time.Until(started.Add(fillPatience + 500*time.Millisecond)))

	require.NoError(t, pool.Put(held))
	assert.Equal(t, "early", <-served)
}

// A dial that has had its time already gives the place at once.
func TestPoolGet_TakesThePlaceOfAnOverdueDialAtOnce(t *testing.T) {
	t.Parallel()

	server := newSwitchedServer(t)
	pool := silentDials["refill"](t, server, time.Minute)
	server.waitForBinds(t, 1)
	server.silent.Store(false)
	pool.mu.Lock()
	pool.fills[0].started = time.Now().Add(-fillPatience)
	pool.mu.Unlock()

	start := time.Now()
	_, err := pool.Get(context.Background())
	require.NoError(t, err)
	assert.Less(t, time.Since(start), fillPatience/2)
}

// A dial of the pool has more time when the server is always slow.
func TestPoolGet_WaitsLongerForASlowServer(t *testing.T) {
	t.Parallel()

	server := newSwitchedServer(t)
	server.delay.Store(int64(fillPatience * 6 / 10))
	pool := emptiedPool(t, server, 1, 1, time.Minute)
	server.delay.Store(int64(fillPatience * 11 / 10))
	pool.performHealthChecks()
	server.waitForBinds(t, 1)

	_, err := pool.Get(context.Background())
	require.NoError(t, err)
	assert.Equal(t, int32(1), server.binds.Load(), "the dial of the pool was ended")
}

// A connection that took long to open during an outage does not give the dials
// after it more time.
func TestPoolGet_TakesThePlaceAfterASlowOpening(t *testing.T) {
	t.Parallel()

	for name, openings := range map[string][2]time.Duration{
		"outage after the start": {0, fillPatience},
		"outage at the start":    {fillPatience, 0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			server := newSwitchedServer(t)
			server.delay.Store(int64(openings[0]))
			pool := emptiedPool(t, server, 1, 1, fillPatience*3/2)
			server.delay.Store(int64(openings[1]))
			returnWithEndedContext(t, pool, 1) // opens a connection and loses it
			server.binds.Store(0)
			server.silent.Store(true)
			pool.performHealthChecks()
			server.waitForBinds(t, 1)
			server.silent.Store(false)
			server.delay.Store(0)

			_, err := pool.Get(context.Background())
			require.NoError(t, err)
		})
	}
}

// A dial of the pool that is on its way serves the caller that waits for it,
// also when the caller has less than twice the time that the dial takes.
func TestPoolGet_WaitsForARefillThatIsOnItsWay(t *testing.T) {
	t.Parallel()

	server := newSwitchedServer(t)
	pool := emptiedPool(t, server, 1, 1, 10*time.Second)
	server.delay.Store(int64(600 * time.Millisecond))
	pool.performHealthChecks()
	server.waitForBinds(t, 1)

	ctx, cancel := context.WithTimeout(context.Background(), 1100*time.Millisecond)
	defer cancel()
	_, err := pool.Get(ctx)
	require.NoError(t, err)
	assert.Equal(t, int32(1), server.binds.Load(), "the caller dialled as well")
}

// A health check that closes a connection also opens those that the pool lost
// before.
func TestPool_HealthCheckRefillsWhatWasLostBefore(t *testing.T) {
	t.Parallel()

	pool := growingPool(t, answeringServer(t), 5, 10, time.Second)
	returnWithEndedContext(t, pool, 3)
	breakIdle(pool, 1)

	pool.performHealthChecks()
	assertPoolBecomes(t, pool, poolCounts{tracked: 5, waiting: 5, total: 5, idle: 5})
}

// A connection without an answer holds a health check for seconds. The
// replacement of the one before it does not wait for that.
func TestPool_ReplacementDoesNotWaitForTheRestOfTheCheck(t *testing.T) {
	t.Parallel()

	server, arm, checked, _ := newStalledCheckServer(t)
	pool := growingPool(t, server, 2, 4, time.Second)
	breakIdle(pool, 1)
	arm()
	ended := make(chan struct{})
	go func() { defer close(ended); pool.performHealthChecks() }()
	<-checked

	require.Eventually(t, func() bool { return server.dials() == 3 }, 2*time.Second, time.Millisecond)
	select {
	case <-ended:
		t.Fatal("the check did not wait for the silent connection")
	default:
	}
}

// A refill stops at the first failure and leaves the rest to the next check.
func TestPool_RefillStopsAtTheFirstFailure(t *testing.T) {
	t.Parallel()

	server := newSwitchedServer(t)
	pool := emptiedPool(t, server, 3, 4, time.Second)
	server.code.Store(ldap.LDAPResultUnavailable)

	pool.performHealthChecks()
	server.waitForBinds(t, 1)
	time.Sleep(50 * time.Millisecond)
	assert.Equal(t, int32(1), server.binds.Load())
}

// The same holds for a check that closes several connections, one after the
// other: the first dial that fails ends its refill.
func TestPool_OneFailedDialForEachHealthCheck(t *testing.T) {
	t.Parallel()

	server := newSwitchedServer(t)
	pool := growingPool(t, server.fakeLDAPServer, 5, 5, time.Second)
	server.binds.Store(0)
	server.code.Store(ldap.LDAPResultUnavailable)
	server.failChecks.Store(true)

	healthChecks(pool, 1)
	assert.Equal(t, poolCounts{}, countPool(pool))
	assert.Equal(t, int32(1), server.binds.Load())
	healthChecks(pool, 1)
	server.waitForBinds(t, 2)
}

// The connection that a caller is opening counts towards the minimum.
func TestPool_NoRefillBesideTheDialOfACaller(t *testing.T) {
	t.Parallel()

	server := newSwitchedServer(t)
	pool := emptiedPool(t, server, 1, 2, time.Second)
	server.silent.Store(true)
	ctx, cancel := context.WithCancel(context.Background())
	ended := make(chan struct{})
	go func() { defer close(ended); _, _ = pool.Get(ctx) }()
	server.waitForBinds(t, 1)

	healthChecks(pool, 3)
	assert.Equal(t, int32(1), server.binds.Load())
	cancel()
	<-ended
}

// A leaked connection gets no replacement when callers have taken its place.
func TestPool_NoLeakReplacementAtTheMaximum(t *testing.T) {
	t.Parallel()

	server := answeringServer(t)
	pool := growingPool(t, server, 1, 1, time.Second)
	misses := pool.Stats().PoolMisses
	require.ErrorIs(t, pool.addIdleConnection(context.Background()), ErrPoolExhausted)
	assert.Equal(t, misses, pool.Stats().PoolMisses, "no caller missed a connection")
	assert.Equal(t, poolCounts{tracked: 1, waiting: 1, total: 1, idle: 1}, countPool(pool))

	require.NoError(t, pool.Close())
	require.ErrorIs(t, pool.addIdleConnection(context.Background()), ErrPoolClosed)
	assert.Equal(t, 1, server.dials(), "connections opened")
}

// A refill opens one connection after the other.
func TestPool_RefillDialsOneAfterTheOther(t *testing.T) {
	t.Parallel()

	server := newSwitchedServer(t)
	pool := emptiedPool(t, server, 3, 4, time.Second)
	server.delay.Store(int64(20 * time.Millisecond))

	pool.performHealthChecks()
	assertPoolBecomes(t, pool, poolCounts{tracked: 3, waiting: 3, total: 3, idle: 3})
	assert.Equal(t, int32(3), server.binds.Load())
	assert.Equal(t, int32(1), server.peak.Load(), "binds at the same time")
	assert.Eventually(t, func() bool {
		pool.mu.RLock()
		defer pool.mu.RUnlock()
		return len(pool.fills) == 0 && pool.refill == nil && pool.opening == 0
	}, 2*time.Second, time.Millisecond, "the pool still counts a dial that has ended")
}

// A refill that gets no answer holds one place, however many checks follow.
func TestPool_OneRefillAtATime(t *testing.T) {
	t.Parallel()

	server := newSwitchedServer(t)
	pool := emptiedPool(t, server, 3, 4, time.Second)
	server.silent.Store(true)

	healthChecks(pool, 1)
	server.waitForBinds(t, 1)
	healthChecks(pool, 4)
	assert.Equal(t, int32(1), server.binds.Load())
}

// Close ends a refill that gets no answer.
func TestPool_CloseEndsASilentRefill(t *testing.T) {
	t.Parallel()

	server := newSwitchedServer(t)
	pool := silentDials["refill"](t, server, time.Second)
	server.waitForBinds(t, 1)

	start := time.Now()
	require.NoError(t, pool.Close())
	assert.Less(t, time.Since(start), time.Second)
	assert.Eventually(t, func() bool {
		pool.mu.RLock()
		defer pool.mu.RUnlock()
		return pool.opening == 0
	}, 2*time.Second, time.Millisecond, "the dial goes on after Close")
}
