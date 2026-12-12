package ldap

import (
	"context"
	"io"
	"log/slog"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// dials returns the number of connections the fake server has accepted.
func (s *fakeLDAPServer) dials() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.conns
}

// exhaustedPool returns a pool of one connection whose only connection is
// checked out, so that the next Get or GetWithCredentials waits.
func exhaustedPool(t *testing.T, getTimeout time.Duration) (*ConnectionPool, *fakeLDAPServer) {
	t.Helper()

	server := newFakeLDAPServer(t, func(req fakeSearch) fakeResult {
		return fakeResult{entries: []fakeEntry{{dn: req.base}}}
	})
	pool, err := NewConnectionPool(
		&PoolConfig{MaxConnections: 1, MinConnections: 1, GetTimeout: getTimeout},
		Config{Server: server.url(), BaseDN: "DC=example,DC=com"},
		"CN=admin,DC=example,DC=com", "secret",
		slog.New(slog.NewTextHandler(io.Discard, nil)),
	)
	require.NoError(t, err)
	t.Cleanup(func() { _ = pool.Close() })

	_, err = pool.Get(context.Background())
	require.NoError(t, err)
	require.Equal(t, 1, server.dials())
	return pool, server
}

type getResult struct {
	err     error
	elapsed time.Duration
}

// waitBlockedIn waits until some goroutine is blocked in a select inside the
// function named fn, which places it after that function's entry check.
func waitBlockedIn(t *testing.T, fn string) {
	t.Helper()

	buf := make([]byte, 1<<20)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		stacks := string(buf[:runtime.Stack(buf, true)])
		for g := range strings.SplitSeq(stacks, "\n\n") {
			if strings.Contains(g, "[select") && strings.Contains(g, fn+"(") {
				return
			}
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("no goroutine blocked in %s within 5s", fn)
}

// closeWhileWaiting runs get in a goroutine, closes the pool once get waits in
// the function named waitsIn, and returns what get returned and how long it
// took after Close.
func closeWhileWaiting(t *testing.T, pool *ConnectionPool, waitsIn string, get func() error) getResult {
	t.Helper()

	results := make(chan getResult, 1)
	closed := make(chan time.Time, 1)
	go func() {
		err := get()
		closedAt := <-closed
		results <- getResult{err: err, elapsed: time.Since(closedAt)}
	}()

	// Close only once get waits for a free connection, past its entry check.
	waitBlockedIn(t, waitsIn)
	closed <- time.Now()
	require.NoError(t, pool.Close())

	select {
	case r := <-results:
		return r
	case <-time.After(15 * time.Second):
		t.Fatal("the waiting call did not return within 15s of Close")
		return getResult{}
	}
}

// A Get that waits for a free connection when the pool closes must return
// ErrPoolClosed and must not dial a connection for the closed pool.
func TestPool_GetWaitingDuringCloseCreatesNoConnection(t *testing.T) {
	pool, server := exhaustedPool(t, 5*time.Second)

	r := closeWhileWaiting(t, pool, "(*ConnectionPool).Get", func() error {
		conn, err := pool.Get(context.Background())
		if conn != nil {
			_ = conn.Close()
		}
		return err
	})

	assert.ErrorIs(t, r.err, ErrPoolClosed)
	assert.Less(t, r.elapsed, time.Second, "Get should return promptly after Close")
	assert.Equal(t, 1, server.dials(), "no connection may be dialled for a closed pool")
}

// A GetWithCredentials that waits for a free connection when the pool closes
// must return ErrPoolClosed promptly, instead of looping until GetTimeout,
// and must not dial a connection for the closed pool.
func TestPool_GetWithCredentialsWaitingDuringCloseReturnsPromptly(t *testing.T) {
	pool, server := exhaustedPool(t, 3*time.Second)

	r := closeWhileWaiting(t, pool, "(*ConnectionPool).GetWithCredentials", func() error {
		conn, err := pool.GetWithCredentials(context.Background(), "CN=alice,DC=example,DC=com", "pw")
		if conn != nil {
			_ = conn.Close()
		}
		return err
	})

	assert.ErrorIs(t, r.err, ErrPoolClosed)
	assert.Less(t, r.elapsed, time.Second, "GetWithCredentials should return promptly after Close")
	assert.Equal(t, 1, server.dials(), "no connection may be dialled for a closed pool")
}

// Calls that start after Close already return ErrPoolClosed without a dial.
func TestPool_GetAfterCloseCreatesNoConnection(t *testing.T) {
	pool, server := exhaustedPool(t, time.Second)
	require.NoError(t, pool.Close())

	_, err := pool.Get(context.Background())
	require.ErrorIs(t, err, ErrPoolClosed)
	_, err = pool.GetWithCredentials(context.Background(), "CN=alice,DC=example,DC=com", "pw")
	require.ErrorIs(t, err, ErrPoolClosed)
	assert.Equal(t, 1, server.dials())
}

// A connection whose dial finished after Close is closed instead of being
// added to the closed pool, where nothing would ever close it.
func TestPool_TrackRefusesAClosedPool(t *testing.T) {
	pool, server := exhaustedPool(t, time.Second)
	require.NoError(t, pool.Close())

	conn, err := ldap.DialURL(server.url())
	require.NoError(t, err)

	assert.False(t, pool.track(&pooledConnection{conn: conn}))
	assert.True(t, conn.IsClosing(), "the connection must be closed")
	assert.Empty(t, pool.connections)
}

// The pool's own dial paths refuse a closed pool before dialling. Besides the
// waiting Get and GetWithCredentials, the health check starts a replacement
// dial in a goroutine that can run after Close.
func TestPool_CreateConnectionRefusesAClosedPool(t *testing.T) {
	pool, server := exhaustedPool(t, time.Second)
	require.NoError(t, pool.Close())

	_, err := pool.createConnection(context.Background())
	require.ErrorIs(t, err, ErrPoolClosed)
	_, err = pool.createConnectionWithCredentials(context.Background(),
		&ConnectionCredentials{DN: "CN=alice,DC=example,DC=com", Password: "pw"})
	require.ErrorIs(t, err, ErrPoolClosed)
	assert.Equal(t, 1, server.dials(), "no connection may be dialled for a closed pool")
}
