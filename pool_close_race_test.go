package ldap

import (
	"context"
	"fmt"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// closeRaceServer answers every search with the base entry. Once armed, it
// signals on healthCheck when the pool's health check (a base search for the
// attribute "1.1") arrives, which is the moment Put is between its closed
// check and its send.
type closeRaceServer struct {
	*fakeLDAPServer
	armed       atomic.Bool
	healthCheck chan struct{}
}

func newCloseRaceServer(t *testing.T) *closeRaceServer {
	t.Helper()
	s := &closeRaceServer{healthCheck: make(chan struct{}, 1)}
	s.fakeLDAPServer = newFakeLDAPServer(t, func(req fakeSearch) fakeResult {
		if slices.Equal(req.attributes, []string{"1.1"}) && s.armed.CompareAndSwap(true, false) {
			s.healthCheck <- struct{}{}
		}
		return fakeResult{entries: []fakeEntry{{dn: req.base}}}
	})
	return s
}

// releaseRacingClose takes one connection from a fresh pooled client and
// returns it with ReleaseConnection while another goroutine closes the client.
// With atHealthCheck the close starts when the release's health check reaches
// the server; without it both start together. A panic in either goroutine is
// a test error, and the round fails when the two do not finish within 10s, so
// a deadlock cannot hang the run.
func releaseRacingClose(t *testing.T, server *closeRaceServer, atHealthCheck bool, delay time.Duration) {
	t.Helper()

	client, err := New(Config{
		Server: server.url(),
		BaseDN: "DC=example,DC=com",
		Pool:   &PoolConfig{MaxConnections: 2, MinConnections: 1},
	}, "CN=admin,DC=example,DC=com", "secret")
	require.NoError(t, err)

	conn, err := client.GetConnectionContext(context.Background())
	require.NoError(t, err)

	panics := make(chan string, 2)
	run := func(wg *sync.WaitGroup, f func()) {
		defer wg.Done()
		defer func() {
			if r := recover(); r != nil {
				panics <- fmt.Sprint(r)
			}
		}()
		f()
	}

	var wg sync.WaitGroup
	wg.Add(2)
	start := make(chan struct{})
	server.armed.Store(atHealthCheck)
	go run(&wg, func() { <-start; _ = client.ReleaseConnection(conn) })
	go run(&wg, func() {
		<-start
		if atHealthCheck {
			select {
			case <-server.healthCheck:
			case <-time.After(5 * time.Second):
			}
			// The answer is written after the signal; sweeping the delay
			// moves the close across the window in which Put has read it.
			for begin := time.Now(); time.Since(begin) < delay; {
				runtime.Gosched()
			}
		}
		_ = client.Close()
	})
	close(start)

	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("ReleaseConnection and Close did not finish within 10s")
	}
	server.armed.Store(false)
	close(panics)
	for p := range panics {
		t.Errorf("panic: %s", p)
	}
}

// A connection released while the client closes must neither panic ("send on
// closed channel") nor race on the pool's bookkeeping, and neither call may
// block. Run under -race: the race detector checks the bookkeeping.
func TestPool_ReleaseRacingClose(t *testing.T) {
	for _, tc := range []struct {
		name          string
		atHealthCheck bool
	}{
		{name: "together"},
		{name: "close during the release health check", atHealthCheck: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := newCloseRaceServer(t)
			for round := range 3000 {
				releaseRacingClose(t, server, tc.atHealthCheck, time.Duration(round%250)*time.Microsecond)
				if t.Failed() {
					return
				}
			}
		})
	}
}

// With p.available full, Put closes the connection instead of returning it,
// and a concurrent Close must not leave either call waiting on the other.
func TestPool_ReleaseIntoFullPoolRacingClose(t *testing.T) {
	server := newCloseRaceServer(t)

	for range 200 {
		client, err := New(Config{
			Server: server.url(),
			BaseDN: "DC=example,DC=com",
			Pool:   &PoolConfig{MaxConnections: 1, MinConnections: 1},
		}, "CN=admin,DC=example,DC=com", "secret")
		require.NoError(t, err)

		conn, err := client.GetConnectionContext(context.Background())
		require.NoError(t, err)
		// Fill the channel so that Put finds no room.
		client.connPool.available <- &pooledConnection{}

		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); _ = client.ReleaseConnection(conn) }()
		go func() { defer wg.Done(); _ = client.Close() }()

		done := make(chan struct{})
		go func() { wg.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatal("ReleaseConnection into a full pool and Close did not finish within 10s")
		}
	}
}
