package ldap

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newSlowDirectory starts a server whose answers take long enough for calls to
// overlap. It refuses wrongPassword, and counts the searches that reach it on a
// connection bound as somebody else than the client.
func newSlowDirectory(t *testing.T) (server *fakeLDAPServer, foreign *atomic.Int32) {
	t.Helper()
	foreign = &atomic.Int32{}
	server = newFakeLDAPServer(t, func(req fakeSearch) fakeResult {
		if req.boundAs != setupUser {
			foreign.Add(1)
		}
		time.Sleep(10 * time.Millisecond)
		return answerUserAndGroup(req)
	})
	server.onBind(func(_, password string) int64 {
		time.Sleep(10 * time.Millisecond)
		if password == wrongPassword {
			return ldap.LDAPResultInvalidCredentials
		}
		return ldap.LDAPResultSuccess
	})
	server.onModify(func(fakeModify) int64 { return ldap.LDAPResultSuccess })
	return server, foreign
}

// An operation needs one pooled connection at a time, so as many of them as
// the pool has connections, or more, do not block each other. The connections
// come back with the credentials of the client.
func TestPool_OperationsNeedOneConnection(t *testing.T) {
	t.Parallel()

	refused := func(err error) error {
		if err == nil || !IsAuthenticationError(err) {
			return errors.Join(errors.New("the wrong password was not refused"), err)
		}
		return nil
	}
	operations := map[string]func(*LDAP) error{
		"CheckPasswordForSAMAccountName": func(l *LDAP) error {
			_, err := l.CheckPasswordForSAMAccountName("jdoe", setupPassword)
			return err
		},
		"CheckPasswordForSAMAccountName wrong": func(l *LDAP) error {
			_, err := l.CheckPasswordForSAMAccountName("jdoe", wrongPassword)
			return refused(err)
		},
		"CheckPasswordForDN": func(l *LDAP) error {
			_, err := l.CheckPasswordForDN(stalledUserDN, setupPassword)
			return err
		},
		"CheckPasswordForDN wrong": func(l *LDAP) error {
			_, err := l.CheckPasswordForDN(stalledUserDN, wrongPassword)
			return refused(err)
		},
		"DisableUser": func(l *LDAP) error { return l.DisableUser(stalledUserDN) },
	}
	for name, operation := range operations {
		for size, limits := range map[string][2]int{"one connection": {1, 1}, "as many as connections": {4, 4}, "more than connections": {3, 12}} {
			t.Run(name+"/"+size, func(t *testing.T) {
				t.Parallel()
				server, foreign := newSlowDirectory(t)
				maximum, callers := limits[0], limits[1]
				client, err := New(Config{Server: server.url(), BaseDN: "DC=example,DC=com", IsActiveDirectory: name == "DisableUser",
					Pool: &PoolConfig{MaxConnections: maximum, MinConnections: maximum, GetTimeout: 5 * time.Second}}, setupUser, setupPassword)
				require.NoError(t, err)
				t.Cleanup(func() { _ = client.Close() })

				start := time.Now()
				var wg sync.WaitGroup
				for range callers {
					wg.Go(func() { assert.NoError(t, operation(client)) })
				}
				wg.Wait()
				assert.Less(t, time.Since(start), 4*time.Second, "the calls waited for each other")
				assert.Zero(t, foreign.Load(), "a search ran with the rights of the user")
				assert.Equal(t, maximum, server.dials())
				assert.Equal(t, poolCounts{tracked: maximum, waiting: maximum, total: int32(maximum), idle: int32(maximum)}, countPool(client.connPool))
			})
		}
	}
}

// Without a connection for the lookup, a password check does not try to get
// another one for the bind.
func TestCheckPassword_ExhaustedPoolWaitsOnce(t *testing.T) {
	t.Parallel()

	server, _ := newSlowDirectory(t)
	client, err := New(Config{Server: server.url(), BaseDN: "DC=example,DC=com",
		Pool: &PoolConfig{MaxConnections: 1, MinConnections: 1, GetTimeout: 500 * time.Millisecond}}, setupUser, setupPassword)
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })
	_, err = client.GetConnection()
	require.NoError(t, err)

	for name, check := range map[string]func() error{
		"SAMAccountName": func() error { _, err := client.CheckPasswordForSAMAccountName("jdoe", setupPassword); return err },
		"DN":             func() error { _, err := client.CheckPasswordForDN(stalledUserDN, setupPassword); return err },
	} {
		start := time.Now()
		require.ErrorIs(t, check(), ErrPoolExhausted, name)
		assert.Less(t, time.Since(start), 900*time.Millisecond, name)
	}
}

// newStalledCheckServer starts a server that holds back the next health check
// after arm until release. checked is closed when that check has arrived.
func newStalledCheckServer(t *testing.T) (server *fakeLDAPServer, arm func(), checked <-chan struct{}, release func()) {
	t.Helper()
	var armed atomic.Bool
	arrived, block := make(chan struct{}), make(chan struct{})
	server = newFakeLDAPServer(t, func(fakeSearch) fakeResult {
		if armed.CompareAndSwap(true, false) {
			close(arrived)
			<-block
		}
		return fakeResult{}
	})
	release = sync.OnceFunc(func() { close(block) })
	t.Cleanup(release)
	return server, func() { armed.Store(true) }, arrived, release
}

// The pool lends its other connections while the health check waits for the
// server, and a caller that waits at the maximum ends with its context.
func TestPool_HealthCheckDoesNotBlockGet(t *testing.T) {
	t.Parallel()

	for name, maximum := range map[string]int{"another idle connection": 2, "at the maximum": 1} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			server, arm, checked, release := newStalledCheckServer(t)
			pool := growingPool(t, server, maximum, maximum, 10*time.Second)
			arm()
			done := make(chan struct{})
			go func() { pool.performHealthChecks(); close(done) }()
			<-checked

			ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
			defer cancel()
			start := time.Now()
			conn, err := pool.Get(ctx)
			assert.Less(t, time.Since(start), 2*time.Second, "Get waited for the health check")
			if maximum > 1 {
				require.NoError(t, err)
				require.NoError(t, pool.Put(conn))
			} else {
				require.ErrorIs(t, err, context.DeadlineExceeded)
			}

			release()
			<-done
			assert.Equal(t, maximum, server.dials(), "connections opened")
			assert.Equal(t, poolCounts{tracked: maximum, waiting: maximum, total: int32(maximum), idle: int32(maximum)}, countPool(pool))
		})
	}
}
