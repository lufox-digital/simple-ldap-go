package ldap

import (
	"errors"
	"log/slog"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newRejectingServer starts a server that refuses wrongPassword, and every bind
// of the client itself while rejectClient is set.
func newRejectingServer(t *testing.T) (server *fakeLDAPServer, rejectClient *atomic.Bool) {
	t.Helper()
	server = newFakeLDAPServer(t, answerUserAndGroup)
	rejectClient = &atomic.Bool{}
	server.onBind(func(dn, password string) int64 {
		if password == wrongPassword || (dn == setupUser && rejectClient.Load()) {
			return ldap.LDAPResultInvalidCredentials
		}
		return ldap.LDAPResultSuccess
	})
	return server, rejectClient
}

func rejectingConfig(server *fakeLDAPServer, pool *PoolConfig) Config {
	return Config{Server: server.url(), BaseDN: "DC=example,DC=com", Pool: pool}
}

// assertClientBindRejected checks that err names the refused bind of the client
// and is no wrong password, and that the code of the directory is still there.
func assertClientBindRejected(t *testing.T, err error) {
	t.Helper()
	require.ErrorIs(t, err, ErrClientBindRejected)
	assert.False(t, IsAuthenticationError(err), "got %v", err)
	assert.True(t, ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials), "got %v", err)
}

func TestClientBindRejected_New(t *testing.T) {
	t.Parallel()

	server, rejectClient := newRejectingServer(t)
	rejectClient.Store(true)
	for name, pool := range map[string]*PoolConfig{"direct": nil, "pooled": {MaxConnections: 2, MinConnections: 1}, "empty pool": {MaxConnections: 2}} {
		_, err := New(rejectingConfig(server, pool), setupUser, setupPassword)
		t.Log(name)
		assertClientBindRejected(t, err)
	}
}

// The directory refuses the client's own account after New, so a password check
// that needs another connection says nothing about the password.
func TestClientBindRejected_LaterConnection(t *testing.T) {
	t.Parallel()

	calls := passwordChecks()
	delete(calls, "WithCredentials") // binds as the user only
	calls["GetConnection"] = func(l *LDAP, _, _, _ string) error { _, err := l.GetConnection(); return err }
	calls["FindUserByDN"] = func(l *LDAP, _, dn, _ string) error { _, err := l.FindUserByDN(dn); return err }

	for poolName, pool := range map[string]*PoolConfig{
		"direct": nil, "pooled": {MaxConnections: 2, MinConnections: 1, GetTimeout: 50 * time.Millisecond},
	} {
		for name, call := range calls {
			t.Run(poolName+"/"+name, func(t *testing.T) {
				t.Parallel()
				server, rejectClient := newRejectingServer(t)
				client, err := New(rejectingConfig(server, pool), setupUser, setupPassword)
				require.NoError(t, err)
				defer func() { _ = client.Close() }()
				if pool != nil {
					_, err := client.GetConnection() // the only idle connection
					require.NoError(t, err)
				}
				rejectClient.Store(true)
				assertClientBindRejected(t, call(client, "jdoe", stalledUserDN, setupPassword))
			})
		}
	}
}

// The credentials of WithCredentials are those of the user.
func TestClientBindRejected_NotWithCredentials(t *testing.T) {
	t.Parallel()

	server, _ := newRejectingServer(t)
	for _, pool := range []*PoolConfig{nil, {MaxConnections: 2, MinConnections: 1}} {
		client, err := New(rejectingConfig(server, pool), setupUser, setupPassword)
		require.NoError(t, err)
		_, err = client.WithCredentials(stalledUserDN, wrongPassword)
		assert.True(t, IsAuthenticationError(err), "got %v", err)
		assert.NotErrorIs(t, err, ErrClientBindRejected)
		require.NoError(t, client.Close())
	}
}

// A client of a user is never returned without the bind of that user, also when
// the client it comes from was created without a connection check.
func TestWithCredentials_AlwaysChecksTheCredentials(t *testing.T) {
	t.Parallel()

	server, _ := newRejectingServer(t)
	for name, pool := range map[string]*PoolConfig{"direct": nil, "empty pool": {MaxConnections: 2}, "pooled": {MaxConnections: 2, MinConnections: 1}} {
		t.Run(name, func(t *testing.T) {
			config := rejectingConfig(server, pool)
			config.SkipConnectionCheck = true
			client, err := New(config, setupUser, setupPassword)
			require.NoError(t, err)
			defer func() { _ = client.Close() }()

			_, err = client.WithCredentials(stalledUserDN, wrongPassword)
			require.Error(t, err)
			assert.True(t, IsAuthenticationError(err), "got %v", err)
			user, err := client.WithCredentials(stalledUserDN, setupPassword)
			require.NoError(t, err)
			require.NoError(t, user.Close())
			assert.True(t, client.config.SkipConnectionCheck, "the configuration of the first client changed")
		})
	}
}

// The bind back to the client's account after a password check does not change
// the answer of the check; its refusal is logged.
func TestClientBindRejected_BindBack(t *testing.T) {
	t.Parallel()

	server, rejectClient := newRejectingServer(t)
	var logged strings.Builder
	config := rejectingConfig(server, &PoolConfig{MaxConnections: 2, MinConnections: 2})
	config.Logger = slog.New(slog.NewTextHandler(&logged, &slog.HandlerOptions{Level: slog.LevelWarn}))
	client, err := New(config, setupUser, setupPassword)
	require.NoError(t, err)
	defer func() { _ = client.Close() }()

	rejectClient.Store(true)
	_, err = client.CheckPasswordForDN(stalledUserDN, setupPassword)
	require.NoError(t, err)
	assert.Contains(t, logged.String(), "connection_service_rebind_failed")
	assert.Contains(t, logged.String(), ErrClientBindRejected.Error())
}

// A connection that is not established is no refused bind.
func TestClientBindRejected_NotForAConnectionFailure(t *testing.T) {
	t.Parallel()

	_, err := New(Config{Server: "ldap://127.0.0.1:1", BaseDN: "DC=example,DC=com"}, setupUser, setupPassword)
	require.Error(t, err)
	assert.NotErrorIs(t, err, ErrClientBindRejected)
	assert.NotErrorIs(t, (&LDAP{}).clientBindError(errors.New("other")), ErrClientBindRejected)
	assert.NoError(t, (&LDAP{}).clientBindError(nil))
}

// An attempt that ended without an answer about the password is not counted.
func TestRateLimiter_RecordAborted(t *testing.T) {
	t.Parallel()

	limiter := NewRateLimiter(&RateLimiterConfig{MaxAttempts: 2, Window: time.Hour, LockoutDuration: time.Hour, CleanupInterval: time.Hour, MaxEntries: 10}, nil)
	defer limiter.Close()
	limiter.RecordAborted("jdoe", time.Now()) // nothing was counted
	require.True(t, limiter.CheckLimit("jdoe"))
	for range 5 {
		require.True(t, limiter.CheckLimit("jdoe"))
		limiter.RecordAborted("jdoe", time.Now())
	}
	require.True(t, limiter.CheckLimit("jdoe"), "the second attempt that counts")
	require.False(t, limiter.CheckLimit("jdoe"), "the first attempt was forgotten")
	limiter.RecordAborted("jdoe", time.Now())
	assert.False(t, limiter.CheckLimit("jdoe"), "an aborted attempt ends the lockout")
}

// An attempt is taken back only from the count that it is part of, not from one
// that began after it.
func TestRateLimiter_RecordAbortedKeepsALaterCount(t *testing.T) {
	t.Parallel()

	for name, startAnew := range map[string]func(*RateLimiter){
		"window expired": func(rl *RateLimiter) { rl.entries["jdoe"].FirstAttempt = time.Now().Add(-2 * time.Hour) },
		"success":        func(rl *RateLimiter) { rl.RecordSuccess("jdoe") },
		"reset":          func(rl *RateLimiter) { rl.Reset() },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			limiter := NewRateLimiter(&RateLimiterConfig{MaxAttempts: 2, Window: time.Hour, LockoutDuration: time.Hour, CleanupInterval: time.Hour, MaxEntries: 10}, nil)
			defer limiter.Close()
			require.True(t, limiter.CheckLimit("jdoe"))
			admitted := time.Now()
			time.Sleep(time.Millisecond)
			startAnew(limiter)
			require.True(t, limiter.CheckLimit("jdoe"))
			require.True(t, limiter.CheckLimit("jdoe"))
			limiter.RecordAborted("jdoe", admitted)
			assert.False(t, limiter.CheckLimit("jdoe"), "a third attempt was allowed")
		})
	}
}
