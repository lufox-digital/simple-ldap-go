//go:build !integration

package ldap

import (
	"bytes"
	"context"
	"log/slog"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestUnlockAttributes pins the Active Directory unlock semantics:
// unlocking an account must set lockoutTime to 0.
func TestUnlockAttributes(t *testing.T) {
	assert.Equal(t, map[string][]string{
		"lockoutTime": {"0"},
	}, unlockAttributes())
}

// newFakeOpenLDAPClient is newFakeClient for a server that is not Active
// Directory.
func newFakeOpenLDAPClient(t *testing.T, server *fakeLDAPServer) *LDAP {
	t.Helper()
	client, err := New(Config{
		Server: server.url(),
		BaseDN: "dc=example,dc=com",
	}, "cn=admin,dc=example,dc=com", "secret")
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })
	return client
}

// TestUnlockUser_NonActiveDirectory: outside Active Directory the unlock
// reads pwdAccountLockedTime and deletes the value it read. An account
// without the attribute is not locked; an administrative lock is left alone
// unless the caller asks for it; a server that does not answer the probe for
// the attribute gives ErrUnlockNotSupported, which the old name
// ErrUnlockRequiresActiveDirectory still matches.
func TestUnlockUser_NonActiveDirectory(t *testing.T) {
	t.Parallel()

	const stamp = "20261218101500Z"
	locked := []fakeAttr{{name: "pwdAccountLockedTime", values: []string{stamp}}}
	tests := []struct {
		name                  string
		dir                   lockDirectory
		includeAdministrative bool
		code                  int64 // the answer to the modify
		check                 func(t *testing.T, err error)
		wantDelete            []string // the values of the Delete; nil: no modify is sent
	}{
		{name: "locked account is unlocked", dir: lockDirectory{user: locked},
			check: func(t *testing.T, err error) { require.NoError(t, err) }, wantDelete: []string{stamp}},
		{name: "administrative lock is left alone",
			dir: lockDirectory{user: []fakeAttr{{name: "pwdAccountLockedTime", values: []string{"000001010000Z"}}}},
			check: func(t *testing.T, err error) {
				require.ErrorIs(t, err, ErrAccountAdministrativelyLocked)
				assert.NotErrorIs(t, err, ErrUnlockNotSupported)
			}},
		{name: "administrative lock is lifted on request", includeAdministrative: true,
			dir:   lockDirectory{user: []fakeAttr{{name: "pwdAccountLockedTime", values: []string{"000001010000Z"}}}},
			check: func(t *testing.T, err error) { require.NoError(t, err) }, wantDelete: []string{"000001010000Z"}},
		{name: "account without a lock", dir: lockDirectory{user: []fakeAttr{}, schema: ppolicyTypes},
			check: func(t *testing.T, err error) {
				require.NoError(t, err, "unlocking an account that is not locked is no error")
			}},
		{name: "user hidden from the bound account", dir: lockDirectory{user: []fakeAttr{}, hidden: true, schema: ppolicyTypes},
			check: func(t *testing.T, err error) {
				require.ErrorIs(t, err, ErrUserNotFound)
				assert.NotErrorIs(t, err, ErrUnlockNotSupported)
			}},
		{name: "probe matches, subschema does not define the attribute",
			dir:   lockDirectory{user: []fakeAttr{}, schema: []string{"cn"}},
			check: func(t *testing.T, err error) { assert.Same(t, ErrUnlockNotSupported, err) }},
		{name: "probe matches, no subschema named",
			dir:   lockDirectory{user: []fakeAttr{}},
			check: func(t *testing.T, err error) { assert.Same(t, ErrUnlockNotSupported, err) }},
		{name: "probe matches, root DSE not readable for the account",
			dir:   lockDirectory{user: []fakeAttr{}, schema: ppolicyTypes, rootCode: ldap.LDAPResultInsufficientAccessRights},
			check: func(t *testing.T, err error) { assert.Same(t, ErrUnlockNotSupported, err) }},
		{name: "probe matches, subschema not readable for the account",
			dir:   lockDirectory{user: []fakeAttr{}, schema: ppolicyTypes, schemaCode: ldap.LDAPResultInsufficientAccessRights},
			check: func(t *testing.T, err error) { assert.Same(t, ErrUnlockNotSupported, err) }},
		{name: "probe matches, subschema entry missing",
			dir:   lockDirectory{user: []fakeAttr{}, schema: ppolicyTypes, schemaCode: ldap.LDAPResultNoSuchObject},
			check: func(t *testing.T, err error) { assert.Same(t, ErrUnlockNotSupported, err) }},
		{name: "probe matches, root DSE read fails",
			dir: lockDirectory{user: []fakeAttr{}, schema: ppolicyTypes, rootCode: ldap.LDAPResultBusy},
			check: func(t *testing.T, err error) {
				assert.True(t, ldap.IsErrorWithCode(err, ldap.LDAPResultBusy), "want the busy error, got %v", err)
				assert.NotErrorIs(t, err, ErrUnlockNotSupported)
			}},
		{name: "probe matches, subschema read fails",
			dir: lockDirectory{user: []fakeAttr{}, schema: ppolicyTypes, schemaCode: ldap.LDAPResultUnavailable},
			check: func(t *testing.T, err error) {
				assert.ErrorContains(t, err, "read subschema")
				assert.NotErrorIs(t, err, ErrUnlockNotSupported)
			}},
		{name: "administrative lock written as 14 digits",
			dir:   lockDirectory{user: []fakeAttr{{name: "pwdAccountLockedTime", values: []string{"00000101000000Z"}}}},
			check: func(t *testing.T, err error) { require.ErrorIs(t, err, ErrAccountAdministrativelyLocked) }},
		{name: "administrative lock written as the epoch",
			dir:   lockDirectory{user: []fakeAttr{{name: "pwdAccountLockedTime", values: []string{"19700101010000+0100"}}}},
			check: func(t *testing.T, err error) { require.ErrorIs(t, err, ErrAccountAdministrativelyLocked) }},
		{name: "value that is no time is left alone",
			dir:   lockDirectory{user: []fakeAttr{{name: "pwdAccountLockedTime", values: []string{"yesterday"}}}},
			check: func(t *testing.T, err error) { require.ErrorIs(t, err, ErrAccountAdministrativelyLocked) }},
		{name: "value that is no time is removed on request", includeAdministrative: true,
			dir:   lockDirectory{user: []fakeAttr{{name: "pwdAccountLockedTime", values: []string{"yesterday"}}}},
			check: func(t *testing.T, err error) { require.NoError(t, err) }, wantDelete: []string{"yesterday"}},
		{name: "lock attribute not defined or not readable",
			dir: lockDirectory{user: []fakeAttr{}, unreadable: []string{"pwdAccountLockedTime"}},
			check: func(t *testing.T, err error) {
				require.ErrorIs(t, err, ErrUnlockNotSupported)
				assert.Same(t, ErrUnlockRequiresActiveDirectory, err, "returned bare, so a comparison with == still matches")
			}},
		{name: "lock changed between read and delete", dir: lockDirectory{user: locked}, code: ldap.LDAPResultNoSuchAttribute,
			check: func(t *testing.T, err error) {
				require.Error(t, err, "a value that is gone may have been replaced by another lock")
				assert.True(t, ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchAttribute), "got %v", err)
			}, wantDelete: []string{stamp}},
		{name: "refused", dir: lockDirectory{user: locked}, code: ldap.LDAPResultInsufficientAccessRights,
			check: func(t *testing.T, err error) {
				require.Error(t, err)
				assert.NotErrorIs(t, err, ErrUnlockNotSupported)
				assert.True(t, ldap.IsErrorWithCode(err, ldap.LDAPResultInsufficientAccessRights), "got %v", err)
			}, wantDelete: []string{stamp}},
		{name: "no such user", dir: lockDirectory{},
			check: func(t *testing.T, err error) { require.ErrorIs(t, err, ErrObjectNotFound) }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			server := newFakeLDAPServer(t, tt.dir.handle)
			server.onModify(func(fakeModify) int64 { return tt.code })
			client := newFakeOpenLDAPClient(t, server)

			if tt.includeAdministrative {
				tt.check(t, client.UnlockUserIncludingAdministrativeLock(lockUserDN))
			} else {
				tt.check(t, client.UnlockUser(lockUserDN))
			}

			if tt.wantDelete == nil {
				assert.Empty(t, server.recordedModifies())
				return
			}
			require.Equal(t, []fakeModify{{dn: lockUserDN, changes: []fakeChange{
				{operation: ldap.DeleteAttribute, attribute: "pwdAccountLockedTime", values: tt.wantDelete},
			}}}, server.recordedModifies(), "a Delete of the value read, which makes the overlay drop pwdFailureTime too")
		})
	}
}

func TestUnlockUser_NonActiveDirectoryReadError(t *testing.T) {
	t.Parallel()

	dir := lockDirectory{user: []fakeAttr{}, schema: ppolicyTypes}
	server := newFakeLDAPServer(t, func(req fakeSearch) fakeResult {
		if len(req.attributes) == 1 && req.attributes[0] == "pwdAccountLockedTime" {
			return fakeResult{resultCode: ldap.LDAPResultBusy}
		}
		return dir.handle(req)
	})
	server.onModify(func(fakeModify) int64 { return ldap.LDAPResultSuccess })
	client := newFakeOpenLDAPClient(t, server)

	err := client.UnlockUser(lockUserDN)
	assert.True(t, ldap.IsErrorWithCode(err, ldap.LDAPResultBusy), "got %v", err)
	assert.Empty(t, server.recordedModifies())
}

// TestUnlockUser_DeadlineBoundsTheModify: a server that reads the lock but
// never answers the modify does not hold the call past its deadline.
func TestUnlockUser_DeadlineBoundsTheModify(t *testing.T) {
	t.Parallel()

	dir := lockDirectory{user: []fakeAttr{{name: "pwdAccountLockedTime", values: []string{"20261218101500Z"}}}}
	server := newFakeLDAPServer(t, dir.handle) // no modify handler: the modify is never answered
	client := newFakeOpenLDAPClient(t, server)

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- client.UnlockUserContext(ctx, lockUserDN) }()
	select {
	case err := <-done:
		assertDeadlineError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("UnlockUser ignored its context deadline while the modify was unanswered")
	}
}

// blockedRootDSEClient returns an OpenLDAP client of a server that answers
// like dir but never answers the root DSE search, so a call waits on the
// subschema read until its context ends.
func blockedRootDSEClient(t *testing.T, dir lockDirectory) *LDAP {
	t.Helper()
	block := make(chan struct{})
	server := newFakeLDAPServer(t, func(req fakeSearch) fakeResult {
		if req.base == "" {
			<-block
		}
		return dir.handle(req)
	})
	client := newFakeOpenLDAPClient(t, server)
	t.Cleanup(func() { close(block) }) // runs before the server's cleanup
	return client
}

// TestUnlockUser_DeadlineDuringSubschemaRead: a context that ends while the
// subschema is read gives the context's error, not ErrUnlockNotSupported.
func TestUnlockUser_DeadlineDuringSubschemaRead(t *testing.T) {
	t.Parallel()

	client := blockedRootDSEClient(t, lockDirectory{user: []fakeAttr{}, schema: ppolicyTypes})

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- client.UnlockUserContext(ctx, lockUserDN) }()
	select {
	case err := <-done:
		assertDeadlineError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("UnlockUser ignored its context deadline during the subschema read")
	}
}

// TestModifyWithContext_EndedContextSendsNothing: a context that ended
// before the write sends no modify.
func TestModifyWithContext_EndedContextSendsNothing(t *testing.T) {
	t.Parallel()

	server := newFakeLDAPServer(t, func(fakeSearch) fakeResult { return fakeResult{} })
	server.onModify(func(fakeModify) int64 { return ldap.LDAPResultSuccess })
	conn, err := ldap.DialURL(server.url())
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	req := ldap.NewModifyRequest(lockUserDN, nil)
	req.Delete("pwdAccountLockedTime", []string{"20261218101500Z"})
	require.ErrorIs(t, modifyWithContext(ctx, conn, req), context.Canceled)
	assert.Empty(t, server.recordedModifies())
}

// TestUnlockUser_NonActiveDirectoryInvalidatesCache: a successful unlock
// drops the cached user, as ModifyUserContext does for Active Directory.
// syncBuffer is a bytes.Buffer that the client's background goroutines may
// log into while the test reads it.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// TestUnlockUser_NonActiveDirectoryAudit: the log record and the recorded
// operation say which method unlocked and whether the removed value was an
// administrative lock.
func TestUnlockUser_NonActiveDirectoryAudit(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		value     string
		unlock    func(l *LDAP) error
		operation string
		removed   string
	}{
		{name: "routine unlock", value: "20261218101500Z",
			unlock: func(l *LDAP) error { return l.UnlockUser(lockUserDN) }, operation: "UnlockUser", removed: "false"},
		{name: "administrative lock removed", value: "000001010000Z",
			unlock:    func(l *LDAP) error { return l.UnlockUserIncludingAdministrativeLock(lockUserDN) },
			operation: "UnlockUserIncludingAdministrativeLock", removed: "true"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			dir := lockDirectory{user: []fakeAttr{{name: "pwdAccountLockedTime", values: []string{tt.value}}}}
			server := newFakeLDAPServer(t, dir.handle)
			server.onModify(func(fakeModify) int64 { return ldap.LDAPResultSuccess })
			var buf syncBuffer
			client, err := New(Config{Server: server.url(), BaseDN: "dc=example,dc=com", EnableMetrics: true,
				Logger: slog.New(slog.NewTextHandler(&buf, nil))}, "cn=admin,dc=example,dc=com", "secret")
			require.NoError(t, err)
			t.Cleanup(func() { _ = client.Close() })

			require.NoError(t, tt.unlock(client))
			assert.Contains(t, buf.String(),
				"msg=user_unlocked operation="+tt.operation+" dn=\""+lockUserDN+"\" administrative_lock_removed="+tt.removed)
			assert.Equal(t, int64(1), client.perfMonitor.GetStats().OperationsByType[tt.operation])
		})
	}
}

// loggedOpenLDAPClient is newFakeOpenLDAPClient with its log in a buffer.
func loggedOpenLDAPClient(t *testing.T, server *fakeLDAPServer) (*LDAP, *syncBuffer) {
	t.Helper()
	var buf syncBuffer
	client, err := New(Config{Server: server.url(), BaseDN: "dc=example,dc=com",
		Logger: slog.New(slog.NewTextHandler(&buf, nil))}, "cn=admin,dc=example,dc=com", "secret")
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })
	return client, &buf
}

// TestUnlockUser_LockRemovedMeanwhile: the Delete names the value read, so
// the server refuses it with noSuchAttribute when someone else removed or
// replaced the lock first. A lock that is gone is no error; a new lock is.
func TestUnlockUser_LockRemovedMeanwhile(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		after []fakeAttr // the entry once the Delete has been refused
		check func(t *testing.T, err error)
	}{
		{name: "lock removed", after: []fakeAttr{},
			check: func(t *testing.T, err error) { require.NoError(t, err) }},
		{name: "lock replaced", after: []fakeAttr{{name: "pwdAccountLockedTime", values: []string{"20261218111500Z"}}},
			check: func(t *testing.T, err error) {
				assert.True(t, ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchAttribute), "got %v", err)
			}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var refused atomic.Bool
			before := lockDirectory{user: []fakeAttr{{name: "pwdAccountLockedTime", values: []string{"20261218101500Z"}}}, schema: ppolicyTypes}
			after := lockDirectory{user: tt.after, schema: ppolicyTypes}
			server := newFakeLDAPServer(t, func(req fakeSearch) fakeResult {
				if refused.Load() {
					return after.handle(req)
				}
				return before.handle(req)
			})
			server.onModify(func(fakeModify) int64 {
				refused.Store(true)
				return ldap.LDAPResultNoSuchAttribute
			})
			client, logs := loggedOpenLDAPClient(t, server)

			tt.check(t, client.UnlockUser(lockUserDN))
			require.Len(t, server.recordedModifies(), 1, "no second Delete")
			if len(tt.after) == 0 {
				assert.Contains(t, logs.String(), "msg=user_not_locked operation=UnlockUser dn=\""+lockUserDN+"\" removed_meanwhile=true")
			}
		})
	}
}

// TestUnlockUser_LogsEveryOutcome: a refusal is logged with the dn, and a
// Delete whose answer did not arrive before the context ended is logged as an
// unknown outcome.
func TestUnlockUser_LogsEveryOutcome(t *testing.T) {
	t.Parallel()

	t.Run("administrative lock refused", func(t *testing.T) {
		t.Parallel()
		dir := lockDirectory{user: []fakeAttr{{name: "pwdAccountLockedTime", values: []string{"000001010000Z"}}}}
		server := newFakeLDAPServer(t, dir.handle)
		client, logs := loggedOpenLDAPClient(t, server)

		require.ErrorIs(t, client.UnlockUser(lockUserDN), ErrAccountAdministrativelyLocked)
		assert.Contains(t, logs.String(), "level=WARN msg=user_unlock_failed operation=UnlockUser dn=\""+lockUserDN+"\" error=")
	})
	t.Run("account not locked", func(t *testing.T) {
		t.Parallel()
		dir := lockDirectory{user: []fakeAttr{}, schema: ppolicyTypes}
		server := newFakeLDAPServer(t, dir.handle)
		client, logs := loggedOpenLDAPClient(t, server)

		require.NoError(t, client.UnlockUser(lockUserDN))
		assert.Contains(t, logs.String(), "level=INFO msg=user_not_locked operation=UnlockUser dn=\""+lockUserDN+"\" removed_meanwhile=false")
	})
	t.Run("delete unanswered", func(t *testing.T) {
		t.Parallel()
		dir := lockDirectory{user: []fakeAttr{{name: "pwdAccountLockedTime", values: []string{"20261218101500Z"}}}}
		server := newFakeLDAPServer(t, dir.handle) // the modify is never answered
		client, logs := loggedOpenLDAPClient(t, server)

		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		defer cancel()
		assertDeadlineError(t, client.UnlockUserContext(ctx, lockUserDN))
		assert.Contains(t, logs.String(), "level=WARN msg=user_unlock_outcome_unknown operation=UnlockUser dn=\""+lockUserDN+"\" error=")
		assert.NotContains(t, logs.String(), "msg=user_unlock_failed")
	})
}

func TestUnlockUser_NonActiveDirectoryInvalidatesCache(t *testing.T) {
	t.Parallel()

	dir := lockDirectory{user: []fakeAttr{{name: "pwdAccountLockedTime", values: []string{"20261218101500Z"}}}}
	server := newFakeLDAPServer(t, dir.handle)
	server.onModify(func(fakeModify) int64 { return ldap.LDAPResultSuccess })
	client, err := New(Config{Server: server.url(), BaseDN: "dc=example,dc=com", EnableCache: true},
		"cn=admin,dc=example,dc=com", "secret")
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })

	require.NoError(t, client.cache.SetWithPrimaryKey("user:dn:"+lockUserDN, &User{}, time.Minute, lockUserDN))
	_, found := client.cache.Get("user:dn:" + lockUserDN)
	require.True(t, found)

	require.NoError(t, client.UnlockUserContext(context.Background(), lockUserDN))
	_, found = client.cache.Get("user:dn:" + lockUserDN)
	assert.False(t, found, "the unlock invalidates the cached user")
}

func TestUnlockUser_NonActiveDirectoryCancelledContext(t *testing.T) {
	t.Parallel()

	dir := lockDirectory{user: []fakeAttr{{name: "pwdAccountLockedTime", values: []string{"20261218101500Z"}}}}
	server := newFakeLDAPServer(t, dir.handle)
	server.onModify(func(fakeModify) int64 { return ldap.LDAPResultSuccess })
	client := newFakeOpenLDAPClient(t, server)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	require.ErrorIs(t, client.UnlockUserContext(ctx, lockUserDN), context.Canceled)
	assert.Empty(t, server.recordedModifies())
}

func TestUnlockUserForSAMAccountName_NonActiveDirectory(t *testing.T) {
	t.Parallel()

	dir := lockDirectory{user: []fakeAttr{{name: "pwdAccountLockedTime", values: []string{"20261218101500Z"}}}}
	server := newFakeLDAPServer(t, func(req fakeSearch) fakeResult {
		if req.scope == ldap.ScopeBaseObject {
			return dir.handle(req)
		}
		return fakeResult{entries: []fakeEntry{{dn: lockUserDN, attrs: []fakeAttr{
			{name: "uid", values: []string{"jdoe"}},
			{name: "cn", values: []string{"J Doe"}},
		}}}}
	})
	server.onModify(func(fakeModify) int64 { return ldap.LDAPResultSuccess })
	client := newFakeOpenLDAPClient(t, server)

	require.NoError(t, client.UnlockUserForSAMAccountName("jdoe"))
	require.Len(t, server.recordedModifies(), 1)
	assert.Equal(t, lockUserDN, server.recordedModifies()[0].dn)
}

// TestUnlockUser_EndedContextDiscardsTheConnection: when the context ends
// before the Delete is answered, the Delete stays on the wire and its
// goroutine waits for the answer, so the connection is closed instead of
// going back to the pool: the next operation dials a new one.
func TestUnlockUser_EndedContextDiscardsTheConnection(t *testing.T) {
	t.Parallel()

	dir := lockDirectory{user: []fakeAttr{{name: "pwdAccountLockedTime", values: []string{"20261218101500Z"}}}}
	server := newFakeLDAPServer(t, dir.handle) // the modify is never answered
	client, err := New(Config{
		Server: server.url(),
		BaseDN: "dc=example,dc=com",
		Pool:   &PoolConfig{MaxConnections: 1, MinConnections: 1},
	}, "cn=admin,dc=example,dc=com", "secret")
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })
	require.Equal(t, 1, server.dials())

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	assertDeadlineError(t, client.UnlockUserContext(ctx, lockUserDN))
	stats := client.connPool.Stats()
	assert.Zero(t, stats.IdleConnections, "the connection is not back in the pool")
	assert.Zero(t, stats.ActiveConnections, "the pool no longer counts it")

	_, err = client.FindUserByDN(lockUserDN)
	require.NoError(t, err)
	assert.Equal(t, 2, server.dials(), "the next operation needs a new connection")
}

// TestUnlockUser_EndedContextDuringReadDiscardsTheConnection: when the
// context ends while the server has not answered the read of the lock, the
// connection is closed before it goes back, so the pool's health check, which
// has its own five-second timeout, does not wait on the same silent server.
func TestUnlockUser_EndedContextDuringReadDiscardsTheConnection(t *testing.T) {
	t.Parallel()

	dir := lockDirectory{user: []fakeAttr{{name: "pwdAccountLockedTime", values: []string{"20261218101500Z"}}}}
	block := make(chan struct{})
	var silent atomic.Bool // set by the read of the lock
	server := newFakeLDAPServer(t, func(req fakeSearch) fakeResult {
		if req.base == lockUserDN {
			silent.Store(true)
		}
		if silent.Load() {
			<-block // the server stops answering
		}
		return dir.handle(req)
	})
	client, err := New(Config{
		Server: server.url(),
		BaseDN: "dc=example,dc=com",
		Pool:   &PoolConfig{MaxConnections: 1, MinConnections: 1},
	}, "cn=admin,dc=example,dc=com", "secret")
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })
	t.Cleanup(func() { close(block) }) // runs before the client's cleanup

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	assertDeadlineError(t, client.UnlockUserContext(ctx, lockUserDN))
	assert.Less(t, time.Since(start), 2*time.Second, "the release waited on a health check")
	assert.Zero(t, client.connPool.Stats().IdleConnections, "the connection is not back in the pool")
}

// TestUnlockUser_InvalidDN: an empty or malformed DN is refused before any
// request; an empty base DN would read the root DSE, which the probe matches,
// and the call would report an account that is not locked.
func TestUnlockUser_InvalidDN(t *testing.T) {
	t.Parallel()

	for _, dn := range []string{"", "not a dn", "cn=a,,dc=example,dc=com"} {
		server := newFakeLDAPServer(t, lockDirectory{user: []fakeAttr{}, schema: ppolicyTypes}.handle)
		client := newFakeOpenLDAPClient(t, server)

		require.ErrorIs(t, client.UnlockUser(dn), ErrInvalidDN, "dn %q", dn)
		require.ErrorIs(t, client.UnlockUserIncludingAdministrativeLock(dn), ErrInvalidDN, "dn %q", dn)
		assert.Empty(t, server.recorded(), "dn %q: no search", dn)
	}
}

// TestUnlockUser_NoConnection verifies that the unlock methods surface
// a connection error instead of panicking when no LDAP server is
// available.
//
// The server address refuses immediately, so the connection error is the
// one under test rather than a dial timeout.
func TestUnlockUser_NoConnection(t *testing.T) {
	for _, activeDirectory := range []bool{true, false} {
		client := &LDAP{
			config: &Config{
				Server:            "ldap://127.0.0.1:1",
				BaseDN:            "dc=example,dc=com",
				IsActiveDirectory: activeDirectory,
			},
			logger: slog.Default(),
		}

		ctx := context.Background()
		dn := "cn=test,dc=example,dc=com"

		t.Run("UnlockUserContext surfaces connection error", func(t *testing.T) {
			err := client.UnlockUserContext(ctx, dn)
			assert.Error(t, err, "must fail without a working LDAP server")
		})

		t.Run("non-context wrapper exists and behaves the same", func(t *testing.T) {
			err := client.UnlockUser(dn)
			assert.Error(t, err, "must fail without a working LDAP server")
		})

		t.Run("administrative variant surfaces connection error", func(t *testing.T) {
			assert.Error(t, client.UnlockUserIncludingAdministrativeLockContext(ctx, dn))
			assert.Error(t, client.UnlockUserIncludingAdministrativeLock(dn))
		})
	}
}

// TestUnlockUserForSAMAccountName_InvalidIdentifier verifies that invalid
// account identifiers are rejected before any LDAP operation is attempted.
func TestUnlockUserForSAMAccountName_InvalidIdentifier(t *testing.T) {
	client := &LDAP{
		config: &Config{
			Server:            "ldap://127.0.0.1:1",
			BaseDN:            "dc=example,dc=com",
			IsActiveDirectory: true,
		},
		logger: slog.Default(),
	}

	t.Run("empty sAMAccountName", func(t *testing.T) {
		err := client.UnlockUserForSAMAccountName("")
		assert.ErrorContains(t, err, "invalid sAMAccountName")
	})

	t.Run("invalid sAMAccountName", func(t *testing.T) {
		err := client.UnlockUserForSAMAccountName("user/name")
		assert.ErrorContains(t, err, "invalid sAMAccountName")
	})
}
