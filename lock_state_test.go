//go:build !integration

package ldap

import (
	"context"
	"log/slog"
	"strconv"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAccountLockStatus_String(t *testing.T) {
	t.Parallel()

	assert.Equal(t, "unknown", AccountLockUnknown.String())
	assert.Equal(t, "not-locked", AccountNotLocked.String())
	assert.Equal(t, "locked", AccountLocked.String())
	assert.Equal(t, "invalid", AccountLockStatus(42).String())
	assert.Equal(t, AccountLockUnknown, AccountLockState{}.Status, "the zero value is unknown")
}

func TestPpolicyLockState(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	stamp := func(d time.Duration) string { return now.Add(d).Format("20060102150405Z") }
	hourLock := &lockoutPolicy{lockout: true, duration: time.Hour}

	tests := []struct {
		name   string
		locked string
		tmpEnd string
		policy *lockoutPolicy
		want   AccountLockState
	}{
		{name: "locked within the duration", locked: stamp(-10 * time.Minute), policy: hourLock,
			want: AccountLockState{Status: AccountLocked, LockedAt: now.Add(-10 * time.Minute), Until: now.Add(50 * time.Minute)}},
		{name: "fractional stamp", locked: now.Add(-10*time.Minute).Format("20060102150405") + ".123456Z", policy: hourLock,
			want: AccountLockState{Status: AccountLocked, LockedAt: now.Add(-10 * time.Minute), Until: now.Add(50 * time.Minute)}},
		{name: "lock has ended", locked: stamp(-2 * time.Hour), policy: hourLock,
			want: AccountLockState{Status: AccountNotLocked}},
		{name: "lock ends exactly now", locked: stamp(-time.Hour), policy: hourLock,
			want: AccountLockState{Status: AccountNotLocked}},
		{name: "no duration locks until an administrator unlocks", locked: stamp(-48 * time.Hour), policy: &lockoutPolicy{lockout: true},
			want: AccountLockState{Status: AccountLocked, LockedAt: now.Add(-48 * time.Hour)}},
		{name: "permanent lock", locked: "000001010000Z", policy: hourLock,
			want: AccountLockState{Status: AccountLocked}},
		{name: "stamp in the future is not yet in effect", locked: stamp(time.Hour), policy: hourLock,
			want: AccountLockState{Status: AccountNotLocked}},
		{name: "policy does not lock", locked: stamp(-time.Minute), tmpEnd: stamp(time.Minute), policy: &lockoutPolicy{},
			want: AccountLockState{Status: AccountNotLocked}},
		{name: "temporary lockout", tmpEnd: stamp(5 * time.Minute), policy: hourLock,
			want: AccountLockState{Status: AccountLocked, Until: now.Add(5 * time.Minute)}},
		{name: "temporary lockout has ended", tmpEnd: stamp(-time.Minute), policy: hourLock,
			want: AccountLockState{Status: AccountNotLocked}},
		{name: "temporary lockout outlasts the lock", locked: stamp(-50 * time.Minute), tmpEnd: stamp(20 * time.Minute), policy: hourLock,
			want: AccountLockState{Status: AccountLocked, LockedAt: now.Add(-50 * time.Minute), Until: now.Add(20 * time.Minute)}},
		{name: "lock outlasts the temporary lockout", locked: stamp(-10 * time.Minute), tmpEnd: stamp(time.Minute), policy: hourLock,
			want: AccountLockState{Status: AccountLocked, LockedAt: now.Add(-10 * time.Minute), Until: now.Add(50 * time.Minute)}},
		{name: "permanent lock beside a temporary lockout", locked: "000001010000Z", tmpEnd: stamp(time.Minute), policy: hourLock,
			want: AccountLockState{Status: AccountLocked}},
		{name: "no policy", locked: stamp(-time.Minute), policy: nil,
			want: AccountLockState{Status: AccountLockUnknown, LockedAt: now.Add(-time.Minute)}},
		{name: "no policy, permanent lock", locked: "000001010000Z", policy: nil,
			want: AccountLockState{Status: AccountLockUnknown}},
		{name: "unparsable stamp", locked: "yesterday", policy: hourLock,
			want: AccountLockState{Status: AccountLockUnknown}},
		{name: "unparsable temporary lockout", locked: stamp(-time.Minute), tmpEnd: "soon", policy: hourLock,
			want: AccountLockState{Status: AccountLockUnknown, LockedAt: now.Add(-time.Minute)}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, ppolicyLockState(tt.locked, tt.tmpEnd, tt.policy, now))
		})
	}
}

// lockDirectory answers the searches of AccountLockStateFor: the user entry,
// the probe for absent lock attributes (requested as "1.1"), and the policy.
type lockDirectory struct {
	user       []fakeAttr // nil: the user does not exist
	probeMatch bool
	policy     []fakeAttr // nil: the policy does not exist
	policyCode int64
}

const (
	lockUserDN   = "uid=jdoe,ou=people,dc=example,dc=com"
	lockPolicyDN = "cn=lockout,dc=example,dc=com"
)

func (d lockDirectory) handle(req fakeSearch) fakeResult {
	switch {
	case req.base == lockPolicyDN:
		if d.policyCode != 0 {
			return fakeResult{resultCode: d.policyCode}
		}
		if d.policy == nil {
			return fakeResult{resultCode: ldap.LDAPResultNoSuchObject}
		}
		return fakeResult{entries: []fakeEntry{{dn: lockPolicyDN, attrs: d.policy}}}
	case d.user == nil:
		return fakeResult{resultCode: ldap.LDAPResultNoSuchObject}
	case len(req.attributes) == 1 && req.attributes[0] == "1.1":
		if !d.probeMatch {
			return fakeResult{}
		}
		return fakeResult{entries: []fakeEntry{{dn: req.base}}}
	default:
		return fakeResult{entries: []fakeEntry{{dn: req.base, attrs: d.user}}}
	}
}

func TestAccountLockStateFor_OpenLDAP(t *testing.T) {
	t.Parallel()

	lockedAt := time.Now().UTC().Add(-10 * time.Minute).Truncate(time.Second)
	stamp := lockedAt.Format("20060102150405Z")
	readablePolicy := []fakeAttr{
		{name: "pwdAttribute", values: []string{"2.5.4.35"}},
		{name: "pwdLockout", values: []string{"TRUE"}},
		{name: "pwdLockoutDuration", values: []string{"3600"}},
	}

	tests := []struct {
		name     string
		dir      lockDirectory
		policyDN string
		want     AccountLockState
		wantErr  error
	}{
		{name: "locked, policy from the configuration",
			dir:      lockDirectory{user: []fakeAttr{{name: "pwdAccountLockedTime", values: []string{stamp}}}, policy: readablePolicy},
			policyDN: lockPolicyDN,
			want:     AccountLockState{Status: AccountLocked, LockedAt: lockedAt, Until: lockedAt.Add(time.Hour)}},
		{name: "locked, policy from the entry",
			dir: lockDirectory{user: []fakeAttr{
				{name: "pwdAccountLockedTime", values: []string{stamp}},
				{name: "pwdPolicySubentry", values: []string{lockPolicyDN}},
			}, policy: readablePolicy},
			want: AccountLockState{Status: AccountLocked, LockedAt: lockedAt, Until: lockedAt.Add(time.Hour)}},
		{name: "locked, no policy resolvable",
			dir:  lockDirectory{user: []fakeAttr{{name: "pwdAccountLockedTime", values: []string{stamp}}}},
			want: AccountLockState{Status: AccountLockUnknown, LockedAt: lockedAt}},
		{name: "locked, policy not readable",
			dir:      lockDirectory{user: []fakeAttr{{name: "pwdAccountLockedTime", values: []string{stamp}}}, policy: []fakeAttr{}},
			policyDN: lockPolicyDN,
			want:     AccountLockState{Status: AccountLockUnknown, LockedAt: lockedAt}},
		{name: "locked, policy missing",
			dir:      lockDirectory{user: []fakeAttr{{name: "pwdAccountLockedTime", values: []string{stamp}}}},
			policyDN: lockPolicyDN,
			wantErr:  ErrPasswordPolicyNotFound},
		{name: "locked, policy read fails",
			dir:      lockDirectory{user: []fakeAttr{{name: "pwdAccountLockedTime", values: []string{stamp}}}, policyCode: ldap.LDAPResultBusy},
			policyDN: lockPolicyDN,
			wantErr:  errBusyMatcher},
		{name: "no lock attributes, probe matches",
			dir:  lockDirectory{user: []fakeAttr{}, probeMatch: true},
			want: AccountLockState{Status: AccountNotLocked}},
		{name: "no lock attributes visible, probe does not match",
			dir:  lockDirectory{user: []fakeAttr{}},
			want: AccountLockState{Status: AccountLockUnknown}},
		{name: "user missing",
			dir:     lockDirectory{},
			wantErr: ErrUserNotFound},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			server := newFakeLDAPServer(t, tt.dir.handle)
			client := newFakeOpenLDAPClient(t, server)
			client.config.PasswordPolicyDN = tt.policyDN

			got, err := client.AccountLockStateFor(context.Background(), lockUserDN)
			switch {
			case tt.wantErr == errBusyMatcher:
				require.True(t, ldap.IsErrorWithCode(err, ldap.LDAPResultBusy), "got %v", err)
			case tt.wantErr != nil:
				require.ErrorIs(t, err, tt.wantErr)
			default:
				require.NoError(t, err)
				assert.Equal(t, tt.want, got)
			}
		})
	}
}

// errBusyMatcher marks a case whose error is checked by its LDAP code.
var errBusyMatcher = &ldap.Error{ResultCode: ldap.LDAPResultBusy}

func TestAccountLockStateFor_ActiveDirectory(t *testing.T) {
	t.Parallel()

	lockedAt := time.Date(2026, 12, 17, 11, 0, 0, 0, time.UTC)
	fileTime := (lockedAt.Unix() + 11644473600) * 10000000

	tests := []struct {
		name string
		user []fakeAttr
		want AccountLockState
	}{
		{name: "locked", user: []fakeAttr{
			{name: "msDS-User-Account-Control-Computed", values: []string{"16"}},
			{name: "lockoutTime", values: []string{fmtInt(fileTime)}},
		}, want: AccountLockState{Status: AccountLocked, LockedAt: lockedAt}},
		{name: "locked without lockoutTime", user: []fakeAttr{
			{name: "msDS-User-Account-Control-Computed", values: []string{"16"}},
		}, want: AccountLockState{Status: AccountLocked}},
		{name: "lock has ended though lockoutTime is set", user: []fakeAttr{
			{name: "msDS-User-Account-Control-Computed", values: []string{"0"}},
			{name: "lockoutTime", values: []string{fmtInt(fileTime)}},
		}, want: AccountLockState{Status: AccountNotLocked}},
		{name: "other flags only", user: []fakeAttr{
			{name: "msDS-User-Account-Control-Computed", values: []string{"8388608"}},
		}, want: AccountLockState{Status: AccountNotLocked}},
		{name: "computed attribute not readable", user: []fakeAttr{},
			want: AccountLockState{Status: AccountLockUnknown}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			server := newFakeLDAPServer(t, func(req fakeSearch) fakeResult {
				return fakeResult{entries: []fakeEntry{{dn: req.base, attrs: tt.user}}}
			})
			client := newFakeClient(t, server, nil)

			got, err := client.AccountLockStateFor(context.Background(), "CN=jdoe,DC=example,DC=com")
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
			assert.Equal(t, []string{"msDS-User-Account-Control-Computed", "lockoutTime"}, server.recorded()[0].attributes)
		})
	}
}

func TestAccountLockStateFor_ActiveDirectoryUserMissing(t *testing.T) {
	t.Parallel()

	server := newFakeLDAPServer(t, func(fakeSearch) fakeResult {
		return fakeResult{resultCode: ldap.LDAPResultNoSuchObject}
	})
	client := newFakeClient(t, server, nil)

	_, err := client.AccountLockStateFor(context.Background(), "CN=nobody,DC=example,DC=com")
	require.ErrorIs(t, err, ErrUserNotFound)
}

func TestAccountLockStateFor_SearchError(t *testing.T) {
	t.Parallel()

	server := newFakeLDAPServer(t, func(fakeSearch) fakeResult {
		return fakeResult{resultCode: ldap.LDAPResultBusy}
	})
	client := newFakeClient(t, server, nil)

	_, err := client.AccountLockStateFor(context.Background(), "CN=jdoe,DC=example,DC=com")
	require.Error(t, err)
	assert.True(t, ldap.IsErrorWithCode(err, ldap.LDAPResultBusy), "got %v", err)
	assert.NotErrorIs(t, err, ErrUserNotFound)
}

func TestAccountLockStateFor_DeadlineBoundsTheSearch(t *testing.T) {
	t.Parallel()

	client := silentClient(t)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	done := make(chan error, 1)
	go func() {
		_, err := client.AccountLockStateFor(ctx, "uid=jdoe,dc=example,dc=com")
		done <- err
	}()
	select {
	case err := <-done:
		assertDeadlineError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("AccountLockStateFor ignored its context deadline")
	}
}

func TestAccountLockStateFor_NoConnection(t *testing.T) {
	t.Parallel()

	client := &LDAP{
		config: &Config{Server: "ldap://127.0.0.1:1", BaseDN: "dc=example,dc=com"},
		logger: slog.New(slog.DiscardHandler),
	}
	_, err := client.AccountLockStateFor(context.Background(), "uid=jdoe,dc=example,dc=com")
	require.Error(t, err)
}

func fmtInt(v int64) string { return strconv.FormatInt(v, 10) }
