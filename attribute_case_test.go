//go:build !integration

package ldap

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// upperCaseNames answers like handle, with every attribute name of every
// entry in upper case. LDAP attribute descriptions are case-insensitive
// (RFC 4512, section 2.5), so a server may return a name in another case
// than the client requested it.
func upperCaseNames(handle func(fakeSearch) fakeResult) func(fakeSearch) fakeResult {
	return func(req fakeSearch) fakeResult {
		res := handle(req)
		entries := make([]fakeEntry, 0, len(res.entries))
		for _, e := range res.entries {
			attrs := make([]fakeAttr, 0, len(e.attrs))
			for _, a := range e.attrs {
				attrs = append(attrs, fakeAttr{name: strings.ToUpper(a.name), values: a.values})
			}
			entries = append(entries, fakeEntry{dn: e.dn, attrs: attrs})
		}
		res.entries = entries
		return res
	}
}

// TestAccountLockStateFor_AttributeNamesAreCaseInsensitive: the lock state
// is the same when the server returns the attribute names of the user entry,
// the password policy and the subschema in upper case.
func TestAccountLockStateFor_AttributeNamesAreCaseInsensitive(t *testing.T) {
	t.Parallel()

	t.Run("Active Directory", func(t *testing.T) {
		t.Parallel()

		lockedAt := time.Date(2026, 12, 17, 11, 0, 0, 0, time.UTC)
		fileTime := (lockedAt.Unix() + 11644473600) * 10000000
		server := newFakeLDAPServer(t, func(req fakeSearch) fakeResult {
			return fakeResult{entries: []fakeEntry{{dn: req.base, attrs: []fakeAttr{
				{name: "MSDS-USER-ACCOUNT-CONTROL-COMPUTED", values: []string{"16"}},
				{name: "LOCKOUTTIME", values: []string{fmtInt(fileTime)}},
			}}}}
		})
		client := newFakeClient(t, server, nil)

		got, err := client.AccountLockStateFor(context.Background(), "CN=jdoe,DC=example,DC=com")
		require.NoError(t, err)
		assert.Equal(t, AccountLockState{Status: AccountLocked, Kind: AccountLockActiveDirectory, LockedAt: lockedAt}, got)
	})

	lockedAt := time.Now().UTC().Add(-10 * time.Minute).Truncate(time.Second)
	stamp := lockedAt.Format("20060102150405Z")
	tmpEnd := time.Now().UTC().Add(10 * time.Minute).Truncate(time.Second)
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
	}{
		{name: "locked, policy from the entry",
			// The policy holds pwdLockout and pwdLockoutDuration, so their
			// probes for absence do not match, as on a real server.
			dir: lockDirectory{user: []fakeAttr{
				{name: "pwdAccountLockedTime", values: []string{stamp}},
				{name: "pwdPolicySubentry", values: []string{lockPolicyDN}},
			}, policy: readablePolicy, unreadable: []string{"pwdLockout", "pwdLockoutDuration"}},
			want: AccountLockState{Status: AccountLocked, Kind: AccountLockDuration, LockedAt: lockedAt, Until: lockedAt.Add(time.Hour)}},
		{name: "temporary lockout",
			dir:      lockDirectory{user: []fakeAttr{{name: "pwdAccountTmpLockoutEnd", values: []string{tmpEnd.Format("20060102150405Z")}}}, schema: ppolicyTypes, policy: readablePolicy},
			policyDN: lockPolicyDN,
			want:     AccountLockState{Status: AccountLocked, Kind: AccountLockTemporary, Until: tmpEnd, TemporaryUntil: tmpEnd}},
		{name: "no lock attributes, probes match",
			dir:  lockDirectory{user: []fakeAttr{}, schema: ppolicyTypes},
			want: AccountLockState{Status: AccountNotLocked}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			server := newFakeLDAPServer(t, upperCaseNames(tt.dir.handle))
			client := newFakeOpenLDAPClient(t, server)
			client.config.PasswordPolicyDN = tt.policyDN

			got, err := client.AccountLockStateFor(context.Background(), lockUserDN)
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

// TestUnlockUser_AttributeNamesAreCaseInsensitive: the unlock reads
// pwdAccountLockedTime and the subschema whatever case the server returns
// their names in.
func TestUnlockUser_AttributeNamesAreCaseInsensitive(t *testing.T) {
	t.Parallel()

	const stamp = "20261218101500Z"

	t.Run("locked account is unlocked", func(t *testing.T) {
		t.Parallel()

		server := newFakeLDAPServer(t, upperCaseNames(lockDirectory{user: []fakeAttr{{name: "pwdAccountLockedTime", values: []string{stamp}}}}.handle))
		server.onModify(func(fakeModify) int64 { return ldap.LDAPResultSuccess })
		client := newFakeOpenLDAPClient(t, server)

		require.NoError(t, client.UnlockUser(lockUserDN))
		require.Equal(t, []fakeModify{{dn: lockUserDN, changes: []fakeChange{
			{operation: ldap.DeleteAttribute, attribute: "pwdAccountLockedTime", values: []string{stamp}},
		}}}, server.recordedModifies())
	})

	t.Run("account without a lock", func(t *testing.T) {
		t.Parallel()

		server := newFakeLDAPServer(t, upperCaseNames(lockDirectory{user: []fakeAttr{}, schema: ppolicyTypes}.handle))
		client := newFakeOpenLDAPClient(t, server)

		require.NoError(t, client.UnlockUser(lockUserDN))
		assert.Empty(t, server.recordedModifies())
	})

	t.Run("lock replaced before the Delete", func(t *testing.T) {
		t.Parallel()

		var refused atomic.Bool
		before := lockDirectory{user: []fakeAttr{{name: "pwdAccountLockedTime", values: []string{stamp}}}, schema: ppolicyTypes}
		after := lockDirectory{user: []fakeAttr{{name: "pwdAccountLockedTime", values: []string{"20261218111500Z"}}}, schema: ppolicyTypes}
		server := newFakeLDAPServer(t, upperCaseNames(func(req fakeSearch) fakeResult {
			if refused.Load() {
				return after.handle(req)
			}
			return before.handle(req)
		}))
		server.onModify(func(fakeModify) int64 {
			refused.Store(true)
			return ldap.LDAPResultNoSuchAttribute
		})
		client := newFakeOpenLDAPClient(t, server)

		err := client.UnlockUser(lockUserDN)
		assert.True(t, ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchAttribute), "the new lock must not read as removed, got %v", err)
	})
}
