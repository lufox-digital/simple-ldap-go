//go:build !integration

package ldap

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPasswordExpiryUnknownReason_String(t *testing.T) {
	t.Parallel()

	for reason, want := range map[PasswordExpiryUnknownReason]string{
		PasswordExpiryReasonNone:                "none",
		PasswordExpiryNotReported:               "not-reported",
		PasswordExpiryNoPolicy:                  "no-policy",
		PasswordExpiryPolicyNotReadable:         "policy-not-readable",
		PasswordExpiryPolicySubentryNotReadable: "policy-subentry-not-readable",
		PasswordExpiryUnknownReason(42):         "invalid",
	} {
		assert.Equal(t, want, reason.String())
	}
}

// TestPasswordExpiryFor_PolicyVisibility: only a pwdMaxAge that is 0 or
// provably absent means "never expires"; a policy the bound account may not
// read is unknown, and a missing one is an error.
func TestPasswordExpiryFor_PolicyVisibility(t *testing.T) {
	t.Parallel()

	changed := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	unreadable := PasswordExpiry{Status: PasswordExpiryUnknown, Reason: PasswordExpiryPolicyNotReadable}
	maxAge := func(name, value string) []fakeAttr { return []fakeAttr{{name: name, values: []string{value}}} }

	tests := []struct {
		name    string
		dir     lockDirectory
		hidden  bool // the policy's base search returns no entry
		want    PasswordExpiry
		wantErr error
	}{
		{name: "pwdMaxAge hidden", dir: lockDirectory{policy: []fakeAttr{}, unreadable: []string{"pwdMaxAge"}}, want: unreadable},
		{name: "pwdMaxAge absent", dir: lockDirectory{policy: []fakeAttr{}}, want: PasswordExpiry{Status: PasswordNeverExpires}},
		{name: "pwdMaxAge 0", dir: lockDirectory{policy: maxAge("pwdMaxAge", "0")}, want: PasswordExpiry{Status: PasswordNeverExpires}},
		{name: "pwdMaxAge set", dir: lockDirectory{policy: maxAge("pwdMaxAge", "3600")},
			want: PasswordExpiry{Status: PasswordExpires, At: changed.Add(time.Hour)}},
		{name: "pwdMaxAge set, name in another case", dir: lockDirectory{policy: maxAge("PWDMAXAGE", "3600")},
			want: PasswordExpiry{Status: PasswordExpires, At: changed.Add(time.Hour)}},
		{name: "policy refused", dir: lockDirectory{policyCode: ldap.LDAPResultInsufficientAccessRights}, want: unreadable},
		{name: "policy not disclosed", dir: lockDirectory{}, want: unreadable},
		{name: "policy search returns no entry", hidden: true, want: unreadable},
		{name: "policy missing", dir: lockDirectory{matchedDN: "dc=example,dc=com"}, want: PasswordExpiry{Status: PasswordNeverExpires}},
		{name: "policy read fails", dir: lockDirectory{policyCode: ldap.LDAPResultBusy}, wantErr: errBusyMatcher},
		{name: "probe fails", dir: lockDirectory{policy: []fakeAttr{}, probeCode: ldap.LDAPResultBusy}, wantErr: errBusyMatcher},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			client := newFakeOpenLDAPClient(t, newFakeLDAPServer(t, func(req fakeSearch) fakeResult {
				if tt.hidden {
					return fakeResult{}
				}
				return tt.dir.handle(req)
			}))
			got, err := client.PasswordExpiryFor(context.Background(), &User{PwdChangedAt: changed.Unix(), PasswordPolicyDN: lockPolicyDN})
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

func TestPasswordExpiryFor_ReasonWithoutPolicyRead(t *testing.T) {
	t.Parallel()

	openLDAP := &LDAP{config: &Config{}}
	activeDirectory := &LDAP{config: &Config{IsActiveDirectory: true}}
	for name, tt := range map[string]struct {
		client *LDAP
		user   User
		want   PasswordExpiryUnknownReason
	}{
		"no pwdChangedTime":           {openLDAP, User{PasswordPolicyDN: lockPolicyDN}, PasswordExpiryNotReported},
		"no DN to ask about":          {openLDAP, User{PwdChangedAt: 1750000000}, PasswordExpiryPolicySubentryNotReadable},
		"no computed time (Active D)": {activeDirectory, User{}, PasswordExpiryNotReported},
	} {
		got, err := tt.client.PasswordExpiryFor(context.Background(), &tt.user)
		require.NoError(t, err, name)
		assert.Equal(t, PasswordExpiry{Status: PasswordExpiryUnknown, Reason: tt.want}, got, name)
	}
}

// TestPasswordExpiryFor_UnreadablePolicyIsReadAgain: an unreadable policy is
// remembered for policyRecheckAfter, and access granted later is then seen by
// the same client.
func TestPasswordExpiryFor_UnreadablePolicyIsReadAgain(t *testing.T) {
	t.Parallel()

	dirs := make(chan lockDirectory, 2)
	dirs <- lockDirectory{} // not disclosed
	dirs <- lockDirectory{policy: []fakeAttr{{name: "pwdMaxAge", values: []string{"3600"}}}}
	client := newFakeOpenLDAPClient(t, newFakeLDAPServer(t, func(req fakeSearch) fakeResult { return (<-dirs).handle(req) }))
	user := &User{PwdChangedAt: 1750000000, PasswordPolicyDN: lockPolicyDN}

	start := time.Now()
	for _, step := range []struct {
		after time.Duration
		want  PasswordExpiryStatus
	}{
		{0, PasswordExpiryUnknown},
		{policyRecheckAfter - time.Second, PasswordExpiryUnknown},
		{policyRecheckAfter, PasswordExpires},
	} {
		client.policies.now = func() time.Time { return start.Add(step.after) }
		got, err := client.PasswordExpiryFor(context.Background(), user)
		require.NoError(t, err)
		assert.Equal(t, step.want, got.Status, "after %v", step.after)
	}
}

// TestPasswordExpiryFor_DeadlineBoundsTheSearch: the call ends with its
// context when the server answers neither the policy read nor the probe.
func TestPasswordExpiryFor_DeadlineBoundsTheSearch(t *testing.T) {
	t.Parallel()

	for name, silentAt := range map[string]string{"policy read": anyObject, "probe": "(!(pwdMaxAge=*))"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			block := make(chan struct{})
			dir := lockDirectory{policy: []fakeAttr{}}
			client := newFakeOpenLDAPClient(t, newFakeLDAPServer(t, func(req fakeSearch) fakeResult {
				if req.filter == silentAt {
					<-block
				}
				return dir.handle(req)
			}))
			t.Cleanup(func() { close(block) }) // runs before the client's cleanup

			ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			defer cancel()
			done := make(chan error, 1)
			go func() {
				_, err := client.PasswordExpiryFor(ctx, &User{PwdChangedAt: 1750000000, PasswordPolicyDN: lockPolicyDN})
				done <- err
			}()
			select {
			case err := <-done:
				assertDeadlineError(t, err)
			case <-time.After(5 * time.Second):
				t.Fatal("PasswordExpiryFor ignored its context deadline")
			}
		})
	}
}

// TestPasswordExpiryFor_EndedContextDiscardsTheConnection: a connection whose
// search the server has not answered is closed, not handed to the pool's
// health check, which would wait on the same silent server.
func TestPasswordExpiryFor_EndedContextDiscardsTheConnection(t *testing.T) {
	t.Parallel()

	block := make(chan struct{})
	var silent atomic.Bool // set by the read of the policy
	server := newFakeLDAPServer(t, func(req fakeSearch) fakeResult {
		if req.base == lockPolicyDN {
			silent.Store(true)
		}
		if silent.Load() {
			<-block // the server stops answering
		}
		return fakeResult{entries: []fakeEntry{{dn: req.base}}}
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
	_, err = client.PasswordExpiryFor(ctx, &User{PwdChangedAt: 1750000000, PasswordPolicyDN: lockPolicyDN})
	assertDeadlineError(t, err)
	assert.Less(t, time.Since(start), 2*time.Second, "the release waited on a health check")
	assert.Zero(t, client.connPool.Stats().IdleConnections, "the connection is not back in the pool")
}

// TestUsersWithExpiringPasswords_ReportsUnreadablePolicies: users under a
// policy the bound account may not read are named in the error next to the
// list of the others, and the policy is read once for all of them.
func TestUsersWithExpiringPasswords_ReportsUnreadablePolicies(t *testing.T) {
	t.Parallel()

	const readableDN = "cn=readable,dc=example,dc=com"
	entry := func(uid, policyDN string) fakeEntry {
		return fakeEntry{dn: "uid=" + uid + ",dc=example,dc=com", attrs: []fakeAttr{
			{name: "cn", values: []string{uid}},
			{name: "uid", values: []string{uid}},
			{name: "pwdChangedTime", values: []string{"20260101000000Z"}},
			{name: "pwdPolicySubentry", values: []string{policyDN}},
		}}
	}
	server := newFakeLDAPServer(t, func(req fakeSearch) fakeResult {
		switch req.base {
		case readableDN:
			return fakeResult{entries: []fakeEntry{{dn: readableDN, attrs: []fakeAttr{{name: "pwdMaxAge", values: []string{"3600"}}}}}}
		case lockPolicyDN:
			return fakeResult{resultCode: ldap.LDAPResultInsufficientAccessRights}
		}
		return fakeResult{entries: []fakeEntry{entry("anna", lockPolicyDN), entry("ben", readableDN), entry("cleo", lockPolicyDN)}}
	})
	client := newFakeOpenLDAPClient(t, server)

	got, err := client.UsersWithExpiringPasswords(context.Background(), time.Hour)

	require.ErrorIs(t, err, ErrPasswordPolicyNotReadable)
	var unresolved *UnresolvedExpiryError
	require.True(t, errors.As(err, &unresolved), "got %T", err)
	names := func(users []ExpiringUser) []string {
		out := make([]string, 0, len(users))
		for _, u := range users {
			out = append(out, u.User.CN())
		}
		return out
	}
	assert.Equal(t, []string{"anna", "cleo"}, names(unresolved.Users))
	assert.Equal(t, PasswordExpiry{Status: PasswordExpiryUnknown, Reason: PasswordExpiryPolicyNotReadable}, unresolved.Users[0].Expiry)
	assert.Contains(t, err.Error(), "2 user(s)")
	assert.Equal(t, []string{"ben"}, names(got), "the list holds the users whose policy is readable")

	reads := 0
	for _, s := range server.recorded() {
		if s.base == lockPolicyDN {
			reads++
		}
	}
	assert.Equal(t, 1, reads, "one read for the unreadable policy, not one per user")
}

// TestUsersWithExpiringPasswords_ActiveDirectory: on Active Directory the
// entry alone decides, also when it names a ppolicy policy.
func TestUsersWithExpiringPasswords_ActiveDirectory(t *testing.T) {
	t.Parallel()

	server := newFakeLDAPServer(t, func(fakeSearch) fakeResult {
		return fakeResult{entries: []fakeEntry{{dn: "CN=anna,DC=example,DC=com", attrs: []fakeAttr{
			{name: "cn", values: []string{"anna"}},
			{name: "sAMAccountName", values: []string{"anna"}},
			{name: "userAccountControl", values: []string{"512"}},
			{name: "pwdLastSet", values: []string{"0"}},
			{name: "pwdChangedTime", values: []string{"20260101000000Z"}},
			{name: "pwdPolicySubentry", values: []string{lockPolicyDN}},
		}}}}
	})
	client := newFakeClient(t, server, nil)

	got, err := client.UsersWithExpiringPasswords(context.Background(), time.Hour)
	require.NoError(t, err)
	require.Len(t, got, 1)
	assert.Equal(t, PasswordExpiry{Status: PasswordMustChange}, got[0].Expiry)
	assert.Len(t, server.recorded(), 1, "no policy read")
}
