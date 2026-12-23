package ldap

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// cachingClient returns a client whose cache holds the user stalledUserDN and
// the group stalledGroupDN.
func cachingClient(t *testing.T, ad bool, handle func(fakeSearch) fakeResult, modify func(fakeModify) int64) *LDAP {
	t.Helper()
	server := newFakeLDAPServer(t, handle)
	server.onModify(modify)
	client, err := New(Config{
		Server: server.url(), BaseDN: "DC=example,DC=com", IsActiveDirectory: ad, EnableCache: true, EnableBulkOps: true,
	}, setupUser, setupPassword)
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })

	_, err = client.FindUserByDN(stalledUserDN)
	require.NoError(t, err)
	_, err = client.FindGroupByDN(stalledGroupDN)
	require.NoError(t, err)
	require.True(t, cached(client, "user:dn:"+stalledUserDN))
	require.True(t, cached(client, "group:dn:"+stalledGroupDN))
	return client
}

func cached(l *LDAP, key string) bool {
	_, found := l.cache.Get(key)
	return found
}

// answerUserAndGroup answers every search with the entry it names.
func answerUserAndGroup(req fakeSearch) fakeResult {
	dn := stalledUserDN
	if req.base == stalledGroupDN {
		dn = stalledGroupDN
	}
	attrs := []fakeAttr{
		{name: "cn", values: []string{"jdoe"}}, {name: "uid", values: []string{"jdoe"}},
		{name: "sAMAccountName", values: []string{"jdoe"}}, {name: "userAccountControl", values: []string{"512"}},
	}
	for _, requested := range req.attributes {
		if requested == "pwdAccountLockedTime" {
			attrs = append(attrs, fakeAttr{name: requested, values: []string{"20261218101500Z"}})
		}
	}
	return fakeResult{entries: []fakeEntry{{dn: dn, attrs: attrs}}}
}

// cacheDroppingWrites are the writes that change what a cached user holds.
func cacheDroppingWrites() []contextOperation {
	changes := map[string][]string{"mail": {"jdoe@example.com"}}
	object := &stallingObject{dn: stalledUserDN}
	return []contextOperation{
		{name: "ModifyUser", run: func(ctx context.Context, l *LDAP) error { return l.ModifyUserContext(ctx, stalledUserDN, changes) }},
		{name: "ModifyUser/other spelling", run: func(ctx context.Context, l *LDAP) error {
			return l.ModifyUserContext(ctx, strings.ToLower(strings.ReplaceAll(stalledUserDN, ",", ", ")), changes)
		}},
		{name: "DeleteUser", run: func(ctx context.Context, l *LDAP) error { return l.DeleteUserContext(ctx, stalledUserDN) }},
		{name: "BulkModifyUsers", run: func(ctx context.Context, l *LDAP) error {
			return firstError(l.BulkModifyUsersContext(ctx, []UserModification{{DN: stalledUserDN, Attributes: changes}}, nil))
		}},
		{name: "BulkDeleteUsers", run: func(ctx context.Context, l *LDAP) error {
			return firstError(l.BulkDeleteUsersContext(ctx, []string{stalledUserDN}, nil))
		}},
		{name: "DisableUser", ad: true, run: func(ctx context.Context, l *LDAP) error { return l.DisableUserContext(ctx, stalledUserDN) }},
		{name: "UnlockUser/AD", ad: true, run: func(ctx context.Context, l *LDAP) error { return l.UnlockUserContext(ctx, stalledUserDN) }},
		{name: "UnlockUser/ppolicy", run: func(ctx context.Context, l *LDAP) error { return l.UnlockUserContext(ctx, stalledUserDN) }},
		{name: "ChangePassword", run: func(ctx context.Context, l *LDAP) error {
			return l.ChangePasswordForSAMAccountNameContext(ctx, "jdoe", "0ldPassw0rd!", "N3wPassw0rd!")
		}},
		{name: "ResetPassword", run: func(ctx context.Context, l *LDAP) error {
			return l.ResetPasswordForSAMAccountNameContext(ctx, "jdoe", "N3wPassw0rd!")
		}},
		{name: "AddUserToGroup", run: func(ctx context.Context, l *LDAP) error {
			return l.AddUserToGroupContext(ctx, stalledUserDN, stalledGroupDN)
		}},
		{name: "RemoveUserFromGroup", run: func(ctx context.Context, l *LDAP) error {
			return l.RemoveUserFromGroupContext(ctx, stalledUserDN, stalledGroupDN)
		}},
		{name: "Modify", run: func(ctx context.Context, l *LDAP) error { return Modify(ctx, l, object, changes) }},
		{name: "Delete", run: func(ctx context.Context, l *LDAP) error { return Delete(ctx, l, object) }},
	}
}

// The server may have applied a write whose answer did not arrive in time, so
// the cached user is dropped, and with a membership the cached group.
func TestCache_UnansweredWriteDropsTheEntry(t *testing.T) {
	t.Parallel()

	for _, write := range cacheDroppingWrites() {
		t.Run(write.name, func(t *testing.T) {
			t.Parallel()
			client := cachingClient(t, write.ad, answerUserAndGroup, nil) // no write is ever answered
			require.Error(t, assertEndsWithContext(t, client, write.run))
			assert.False(t, cached(client, "user:dn:"+stalledUserDN), "the old user is still cached")
			if strings.Contains(write.name, "Group") {
				assert.False(t, cached(client, "group:dn:"+stalledGroupDN), "the old group is still cached")
			}
		})
	}
}

// An answered write drops the entry as well. The fake server answers modify
// requests only.
func TestCache_AnsweredWriteDropsTheEntry(t *testing.T) {
	t.Parallel()

	for _, write := range cacheDroppingWrites() {
		if strings.Contains(write.name, "Delete") || strings.Contains(write.name, "Password") {
			continue
		}
		t.Run(write.name, func(t *testing.T) {
			t.Parallel()
			client := cachingClient(t, write.ad, answerUserAndGroup, func(fakeModify) int64 { return ldap.LDAPResultSuccess })
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			require.NoError(t, write.run(ctx, client))
			assert.False(t, cached(client, "user:dn:"+stalledUserDN), "the old user is still cached")
			if strings.Contains(write.name, "Group") {
				assert.False(t, cached(client, "group:dn:"+stalledGroupDN), "the old group is still cached")
			}
		})
	}
}
