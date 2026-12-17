//go:build !integration

package ldap

import (
	"context"
	"log/slog"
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
// deletes pwdAccountLockedTime, and the server's answer decides the result.
// A server that does not know the attribute is ErrUnlockNotSupported, which
// the old name ErrUnlockRequiresActiveDirectory still matches.
func TestUnlockUser_NonActiveDirectory(t *testing.T) {
	t.Parallel()

	const dn = "uid=testuser,dc=example,dc=com"
	tests := []struct {
		name        string
		code        int64
		check       func(t *testing.T, err error)
		unsupported bool
	}{
		{name: "locked account is unlocked", code: ldap.LDAPResultSuccess, check: func(t *testing.T, err error) {
			require.NoError(t, err)
		}},
		{name: "account without a lock", code: ldap.LDAPResultNoSuchAttribute, check: func(t *testing.T, err error) {
			require.NoError(t, err, "unlocking an account that is not locked is no error")
		}},
		{name: "server without ppolicy", code: ldap.LDAPResultUndefinedAttributeType, check: func(t *testing.T, err error) {
			require.ErrorIs(t, err, ErrUnlockNotSupported)
			assert.Same(t, ErrUnlockRequiresActiveDirectory, err, "returned bare, so a comparison with == still matches")
		}},
		{name: "refused", code: ldap.LDAPResultInsufficientAccessRights, check: func(t *testing.T, err error) {
			require.Error(t, err)
			assert.NotErrorIs(t, err, ErrUnlockNotSupported)
			assert.True(t, ldap.IsErrorWithCode(err, ldap.LDAPResultInsufficientAccessRights), "got %v", err)
		}},
		{name: "no such user", code: ldap.LDAPResultNoSuchObject, check: func(t *testing.T, err error) {
			require.ErrorIs(t, err, ErrObjectNotFound)
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			server := newFakeLDAPServer(t, func(fakeSearch) fakeResult { return fakeResult{} })
			server.onModify(func(fakeModify) int64 { return tt.code })
			client := newFakeOpenLDAPClient(t, server)

			tt.check(t, client.UnlockUser(dn))

			require.Equal(t, []fakeModify{{dn: dn, changes: []fakeChange{
				{operation: ldap.DeleteAttribute, attribute: "pwdAccountLockedTime"},
			}}}, server.recordedModifies(), "a Delete without values, which makes the overlay drop pwdFailureTime too")
		})
	}
}

// TestUnlockUser_NonActiveDirectoryInvalidatesCache: a successful unlock
// drops the cached user, as ModifyUserContext does for Active Directory.
func TestUnlockUser_NonActiveDirectoryInvalidatesCache(t *testing.T) {
	t.Parallel()

	const dn = "uid=testuser,dc=example,dc=com"
	server := newFakeLDAPServer(t, func(fakeSearch) fakeResult { return fakeResult{} })
	server.onModify(func(fakeModify) int64 { return ldap.LDAPResultSuccess })
	client, err := New(Config{Server: server.url(), BaseDN: "dc=example,dc=com", EnableCache: true},
		"cn=admin,dc=example,dc=com", "secret")
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })

	require.NoError(t, client.cache.SetWithPrimaryKey("user:dn:"+dn, &User{}, time.Minute, dn))
	_, found := client.cache.Get("user:dn:" + dn)
	require.True(t, found)

	require.NoError(t, client.UnlockUserContext(context.Background(), dn))
	_, found = client.cache.Get("user:dn:" + dn)
	assert.False(t, found, "the unlock invalidates the cached user")
}

func TestUnlockUser_NonActiveDirectoryCancelledContext(t *testing.T) {
	t.Parallel()

	server := newFakeLDAPServer(t, func(fakeSearch) fakeResult { return fakeResult{} })
	server.onModify(func(fakeModify) int64 { return ldap.LDAPResultSuccess })
	client := newFakeOpenLDAPClient(t, server)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	require.ErrorIs(t, client.UnlockUserContext(ctx, "uid=testuser,dc=example,dc=com"), context.Canceled)
	assert.Empty(t, server.recordedModifies())
}

func TestUnlockUserForSAMAccountName_NonActiveDirectory(t *testing.T) {
	t.Parallel()

	const dn = "uid=testuser,dc=example,dc=com"
	server := newFakeLDAPServer(t, func(req fakeSearch) fakeResult {
		return fakeResult{entries: []fakeEntry{{dn: dn, attrs: []fakeAttr{
			{name: "uid", values: []string{"testuser"}},
			{name: "cn", values: []string{"Test User"}},
		}}}}
	})
	server.onModify(func(fakeModify) int64 { return ldap.LDAPResultUndefinedAttributeType })
	client := newFakeOpenLDAPClient(t, server)

	err := client.UnlockUserForSAMAccountName("testuser")

	require.ErrorIs(t, err, ErrUnlockRequiresActiveDirectory)
	require.Len(t, server.recordedModifies(), 1)
	assert.Equal(t, dn, server.recordedModifies()[0].dn)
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
