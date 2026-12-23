//go:build integration

package ldap

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestIntegrationAccountLockState_PolicyIntegerOutsideInt measures, for every
// integer attribute of a policy, that slapd stores a value beyond a C int and
// then accepts the bind of an account with a lock stamp, that it refuses the
// bind at the bounds of a C int, and that the library follows.
func TestIntegrationAccountLockState_PolicyIntegerOutsideInt(t *testing.T) {
	tc := SetupTestContainer(t)
	defer tc.Close(t)

	defaultPolicy := lockoutFixture(t, tc, time.Hour)
	client := helpdeskClient(t, tc, defaultPolicy)
	dn := "uid=asmith," + tc.UsersOU
	policyDN := addPolicy(t, tc, "integers", map[string]string{"pwdLockout": "TRUE"})
	assignPolicy(t, tc, dn, policyDN)
	admin := adminConn(t, tc)
	defer func() { _ = admin.Close() }()

	stamp := time.Now().UTC().Add(-time.Minute).Truncate(time.Second)
	// check sets attr of policy to value and compares the bind with the state.
	check := func(t *testing.T, client *LDAP, dn, password, policy, attr, value string, locked bool) {
		t.Helper()
		mod := ldap.NewModifyRequest(policy, nil)
		mod.Replace(attr, []string{value})
		require.NoError(t, admin.Modify(mod), "slapd stores %s: %s", attr, value)

		setLockedTime(t, tc, dn, stamp.Format("20060102150405Z"))
		bindErr := bindAs(t, tc, dn, password)
		setLockedTime(t, tc, dn, stamp.Format("20060102150405Z")) // a successful bind may clear it
		state, err := client.AccountLockStateFor(t.Context(), dn)
		require.NoError(t, err)
		if locked {
			assert.True(t, ldap.IsErrorWithCode(bindErr, ldap.LDAPResultInvalidCredentials), "%s: %s: bind gives %v", attr, value, bindErr)
			assert.Equal(t, AccountLocked, state.Status, "%s: %s", attr, value)
			return
		}
		assert.NoError(t, bindErr, "%s: %s", attr, value)
		assert.Equal(t, AccountLockState{Status: AccountNotLocked, LockedAt: stamp, LockoutNotEnforced: true}, state, "%s: %s", attr, value)
	}

	for _, attr := range ppolicyIntegers {
		t.Run(attr, func(t *testing.T) {
			check(t, client, dn, "password456", policyDN, attr, "2147483647", true)
			check(t, client, dn, "password456", policyDN, attr, "2147483648", false)
			check(t, client, dn, "password456", policyDN, attr, "-2147483649", false)

			mod := ldap.NewModifyRequest(policyDN, nil)
			mod.Replace(attr, nil)
			require.NoError(t, admin.Modify(mod), "remove %s", attr)
		})
	}

	t.Run("default policy", func(t *testing.T) {
		data := tc.GetTestData()
		check(t, client, data.ValidUserDN, data.ValidUserPassword, defaultPolicy, "pwdMaxAge", "2147483647", true)
		check(t, client, data.ValidUserDN, data.ValidUserPassword, defaultPolicy, "pwdMaxAge", "2147483648", false)
	})
}

// TestIntegrationAccountLockState_UserEntry measures how slapd answers a base
// search on a user entry the bound account may not see, next to one that does
// not exist, and checks that only the missing one is ErrUserNotFound.
func TestIntegrationAccountLockState_UserEntry(t *testing.T) {
	tc := SetupTestContainer(t)
	defer tc.Close(t)

	policyDN := lockoutFixture(t, tc, time.Hour)
	hiddenDN, missingDN := tc.GetTestData().ValidUserDN, "uid=nobody,"+tc.UsersOU
	readerDN := addLockReader(t, tc, "userreader")
	addACL(t, tc, "olcDatabase={1}mdb,cn=config",
		fmt.Sprintf(`{0}to dn.base="%s" by dn="%s" none by * break`, hiddenDN, readerDN),
		fmt.Sprintf(`{1}to * by dn="%s" read by * break`, readerDN))

	conn, err := ldap.DialURL(tc.Config.Server)
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	require.NoError(t, conn.Bind(readerDN, "userreader123"))
	for dn, matchedDN := range map[string]string{hiddenDN: "", missingDN: tc.UsersOU} {
		_, err := conn.Search(ldap.NewSearchRequest(dn, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 0, false,
			anyObject, []string{ppolicyLockedTime}, nil))
		var ldapErr *ldap.Error
		require.True(t, errors.As(err, &ldapErr), "%s: got %v", dn, err)
		assert.Equal(t, uint16(ldap.LDAPResultNoSuchObject), ldapErr.ResultCode, dn)
		assert.Equal(t, matchedDN, ldapErr.MatchedDN, dn)
	}

	reader, err := New(tc.Config, readerDN, "userreader123")
	require.NoError(t, err)
	reader.config.PasswordPolicyDN = policyDN

	state, err := reader.AccountLockStateFor(t.Context(), hiddenDN)
	require.NoError(t, err)
	assert.Equal(t, AccountLockState{Status: AccountLockUnknown, Reason: AccountLockEntryNotReadable}, state)

	_, err = reader.AccountLockStateFor(t.Context(), missingDN)
	require.ErrorIs(t, err, ErrUserNotFound)
}
