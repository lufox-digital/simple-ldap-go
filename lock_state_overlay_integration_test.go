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
