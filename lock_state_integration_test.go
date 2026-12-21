//go:build integration

package ldap

import (
	"errors"
	"fmt"
	"strconv"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// addLockReader adds the simple account cn=<cn> under the base DN and returns
// its DN; its password is cn followed by "123".
func addLockReader(t *testing.T, tc *TestContainer, cn string) string {
	t.Helper()
	dn := "cn=" + cn + "," + tc.BaseDN
	admin := adminConn(t, tc)
	defer func() { _ = admin.Close() }()
	add := ldap.NewAddRequest(dn, nil)
	add.Attribute("objectClass", []string{"simpleSecurityObject", "organizationalRole"})
	add.Attribute("cn", []string{cn})
	add.Attribute("userPassword", []string{cn + "123"})
	require.NoError(t, admin.Add(add), "add %s", dn)
	return dn
}

// addACL inserts access rules into the cn=config entry database, in front of
// the rules it holds.
func addACL(t *testing.T, tc *TestContainer, database string, rules ...string) {
	t.Helper()
	cfg := configConn(t, tc)
	defer func() { _ = cfg.Close() }()
	mod := ldap.NewModifyRequest(database, nil)
	mod.Add("olcAccess", rules)
	require.NoError(t, cfg.Modify(mod), "add access rules to %s", database)
}

// addPolicy adds a pwdPolicy entry cn=<cn> with the given attributes and
// returns its DN.
func addPolicy(t *testing.T, tc *TestContainer, cn string, attrs map[string]string) string {
	t.Helper()
	dn := "cn=" + cn + "," + tc.BaseDN
	admin := adminConn(t, tc)
	defer func() { _ = admin.Close() }()
	add := ldap.NewAddRequest(dn, nil)
	add.Attribute("objectClass", []string{"top", "device", "pwdPolicy"})
	add.Attribute("cn", []string{cn})
	add.Attribute("pwdAttribute", []string{"2.5.4.35"})
	for name, value := range attrs {
		add.Attribute(name, []string{value})
	}
	require.NoError(t, admin.Add(add), "add policy %s", dn)
	return dn
}

// assignPolicy names policyDN in the pwdPolicySubentry of dn, as the rootdn.
func assignPolicy(t *testing.T, tc *TestContainer, dn, policyDN string) {
	t.Helper()
	admin := adminConn(t, tc)
	defer func() { _ = admin.Close() }()
	mod := ldap.NewModifyRequest(dn, nil)
	mod.Replace("pwdPolicySubentry", []string{policyDN})
	require.NoError(t, admin.Modify(mod), "assign policy to %s", dn)
}

// TestIntegrationAccountLockState_PolicyNotReadable measures what OpenLDAP
// answers a bound account that has no disclose access to the policy entry,
// next to the answer for a policy DN that does not exist, and checks that
// both give AccountLockPolicyNotReadable.
func TestIntegrationAccountLockState_PolicyNotReadable(t *testing.T) {
	tc := SetupTestContainer(t)
	defer tc.Close(t)

	policyDN := lockoutFixture(t, tc, time.Hour)
	missingDN := "cn=missing," + tc.BaseDN
	readerDN := addLockReader(t, tc, "policyreader")
	addACL(t, tc, "olcDatabase={1}mdb,cn=config",
		fmt.Sprintf(`{0}to dn.base="%s" by dn="%s" none by * break`, policyDN, readerDN),
		fmt.Sprintf(`{1}to * by dn="%s" read by * break`, readerDN),
	)
	data := tc.GetTestData()
	lockAccount(t, tc, data.ValidUserDN, data.ValidUserPassword)

	conn, err := ldap.DialURL(tc.Config.Server)
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	require.NoError(t, conn.Bind(readerDN, "policyreader123"))
	read := func(dn string) *ldap.Error {
		_, err := conn.Search(ldap.NewSearchRequest(dn, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 0, false,
			anyObject, []string{"pwdAttribute", "pwdLockout", "pwdLockoutDuration"}, nil))
		var ldapErr *ldap.Error
		require.True(t, errors.As(err, &ldapErr), "read %s: want an LDAP error, got %v", dn, err)
		return ldapErr
	}
	denied, missing := read(policyDN), read(missingDN)
	t.Logf("policy denied by ACL: code %d, matched DN %q, message %q", denied.ResultCode, denied.MatchedDN, denied.Err)
	t.Logf("policy DN missing:    code %d, matched DN %q, message %q", missing.ResultCode, missing.MatchedDN, missing.Err)
	assert.Equal(t, uint16(ldap.LDAPResultNoSuchObject), denied.ResultCode)
	assert.Equal(t, uint16(ldap.LDAPResultNoSuchObject), missing.ResultCode)
	assert.Empty(t, denied.MatchedDN, "slapd names no matched DN for an entry it does not disclose")
	assert.Equal(t, tc.BaseDN, missing.MatchedDN, "slapd names the nearest existing ancestor of a missing entry")

	reader, err := New(tc.Config, readerDN, "policyreader123")
	require.NoError(t, err)

	t.Run("denied", func(t *testing.T) {
		reader.config.PasswordPolicyDN = policyDN
		state, err := reader.AccountLockStateFor(t.Context(), data.ValidUserDN)
		require.NoError(t, err, "a policy the bound account cannot read is no error")
		assert.Equal(t, AccountLockUnknown, state.Status)
		assert.Equal(t, AccountLockPolicyNotReadable, state.Reason)
		assert.WithinDuration(t, time.Now(), state.LockedAt, time.Minute)
	})

	t.Run("missing", func(t *testing.T) {
		reader.config.PasswordPolicyDN = missingDN
		_, err := reader.AccountLockStateFor(t.Context(), data.ValidUserDN)
		require.ErrorIs(t, err, ErrPasswordPolicyNotFound)
	})
}

// TestIntegrationAccountLockState_Kinds covers the OpenLDAP lock kinds the
// overlay produces from failed binds under a policy named on the entry.
func TestIntegrationAccountLockState_Kinds(t *testing.T) {
	tc := SetupTestContainer(t)
	defer tc.Close(t)

	defaultPolicy := lockoutFixture(t, tc, time.Hour)
	client := helpdeskClient(t, tc, defaultPolicy)
	ctx := t.Context()

	t.Run("lock until unlocked", func(t *testing.T) {
		dn := "uid=asmith," + tc.UsersOU
		assignPolicy(t, tc, dn, addPolicy(t, tc, "forever", map[string]string{
			"pwdLockout":         "TRUE",
			"pwdMaxFailure":      strconv.Itoa(lockoutMaxFailure),
			"pwdLockoutDuration": "0",
		}))
		lockAccount(t, tc, dn, "password456")

		state, err := client.AccountLockStateFor(ctx, dn)
		require.NoError(t, err)
		assert.Equal(t, AccountLocked, state.Status)
		assert.Equal(t, AccountLockUntilUnlocked, state.Kind)
		assert.WithinDuration(t, time.Now(), state.LockedAt, time.Minute)
		assert.True(t, state.Until.IsZero(), "a lock without duration has no end, got %v", state.Until)

		require.NoError(t, client.UnlockUserContext(ctx, dn), "UnlockUser lifts it")
		require.NoError(t, bindAs(t, tc, dn, "password456"))
	})

	t.Run("temporary lockout", func(t *testing.T) {
		dn := "uid=bwilson," + tc.UsersOU
		assignPolicy(t, tc, dn, addPolicy(t, tc, "delay", map[string]string{
			"pwdLockout":    "TRUE",
			"pwdMaxFailure": "10",
			"pwdMinDelay":   "120",
			"pwdMaxDelay":   "120",
		}))
		err := bindAs(t, tc, dn, "wrong-password")
		require.True(t, ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials), "failed bind: %v", err)
		require.True(t, ldap.IsErrorWithCode(bindAs(t, tc, dn, "password789"), ldap.LDAPResultInvalidCredentials),
			"the server refuses the right password during the delay")

		state, err := client.AccountLockStateFor(ctx, dn)
		require.NoError(t, err)
		assert.Equal(t, AccountLocked, state.Status)
		assert.Equal(t, AccountLockTemporary, state.Kind)
		assert.WithinDuration(t, time.Now().Add(2*time.Minute), state.Until, time.Minute)
	})
}

// TestIntegrationAccountLockState_UnknownReasons covers the reasons that need
// a restricted reader on a real server.
func TestIntegrationAccountLockState_UnknownReasons(t *testing.T) {
	tc := SetupTestContainer(t)
	defer tc.Close(t)

	policyDN := lockoutFixture(t, tc, time.Hour)
	data := tc.GetTestData()

	t.Run("subschema not readable", func(t *testing.T) {
		readerDN := addLockReader(t, tc, "schemareader")
		addACL(t, tc, "olcDatabase={-1}frontend,cn=config",
			fmt.Sprintf(`{0}to dn.base="cn=Subschema" by dn="%s" none by * break`, readerDN))
		addACL(t, tc, "olcDatabase={1}mdb,cn=config",
			fmt.Sprintf(`{0}to * by dn="%s" read by * break`, readerDN))
		reader, err := New(tc.Config, readerDN, "schemareader123")
		require.NoError(t, err)
		reader.config.PasswordPolicyDN = policyDN

		state, err := reader.AccountLockStateFor(t.Context(), "uid=abrown,"+tc.UsersOU)
		require.NoError(t, err)
		assert.Equal(t, AccountLockState{Status: AccountLockUnknown, Reason: AccountLockSchemaNotReadable}, state)
	})

	t.Run("lock in effect, temporary lockout hidden", func(t *testing.T) {
		readerDN := addLockReader(t, tc, "tmpreader")
		addACL(t, tc, "olcDatabase={1}mdb,cn=config",
			fmt.Sprintf(`{0}to attrs=pwdAccountTmpLockoutEnd by dn="%s" none by * break`, readerDN),
			fmt.Sprintf(`{1}to * by dn="%s" read by * break`, readerDN))
		reader, err := New(tc.Config, readerDN, "tmpreader123")
		require.NoError(t, err)
		reader.config.PasswordPolicyDN = policyDN
		dn := "uid=asmith," + tc.UsersOU
		lockAccount(t, tc, dn, "password456")

		state, err := reader.AccountLockStateFor(t.Context(), dn)
		require.NoError(t, err)
		assert.Equal(t, AccountLocked, state.Status, "a lock the reader can read decides without pwdAccountTmpLockoutEnd")
		assert.Equal(t, AccountLockDuration, state.Kind)
		assert.Equal(t, state.LockedAt.Add(time.Hour), state.Until)
	})

	// AccountLockValueNotReadable has unit tests only: slapd checks the
	// syntax of every value on write, so a stored value is always one the
	// library reads.
	t.Run("values that are no time or no integer are refused on write", func(t *testing.T) {
		admin := adminConn(t, tc)
		defer func() { _ = admin.Close() }()
		for dn, attr := range map[string]string{data.ValidUserDN: "pwdAccountLockedTime", policyDN: "pwdLockoutDuration"} {
			mod := ldap.NewModifyRequest(dn, nil)
			mod.Replace(attr, []string{"yesterday"})
			err := admin.Modify(mod)
			assert.True(t, ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidAttributeSyntax), "%s: got %v", attr, err)
		}
	})

	// disclose lets slapd answer insufficientAccessRights, search lets the
	// base search succeed without the entry; both hide the entry.
	for i, level := range []string{"disclose", "search"} {
		t.Run("entry not readable, "+level, func(t *testing.T) {
			cn := "entryreader" + strconv.Itoa(i)
			readerDN := addLockReader(t, tc, cn)
			addACL(t, tc, "olcDatabase={1}mdb,cn=config",
				fmt.Sprintf(`{0}to dn.base="%s" by dn="%s" %s by * break`, data.ValidUserDN, readerDN, level),
				fmt.Sprintf(`{1}to * by dn="%s" read by * break`, readerDN))
			reader, err := New(tc.Config, readerDN, cn+"123")
			require.NoError(t, err)
			reader.config.PasswordPolicyDN = policyDN

			state, err := reader.AccountLockStateFor(t.Context(), data.ValidUserDN)
			require.NoError(t, err)
			assert.Equal(t, AccountLockState{Status: AccountLockUnknown, Reason: AccountLockEntryNotReadable}, state)
		})
	}
}
