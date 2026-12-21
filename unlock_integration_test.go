//go:build integration

package ldap

import (
	"fmt"
	"strconv"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// lockoutMaxFailure is the number of failed binds after which the test policy
// locks an account.
const lockoutMaxFailure = 3

// helpdeskDN is a non-root account that may write pwdAccountLockedTime and
// read the tree: the rights a help desk that unlocks accounts holds. The
// rootdn bypasses access control, so it would hide a missing right.
func helpdeskDN(tc *TestContainer) string { return "cn=helpdesk," + tc.BaseDN }

const helpdeskPassword = "helpdesk123"

// lockoutFixture loads the ppolicy overlay with a default policy that locks an
// account for lockoutDuration after lockoutMaxFailure failed binds, and adds
// the help desk account. It returns the policy DN.
func lockoutFixture(t *testing.T, tc *TestContainer, lockoutDuration time.Duration) string {
	t.Helper()

	policyDN := "cn=lockout," + tc.BaseDN
	enablePpolicy(t, tc, policyDN)

	admin := adminConn(t, tc)
	defer func() { _ = admin.Close() }()

	add := ldap.NewAddRequest(policyDN, nil)
	add.Attribute("objectClass", []string{"top", "device", "pwdPolicy"})
	add.Attribute("cn", []string{"lockout"})
	add.Attribute("pwdAttribute", []string{"2.5.4.35"})
	add.Attribute("pwdLockout", []string{"TRUE"})
	add.Attribute("pwdMaxFailure", []string{strconv.Itoa(lockoutMaxFailure)})
	add.Attribute("pwdLockoutDuration", []string{strconv.Itoa(int(lockoutDuration.Seconds()))})
	require.NoError(t, admin.Add(add), "create lockout policy")

	helpdesk := ldap.NewAddRequest(helpdeskDN(tc), nil)
	helpdesk.Attribute("objectClass", []string{"simpleSecurityObject", "organizationalRole"})
	helpdesk.Attribute("cn", []string{"helpdesk"})
	helpdesk.Attribute("userPassword", []string{helpdeskPassword})
	require.NoError(t, admin.Add(helpdesk), "create help desk account")

	cfg := configConn(t, tc)
	defer func() { _ = cfg.Close() }()
	mod := ldap.NewModifyRequest("olcDatabase={1}mdb,cn=config", nil)
	mod.Add("olcAccess", []string{
		fmt.Sprintf(`{0}to attrs=pwdAccountLockedTime by dn="%s" write by * break`, helpdeskDN(tc)),
		fmt.Sprintf(`{1}to * by dn="%s" read by * break`, helpdeskDN(tc)),
	})
	require.NoError(t, cfg.Modify(mod), "grant the help desk its rights")

	return policyDN
}

func adminConn(t *testing.T, tc *TestContainer) *ldap.Conn {
	t.Helper()
	conn, err := ldap.DialURL(tc.Config.Server)
	require.NoError(t, err, "dial")
	require.NoError(t, conn.Bind(tc.AdminUser, tc.AdminPass), "bind admin")
	return conn
}

func configConn(t *testing.T, tc *TestContainer) *ldap.Conn {
	t.Helper()
	conn, err := ldap.DialURL(tc.Config.Server)
	require.NoError(t, err, "dial for cn=config")
	require.NoError(t, conn.Bind("cn=admin,cn=config", "config123"), "bind cn=config")
	return conn
}

// lockAccount fails lockoutMaxFailure binds of dn and checks that the right
// password is refused afterwards.
func lockAccount(t *testing.T, tc *TestContainer, dn, password string) {
	t.Helper()
	for i := range lockoutMaxFailure {
		err := bindAs(t, tc, dn, "wrong-password")
		require.True(t, ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials),
			"failed bind %d: %v", i+1, err)
	}
	err := bindAs(t, tc, dn, password)
	require.True(t, ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials),
		"the right password must be refused while the account is locked, got %v", err)
}

// lockAttributes reads the ppolicy state of dn as the rootdn.
func lockAttributes(t *testing.T, tc *TestContainer, dn string) (lockedTime string, failures []string) {
	t.Helper()
	conn := adminConn(t, tc)
	defer func() { _ = conn.Close() }()
	res, err := conn.Search(ldap.NewSearchRequest(dn, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, 0, false,
		"(objectClass=*)", []string{"pwdAccountLockedTime", "pwdFailureTime"}, nil))
	require.NoError(t, err, "read lock attributes")
	require.Len(t, res.Entries, 1)
	return res.Entries[0].GetAttributeValue("pwdAccountLockedTime"), res.Entries[0].GetAttributeValues("pwdFailureTime")
}

// helpdeskClient binds as the help desk; policyDN becomes
// Config.PasswordPolicyDN, which AccountLockStateFor needs because the
// overlay's default policy is not named on the entries.
func helpdeskClient(t *testing.T, tc *TestContainer, policyDN string) *LDAP {
	t.Helper()
	client, err := New(tc.Config, helpdeskDN(tc), helpdeskPassword)
	require.NoError(t, err, "help desk client")
	client.config.PasswordPolicyDN = policyDN
	return client
}

// setLockedTime writes pwdAccountLockedTime as the rootdn, as an
// administrator does to lock an account on purpose.
func setLockedTime(t *testing.T, tc *TestContainer, dn, value string) {
	t.Helper()
	conn := adminConn(t, tc)
	defer func() { _ = conn.Close() }()
	mod := ldap.NewModifyRequest(dn, nil)
	mod.Replace("pwdAccountLockedTime", []string{value})
	require.NoError(t, conn.Modify(mod), "set pwdAccountLockedTime")
}

// TestIntegrationUnlock_OpenLDAPPpolicy locks an account with failed binds,
// unlocks it as the help desk and binds with the right password again.
func TestIntegrationUnlock_OpenLDAPPpolicy(t *testing.T) {
	tc := SetupTestContainer(t)
	defer tc.Close(t)

	policyDN := lockoutFixture(t, tc, time.Hour)
	data := tc.GetTestData()
	client := helpdeskClient(t, tc, policyDN)

	lockAccount(t, tc, data.ValidUserDN, data.ValidUserPassword)
	locked, failures := lockAttributes(t, tc, data.ValidUserDN)
	require.NotEmpty(t, locked, "the overlay records the lock in pwdAccountLockedTime")
	require.Len(t, failures, lockoutMaxFailure)

	state, err := client.AccountLockStateFor(t.Context(), data.ValidUserDN)
	require.NoError(t, err)
	assert.Equal(t, AccountLocked, state.Status)
	assert.Equal(t, AccountLockDuration, state.Kind)
	assert.WithinDuration(t, time.Now(), state.LockedAt, time.Minute)
	assert.Equal(t, state.LockedAt.Add(time.Hour), state.Until)

	require.NoError(t, client.UnlockUserContext(t.Context(), data.ValidUserDN))

	locked, failures = lockAttributes(t, tc, data.ValidUserDN)
	assert.Empty(t, locked, "pwdAccountLockedTime is removed")
	assert.Empty(t, failures, "the overlay removes pwdFailureTime with the lock")
	require.NoError(t, bindAs(t, tc, data.ValidUserDN, data.ValidUserPassword),
		"the right password works again after the unlock")

	state, err = client.AccountLockStateFor(t.Context(), data.ValidUserDN)
	require.NoError(t, err)
	assert.Equal(t, AccountLockState{Status: AccountNotLocked}, state)
}

// TestIntegrationUnlock_ReplaceLeavesFailureTimes is the contrast to the
// Delete that UnlockUser sends: a Replace without values also removes the
// lock, but the overlay keeps pwdFailureTime, so one more failed bind locks
// the account again.
func TestIntegrationUnlock_ReplaceLeavesFailureTimes(t *testing.T) {
	tc := SetupTestContainer(t)
	defer tc.Close(t)

	lockoutFixture(t, tc, time.Hour)
	dn := "uid=asmith," + tc.UsersOU
	lockAccount(t, tc, dn, "password456")

	conn, err := ldap.DialURL(tc.Config.Server)
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	require.NoError(t, conn.Bind(helpdeskDN(tc), helpdeskPassword))
	mod := ldap.NewModifyRequest(dn, nil)
	mod.Replace("pwdAccountLockedTime", []string{})
	require.NoError(t, conn.Modify(mod))

	locked, failures := lockAttributes(t, tc, dn)
	assert.Empty(t, locked)
	assert.Len(t, failures, lockoutMaxFailure, "a Replace leaves the failure times in place")
}

// TestIntegrationUnlock_NotLocked: unlocking an account without a lock
// succeeds and changes nothing.
func TestIntegrationUnlock_NotLocked(t *testing.T) {
	tc := SetupTestContainer(t)
	defer tc.Close(t)

	policyDN := lockoutFixture(t, tc, time.Hour)
	client := helpdeskClient(t, tc, policyDN)
	dn := "uid=bwilson," + tc.UsersOU

	require.NoError(t, client.UnlockUserContext(t.Context(), dn))
	require.NoError(t, client.UnlockUserForSAMAccountNameContext(t.Context(), "bwilson"))

	state, err := client.AccountLockStateFor(t.Context(), dn)
	require.NoError(t, err)
	assert.Equal(t, AccountLockState{Status: AccountNotLocked}, state)
	require.NoError(t, bindAs(t, tc, dn, "password789"))
}

// TestIntegrationUnlock_RefusedWithoutWriteRight: an account that may read
// but not write pwdAccountLockedTime gets the server's refusal, not success
// and not ErrUnlockNotSupported, and the account stays locked.
func TestIntegrationUnlock_RefusedWithoutWriteRight(t *testing.T) {
	tc := SetupTestContainer(t)
	defer tc.Close(t)

	lockoutFixture(t, tc, time.Hour)
	data := tc.GetTestData()
	lockAccount(t, tc, data.ValidUserDN, data.ValidUserPassword)

	reader, err := New(tc.Config, tc.ReadOnlyDN(), tc.ReadOnlyPassword())
	require.NoError(t, err)

	err = reader.UnlockUserContext(t.Context(), data.ValidUserDN)
	require.Error(t, err)
	assert.NotErrorIs(t, err, ErrUnlockNotSupported)
	assert.True(t, ldap.IsErrorWithCode(err, ldap.LDAPResultInsufficientAccessRights),
		"want insufficientAccessRights, got %v", err)

	locked, _ := lockAttributes(t, tc, data.ValidUserDN)
	assert.NotEmpty(t, locked, "the refused unlock leaves the lock")
}

// TestIntegrationUnlock_WithoutPpolicy: a server that does not know
// pwdAccountLockedTime has no lockout to lift.
func TestIntegrationUnlock_WithoutPpolicy(t *testing.T) {
	tc := SetupTestContainer(t)
	defer tc.Close(t)

	client := tc.GetLDAPClient(t)
	data := tc.GetTestData()

	err := client.UnlockUserContext(t.Context(), data.ValidUserDN)
	require.ErrorIs(t, err, ErrUnlockNotSupported)
	require.ErrorIs(t, err, ErrUnlockRequiresActiveDirectory, "existing callers still match")

	state, err := client.AccountLockStateFor(t.Context(), data.ValidUserDN)
	require.NoError(t, err)
	assert.Equal(t, AccountLockState{Status: AccountLockUnknown, Reason: AccountLockAttributeNotDefined}, state)
}

// TestIntegrationUnlock_ModuleWithoutOverlay: with the ppolicy module loaded
// but no overlay on the database, the attribute is known and no lock is
// enforced, so the account is not locked.
func TestIntegrationUnlock_ModuleWithoutOverlay(t *testing.T) {
	tc := SetupTestContainer(t)
	defer tc.Close(t)

	cfg := configConn(t, tc)
	defer func() { _ = cfg.Close() }()
	mod := ldap.NewModifyRequest("cn=module{0},cn=config", nil)
	mod.Add("olcModuleLoad", []string{"ppolicy.so"})
	require.NoError(t, cfg.Modify(mod), "load ppolicy module")

	client := tc.GetLDAPClient(t)
	data := tc.GetTestData()

	require.NoError(t, client.UnlockUserContext(t.Context(), data.ValidUserDN))
	state, err := client.AccountLockStateFor(t.Context(), data.ValidUserDN)
	require.NoError(t, err)
	assert.Equal(t, AccountLockState{Status: AccountNotLocked}, state)
}

// TestIntegrationUnlock_AdministrativeLock: UnlockUser leaves every value
// the overlay reads as a lock without end, and the opt-in removes it.
func TestIntegrationUnlock_AdministrativeLock(t *testing.T) {
	tc := SetupTestContainer(t)
	defer tc.Close(t)

	policyDN := lockoutFixture(t, tc, time.Hour)
	client := helpdeskClient(t, tc, policyDN)
	ctx := t.Context()

	// The overlay reads every value that parses to time 0 as a lock until an
	// administrator removes it (parse_time and lutil_tm2time, which keeps
	// the low 32 bits of the seconds and counts 2100 as a leap year).
	for _, value := range []string{"000001010000Z", "00000101000000Z", "19700101000000Z", "21060206062816Z",
		"1970010100.5Z", "197001010000.5Z", "0000010100.5Z"} {
		t.Run("permanent lock "+value, func(t *testing.T) {
			dn := "uid=asmith," + tc.UsersOU
			setLockedTime(t, tc, dn, value)
			require.True(t, ldap.IsErrorWithCode(bindAs(t, tc, dn, "password456"), ldap.LDAPResultInvalidCredentials),
				"the server refuses the right password")

			state, err := client.AccountLockStateFor(ctx, dn)
			require.NoError(t, err)
			assert.Equal(t, AccountLockState{Status: AccountLocked, Kind: AccountLockAdministrative, AdministrativeLockRecorded: true}, state)

			require.ErrorIs(t, client.UnlockUserContext(ctx, dn), ErrAccountAdministrativelyLocked)
			locked, _ := lockAttributes(t, tc, dn)
			assert.Equal(t, value, locked, "UnlockUser leaves an administrative lock")
			require.True(t, ldap.IsErrorWithCode(bindAs(t, tc, dn, "password456"), ldap.LDAPResultInvalidCredentials),
				"the account stays locked")

			require.NoError(t, client.UnlockUserIncludingAdministrativeLockContext(ctx, dn))
			require.NoError(t, bindAs(t, tc, dn, "password456"), "the opt-in lifts an administrative lock")
		})
	}

	// One second after the epoch, and one day after the 32-bit wrap, are
	// stamps that ended long ago.
	for _, value := range []string{"19700101000001Z", "21060207062816Z"} {
		t.Run("expired stamp "+value, func(t *testing.T) {
			dn := "uid=asmith," + tc.UsersOU
			setLockedTime(t, tc, dn, value)
			require.NoError(t, bindAs(t, tc, dn, "password456"), "the server reads it as a lock that ended")
			setLockedTime(t, tc, dn, value)

			lockedAt, _, _ := parsePpolicyTime(value)
			state, err := client.AccountLockStateFor(ctx, dn)
			require.NoError(t, err)
			assert.Equal(t, AccountLockState{Status: AccountNotLocked, LockedAt: lockedAt, Until: lockedAt.Add(time.Hour)}, state)
			require.NoError(t, client.UnlockUserContext(ctx, dn))
		})
	}

	t.Run("delete of a value that is no longer held", func(t *testing.T) {
		// UnlockUser deletes the value it read. When an administrator
		// replaced the lock after the read, the server refuses the delete
		// and the new lock stays.
		dn := "uid=asmith," + tc.UsersOU
		setLockedTime(t, tc, dn, "000001010000Z")
		conn, err := ldap.DialURL(tc.Config.Server)
		require.NoError(t, err)
		defer func() { _ = conn.Close() }()
		require.NoError(t, conn.Bind(helpdeskDN(tc), helpdeskPassword))

		mod := ldap.NewModifyRequest(dn, nil)
		mod.Delete("pwdAccountLockedTime", []string{"20261218101500Z"})
		err = conn.Modify(mod)
		require.True(t, ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchAttribute), "got %v", err)
		locked, _ := lockAttributes(t, tc, dn)
		assert.Equal(t, "000001010000Z", locked)

		require.NoError(t, client.UnlockUserIncludingAdministrativeLockContext(ctx, dn))
	})
}

// TestIntegrationAccountLockState_OpenLDAP covers the lock states that need
// an administrator's write or a restricted reader.
func TestIntegrationAccountLockState_OpenLDAP(t *testing.T) {
	tc := SetupTestContainer(t)
	defer tc.Close(t)

	policyDN := lockoutFixture(t, tc, time.Hour)
	client := helpdeskClient(t, tc, policyDN)
	data := tc.GetTestData()
	ctx := t.Context()

	t.Run("expired lock", func(t *testing.T) {
		dn := "uid=bwilson," + tc.UsersOU
		lockedAt := time.Now().UTC().Add(-2 * time.Hour).Truncate(time.Second)
		setLockedTime(t, tc, dn, lockedAt.Format("20060102150405Z"))

		state, err := client.AccountLockStateFor(ctx, dn)
		require.NoError(t, err)
		assert.Equal(t, AccountLockState{Status: AccountNotLocked, LockedAt: lockedAt, Until: lockedAt.Add(time.Hour)}, state)
		require.NoError(t, bindAs(t, tc, dn, "password789"), "the server agrees: the lock has ended")
	})

	t.Run("no policy resolvable", func(t *testing.T) {
		lockAccount(t, tc, data.ValidUserDN, data.ValidUserPassword)
		noPolicy := helpdeskClient(t, tc, "")

		state, err := noPolicy.AccountLockStateFor(ctx, data.ValidUserDN)
		require.NoError(t, err)
		assert.Equal(t, AccountLockUnknown, state.Status)
		assert.Equal(t, AccountLockNoPolicy, state.Reason)
		assert.WithinDuration(t, time.Now(), state.LockedAt, time.Minute)
	})

	t.Run("lock attributes hidden from the reader", func(t *testing.T) {
		auditorDN := "cn=auditor," + tc.BaseDN
		admin := adminConn(t, tc)
		defer func() { _ = admin.Close() }()
		add := ldap.NewAddRequest(auditorDN, nil)
		add.Attribute("objectClass", []string{"simpleSecurityObject", "organizationalRole"})
		add.Attribute("cn", []string{"auditor"})
		add.Attribute("userPassword", []string{"auditor123"})
		require.NoError(t, admin.Add(add))

		cfg := configConn(t, tc)
		defer func() { _ = cfg.Close() }()
		mod := ldap.NewModifyRequest("olcDatabase={1}mdb,cn=config", nil)
		mod.Add("olcAccess", []string{
			fmt.Sprintf(`{0}to attrs=pwdAccountLockedTime,pwdAccountTmpLockoutEnd by dn="%s" none by * break`, auditorDN),
			fmt.Sprintf(`{1}to * by dn="%s" read by * break`, auditorDN),
		})
		require.NoError(t, cfg.Modify(mod))

		auditor, err := New(tc.Config, auditorDN, "auditor123")
		require.NoError(t, err)
		auditor.config.PasswordPolicyDN = policyDN

		for _, dn := range []string{data.ValidUserDN, "uid=abrown," + tc.UsersOU} {
			state, err := auditor.AccountLockStateFor(ctx, dn)
			require.NoError(t, err, dn)
			assert.Equal(t, AccountLockState{Status: AccountLockUnknown, Reason: AccountLockAttributeNotReadable}, state,
				"%s: a reader who cannot see the lock must not be told there is none", dn)
		}
	})

	t.Run("missing entry", func(t *testing.T) {
		_, err := client.AccountLockStateFor(ctx, "uid=nobody,"+tc.UsersOU)
		require.ErrorIs(t, err, ErrUserNotFound)
	})
}
