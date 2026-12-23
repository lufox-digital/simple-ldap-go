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

// TestIntegrationPasswordExpiry_PolicyVisibility checks against slapd that
// only a pwdMaxAge the policy does not hold gives PasswordNeverExpires, and
// that every way an access rule hides the policy gives PasswordExpiryUnknown.
func TestIntegrationPasswordExpiry_PolicyVisibility(t *testing.T) {
	tc := SetupTestContainer(t)
	defer tc.Close(t)

	_, policyDN, data := ppolicyFixture(t, tc, ppolicyMaxAge)
	noMaxAge := addPolicy(t, tc, "nomaxage", nil)
	unreadable := PasswordExpiry{Status: PasswordExpiryUnknown, Reason: PasswordExpiryPolicyNotReadable}

	// newReader returns a client whose account may read the tree, except for
	// what the rules in front of that right take away.
	readers := 0
	newReader := func(t *testing.T, rule string) *LDAP {
		t.Helper()
		readers++
		cn := "expiryreader" + strconv.Itoa(readers)
		readerDN := addLockReader(t, tc, cn)
		rules := []string{fmt.Sprintf("{0}to * by dn=%q read by * break", readerDN)}
		if rule != "" {
			rules = []string{"{0}" + fmt.Sprintf(rule, readerDN), "{1}" + rules[0][3:]}
		}
		addACL(t, tc, "olcDatabase={1}mdb,cn=config", rules...)
		reader, err := New(tc.Config, readerDN, cn+"123")
		require.NoError(t, err)
		return reader
	}
	expiry := func(t *testing.T, reader *LDAP, policyDN string) PasswordExpiry {
		t.Helper()
		reader.config.PasswordPolicyDN = policyDN
		user, err := reader.FindUserByDNContext(t.Context(), data.ValidUserDN)
		require.NoError(t, err)
		require.NotZero(t, user.PwdChangedAt, "the reader sees pwdChangedTime")
		got, err := reader.PasswordExpiryFor(t.Context(), user)
		require.NoError(t, err)
		return got
	}

	t.Run("readable", func(t *testing.T) {
		reader := newReader(t, "")
		assert.Equal(t, PasswordExpires, expiry(t, reader, policyDN).Status)
		assert.Equal(t, PasswordExpiry{Status: PasswordNeverExpires}, expiry(t, reader, noMaxAge), "the policy holds no pwdMaxAge")
	})

	t.Run("pwdMaxAge hidden", func(t *testing.T) {
		reader := newReader(t, "to attrs=pwdMaxAge by dn=%q none by * break")
		assert.Equal(t, unreadable, expiry(t, reader, policyDN))
		assert.Equal(t, unreadable, expiry(t, reader, noMaxAge), "the reader cannot tell that pwdMaxAge is absent")

		due, err := reader.UsersWithExpiringPasswords(t.Context(), ppolicyMaxAge+24*time.Hour)
		var unresolved *UnresolvedExpiryError
		require.True(t, errors.As(err, &unresolved), "got %v", err)
		require.ErrorIs(t, err, ErrPasswordPolicyNotReadable)
		assert.Empty(t, due)
		require.Len(t, unresolved.Users, 1, "only the changed password has a pwdChangedTime")
		assert.Equal(t, data.ValidUserDN, unresolved.Users[0].User.DN())
	})

	for _, level := range []string{"none", "disclose", "search"} {
		t.Run("policy entry, "+level, func(t *testing.T) {
			reader := newReader(t, "to dn.base=\""+policyDN+"\" by dn=%q "+level+" by * break")
			assert.Equal(t, unreadable, expiry(t, reader, policyDN))
		})
	}
}

// TestIntegrationPasswordExpiry_MaxAgeOutsideInt: slapd stores a pwdMaxAge
// beyond a C int and then applies no policy, so a password that is too old
// under an equally old policy with a small pwdMaxAge is accepted.
func TestIntegrationPasswordExpiry_MaxAgeOutsideInt(t *testing.T) {
	tc := SetupTestContainer(t)
	defer tc.Close(t)

	client, policyDN, data := ppolicyFixture(t, tc, time.Second)
	time.Sleep(2500 * time.Millisecond) // the overlay counts whole seconds
	err := bindAs(t, tc, data.ValidUserDN, "FreshPassword123!")
	require.True(t, ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials), "control: the password has expired, got %v", err)

	admin := adminConn(t, tc)
	defer func() { _ = admin.Close() }()
	mod := ldap.NewModifyRequest(policyDN, nil)
	mod.Replace("pwdMaxAge", []string{"2147483648"})
	require.NoError(t, admin.Modify(mod), "slapd stores the value")
	require.NoError(t, bindAs(t, tc, data.ValidUserDN, "FreshPassword123!"), "slapd applies no policy")

	user, err := client.FindUserByDNContext(t.Context(), data.ValidUserDN)
	require.NoError(t, err)
	got, err := client.PasswordExpiryFor(t.Context(), user)
	require.NoError(t, err)
	assert.Equal(t, PasswordExpiry{Status: PasswordNeverExpires}, got)
}

// TestIntegrationPasswordExpiry_MissingNamedPolicy: slapd applies no policy
// to an account whose pwdPolicySubentry names a deleted entry, also when a
// default policy exists, and accepts a password that is too old under both.
func TestIntegrationPasswordExpiry_MissingNamedPolicy(t *testing.T) {
	tc := SetupTestContainer(t)
	defer tc.Close(t)

	client, _, data := ppolicyFixture(t, tc, time.Second)
	gone := addPolicy(t, tc, "gone", map[string]string{"pwdMaxAge": "1"})
	assignPolicy(t, tc, data.ValidUserDN, gone)
	time.Sleep(2500 * time.Millisecond) // the overlay counts whole seconds
	err := bindAs(t, tc, data.ValidUserDN, "FreshPassword123!")
	require.True(t, ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials), "control: the password has expired, got %v", err)

	admin := adminConn(t, tc)
	defer func() { _ = admin.Close() }()
	require.NoError(t, admin.Del(ldap.NewDelRequest(gone, nil)), "delete the policy")
	require.NoError(t, bindAs(t, tc, data.ValidUserDN, "FreshPassword123!"), "slapd applies no policy")

	user, err := client.FindUserByDNContext(t.Context(), data.ValidUserDN)
	require.NoError(t, err)
	got, err := client.PasswordExpiryFor(t.Context(), user)
	require.NoError(t, err)
	assert.Equal(t, PasswordExpiry{Status: PasswordNeverExpires}, got)

	due, err := client.UsersWithExpiringPasswords(t.Context(), time.Hour)
	require.NoError(t, err, "one missing policy does not end the scan")
	assert.Empty(t, due)
}

// TestIntegrationPasswordExpiry_HiddenPolicyName: a policy named by the entry
// refuses the bind while the default policy lets passwords live forever. An
// account that may not see the name must not report the default policy's
// answer.
func TestIntegrationPasswordExpiry_HiddenPolicyName(t *testing.T) {
	tc := SetupTestContainer(t)
	defer tc.Close(t)

	_, defaultPolicy, data := ppolicyFixture(t, tc, 0)
	otherDN := "uid=asmith," + tc.UsersOU
	changePasswordAsUser(t, tc, otherDN, "password456", "FreshPassword123!")
	assignPolicy(t, tc, data.ValidUserDN, addPolicy(t, tc, "strict", map[string]string{"pwdMaxAge": "1"}))
	time.Sleep(2500 * time.Millisecond) // the overlay counts whole seconds
	err := bindAs(t, tc, data.ValidUserDN, "FreshPassword123!")
	require.True(t, ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials), "slapd refuses the bind, got %v", err)
	require.NoError(t, bindAs(t, tc, otherDN, "FreshPassword123!"), "the default policy applies to the other user")

	hidden := PasswordExpiry{Status: PasswordExpiryUnknown, Reason: PasswordExpiryPolicySubentryNotReadable}
	for level, want := range map[string]PasswordExpiry{
		"none":   hidden,                         // nothing is provable
		"search": {Status: PasswordNeverExpires}, // the filter proves that the other entry names no policy
	} {
		t.Run(level, func(t *testing.T) {
			cn := "namereader" + level
			readerDN := addLockReader(t, tc, cn)
			addACL(t, tc, "olcDatabase={1}mdb,cn=config",
				fmt.Sprintf("{0}to attrs=pwdPolicySubentry by dn=%q %s by * break", readerDN, level),
				fmt.Sprintf("{1}to * by dn=%q read by * break", readerDN))
			reader, err := New(tc.Config, readerDN, cn+"123")
			require.NoError(t, err)
			reader.config.PasswordPolicyDN = defaultPolicy

			for dn, want := range map[string]PasswordExpiry{data.ValidUserDN: hidden, otherDN: want} {
				user, err := reader.FindUserByDNContext(t.Context(), dn)
				require.NoError(t, err)
				require.Empty(t, user.PasswordPolicyDN, "the name is hidden")
				got, err := reader.PasswordExpiryFor(t.Context(), user)
				require.NoError(t, err)
				assert.Equal(t, want, got, dn)
			}

			due, err := reader.UsersWithExpiringPasswords(t.Context(), time.Hour)
			require.ErrorIs(t, err, ErrPasswordPolicyNotReadable)
			assert.Empty(t, due)
			var unresolved *UnresolvedExpiryError
			require.True(t, errors.As(err, &unresolved))
			assert.Equal(t, data.ValidUserDN, unresolved.Users[0].User.DN())

			// The list for a loop over many users gives the same answers.
			require.NoError(t, reader.withExpirySearch(t.Context(), func(conn *ldap.Conn, search searchFunc) error {
				listed, err := reader.listPolicyNames(t.Context(), conn, search)
				require.NoError(t, err)
				for dn, want := range map[string]bool{data.ValidUserDN: false, otherDN: level == "search"} {
					absent, known := listed[normalizeDNKey(dn)]
					assert.True(t, known, dn)
					assert.Equal(t, want, absent, dn)
				}
				return nil
			}))
		})
	}
}
