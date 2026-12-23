//go:build integration

package ldap

import (
	"errors"
	"fmt"
	"strconv"
	"testing"
	"time"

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
