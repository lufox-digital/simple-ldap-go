//go:build integration

package ldap

import (
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestIntegrationAccountLockState_EscapedCommaDN locks an account whose RDN
// value ends in a comma, so its DN holds ",,", reads its lock state as the
// help desk and unlocks it.
func TestIntegrationAccountLockState_EscapedCommaDN(t *testing.T) {
	tc := SetupTestContainer(t)
	defer tc.Close(t)

	policyDN := lockoutFixture(t, tc, time.Hour)
	client := helpdeskClient(t, tc, policyDN)
	ctx := t.Context()

	dn := `cn=Doe\,,` + tc.UsersOU
	admin := adminConn(t, tc)
	defer func() { _ = admin.Close() }()
	add := ldap.NewAddRequest(dn, nil)
	add.Attribute("objectClass", []string{"inetOrgPerson"})
	add.Attribute("cn", []string{"Doe,"})
	add.Attribute("sn", []string{"Doe"})
	add.Attribute("userPassword", []string{"doe-password"})
	require.NoError(t, admin.Add(add), "add %s", dn)

	state, err := client.AccountLockStateFor(ctx, dn)
	require.NoError(t, err)
	assert.Equal(t, AccountNotLocked, state.Status)

	lockAccount(t, tc, dn, "doe-password")
	state, err = client.AccountLockStateFor(ctx, dn)
	require.NoError(t, err)
	assert.Equal(t, AccountLocked, state.Status)
	assert.Equal(t, AccountLockDuration, state.Kind)

	require.NoError(t, client.UnlockUserContext(ctx, dn))
	require.NoError(t, bindAs(t, tc, dn, "doe-password"))
}
