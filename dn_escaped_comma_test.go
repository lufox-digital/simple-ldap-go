//go:build !integration

package ldap

import (
	"context"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// escapedCommaDN is a valid DN (RFC 4514, section 2.4) whose first RDN value
// ends in an escaped comma, so the string holds ",,".
const escapedCommaDN = `cn=Doe\,,ou=People,dc=example,dc=org`

// TestValidateDN_KeepsPreviouslyAcceptedInputs pins inputs the checks
// accepted before escaped commas were recognised: they stay accepted, and
// component_count stays the same where the DN holds no escaped comma.
func TestValidateDN_KeepsPreviouslyAcceptedInputs(t *testing.T) {
	t.Parallel()

	tests := []struct {
		dn             string
		validateDN     bool // ValidateDN accepts it
		componentCount int
	}{
		{dn: "CN=test,DC=example,DC=com", validateDN: true, componentCount: 3},
		{dn: "CN=John Doe, OU=Users, DC=example, DC=com", validateDN: true, componentCount: 4},
		{dn: "<GUID=123>;CN=x,DC=y", validateDN: true, componentCount: 2},
		{dn: `cn="a,b",dc=x`, validateDN: true, componentCount: 3},
		{dn: "cn=a+,dc=x", validateDN: true, componentCount: 2},
		{dn: ",cn=a", validateDN: true, componentCount: 2},
		{dn: `cn=a\ ,dc=x`, validateDN: true, componentCount: 2},
		// ValidateDN rejects a trailing comma; Validator.ValidateDN never did.
		{dn: "CN=test,DC=com,", validateDN: false, componentCount: 3},
		{dn: `cn=a\\,`, validateDN: false, componentCount: 2},
		// An escaped comma no longer counts as a separator.
		{dn: `CN=O'Neill\, John,DC=example,DC=com`, validateDN: true, componentCount: 3},
	}
	validator := NewValidator(nil)
	for _, tt := range tests {
		_, err := ValidateDN(tt.dn)
		assert.Equal(t, tt.validateDN, err == nil, "ValidateDN(%q): %v", tt.dn, err)
		result := validator.ValidateDNSyntax(tt.dn)
		require.True(t, result.Valid, "Validator.ValidateDNSyntax(%q): %v", tt.dn, result.Errors)
		assert.Equal(t, tt.componentCount, result.Metadata["component_count"], "component_count of %q", tt.dn)
	}
}

// TestValidateDN_EscapedComma: a comma after an odd number of backslashes is
// part of the value; after an even number it separates RDNs.
func TestValidateDN_EscapedComma(t *testing.T) {
	t.Parallel()

	tests := []struct {
		dn             string
		valid          bool
		componentCount int
	}{
		{dn: escapedCommaDN, valid: true, componentCount: 4},
		{dn: `cn=Doe\,`, valid: true, componentCount: 1},
		{dn: `<GUID=123>;CN=Doe\,,OU=People,DC=example,DC=com`, valid: true, componentCount: 4},
		{dn: `cn=a\\\,,dc=x`, valid: true, componentCount: 2},
		{dn: `cn=a\\,,dc=x`, valid: false},
		{dn: "CN=test,,DC=com", valid: false},
	}
	validator := NewValidator(nil)
	for _, tt := range tests {
		_, err := ValidateDN(tt.dn)
		assert.Equal(t, tt.valid, err == nil, "ValidateDN(%q): %v", tt.dn, err)
		result := validator.ValidateDNSyntax(tt.dn)
		assert.Equal(t, tt.valid, result.Valid, "Validator.ValidateDNSyntax(%q): %v", tt.dn, result.Errors)
		if tt.valid {
			assert.Equal(t, tt.componentCount, result.Metadata["component_count"], "component_count of %q", tt.dn)
		}
	}
}

func TestValidator_ValidateDNSyntax_EscapedCommaComponentCount(t *testing.T) {
	t.Parallel()

	result := NewValidator(nil).ValidateDNSyntax(escapedCommaDN)
	require.True(t, result.Valid, "errors: %v", result.Errors)
	assert.Equal(t, 4, result.Metadata["component_count"])
}

func TestAccountLockStateFor_EscapedCommaDN(t *testing.T) {
	t.Parallel()

	lockedAt := time.Date(2026, 12, 17, 11, 0, 0, 0, time.UTC)
	fileTime := (lockedAt.Unix() + 11644473600) * 10000000
	server := newFakeLDAPServer(t, func(req fakeSearch) fakeResult {
		return fakeResult{entries: []fakeEntry{{dn: req.base, attrs: []fakeAttr{
			{name: "msDS-User-Account-Control-Computed", values: []string{"16"}},
			{name: "lockoutTime", values: []string{fmtInt(fileTime)}},
		}}}}
	})
	client := newFakeClient(t, server, nil)

	got, err := client.AccountLockStateFor(context.Background(), escapedCommaDN)
	require.NoError(t, err)
	assert.Equal(t, AccountLockState{Status: AccountLocked, Kind: AccountLockActiveDirectory, LockedAt: lockedAt}, got)
	require.NotEmpty(t, server.recorded())
	assert.Equal(t, escapedCommaDN, server.recorded()[0].base)
}

func TestUnlockUser_EscapedCommaDN(t *testing.T) {
	t.Parallel()

	const stamp = "20261218101500Z"
	dir := lockDirectory{user: []fakeAttr{{name: "pwdAccountLockedTime", values: []string{stamp}}}}
	server := newFakeLDAPServer(t, func(req fakeSearch) fakeResult {
		if req.base == escapedCommaDN {
			req.base = lockUserDN
		}
		return dir.handle(req)
	})
	server.onModify(func(fakeModify) int64 { return ldap.LDAPResultSuccess })
	client := newFakeOpenLDAPClient(t, server)

	require.NoError(t, client.UnlockUser(escapedCommaDN))
	assert.Equal(t, []fakeModify{{dn: escapedCommaDN, changes: []fakeChange{
		{operation: ldap.DeleteAttribute, attribute: "pwdAccountLockedTime", values: []string{stamp}},
	}}}, server.recordedModifies())
}
