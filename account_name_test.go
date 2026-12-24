package ldap

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A refused account name matches ErrInvalidAccountName, keeps its message, and
// is found before the directory is asked.
func TestInvalidAccountName(t *testing.T) {
	t.Parallel()

	name := " jdoe"
	calls := map[string]func(*LDAP) error{
		"CheckPasswordForSAMAccountName":  func(l *LDAP) error { _, err := l.CheckPasswordForSAMAccountName(name, "pw"); return err },
		"ChangePasswordForSAMAccountName": func(l *LDAP) error { return l.ChangePasswordForSAMAccountName(name, "old", "new") },
		"ResetPasswordForSAMAccountName":  func(l *LDAP) error { return l.ResetPasswordForSAMAccountName(name, "new") },
		"FindUserBySAMAccountName":        func(l *LDAP) error { _, err := l.FindUserBySAMAccountName(name); return err },
		"UnlockUserForSAMAccountName":     func(l *LDAP) error { return l.UnlockUserForSAMAccountName(name) },
		"CreateUser": func(l *LDAP) error {
			_, err := l.CreateUser(FullUser{CN: "jdoe", SAMAccountName: &name}, "pw")
			return err
		},
	}
	for directory, want := range map[string]string{
		"OpenLDAP":         "invalid uid: uid cannot start or end with whitespace",
		"Active Directory": "invalid sAMAccountName: sAMAccountName contains invalid character:  ",
	} {
		server := answeringServer(t)
		client, err := New(Config{
			Server: server.url(), BaseDN: "DC=example,DC=com",
			IsActiveDirectory: directory == "Active Directory", SkipConnectionCheck: true,
		}, setupUser, setupPassword)
		require.NoError(t, err)
		t.Cleanup(func() { _ = client.Close() })

		for function, call := range calls {
			t.Run(directory+"/"+function, func(t *testing.T) {
				assertInvalidAccountName(t, call(client), want)
			})
		}
		t.Run(directory+"/FindComputerBySAMAccountName", func(t *testing.T) {
			_, err := client.FindComputerBySAMAccountName(name)
			assertInvalidAccountName(t, err, "invalid sAMAccountName: sAMAccountName contains invalid character:  ")
		})
		assert.Zero(t, server.dials(), "the directory was asked")
	}
}

func assertInvalidAccountName(t *testing.T, err error, message string) {
	t.Helper()
	require.ErrorIs(t, err, ErrInvalidAccountName)
	assert.EqualError(t, err, message)
	assert.True(t, IsValidationError(err))
	assert.False(t, IsAuthenticationError(err))
	assert.False(t, IsNotFoundError(err))
}

func TestInvalidAccountName_Validators(t *testing.T) {
	t.Parallel()

	assertInvalidAccountName(t, ValidateUID(""), "uid cannot be empty")
	assertInvalidAccountName(t, ValidateSAMAccountName("1abc"), "sAMAccountName cannot start with a number")
	require.NoError(t, ValidateUID("jdoe"))
	require.NoError(t, ValidateSAMAccountName("jdoe"))

	_, err := NewUserBuilder().WithSAMAccountName("").Build()
	assertInvalidAccountName(t, err, "user builder validation failed: [invalid SAMAccountName: uid cannot be empty]")
	_, err = NewGroupBuilder().WithSAMAccountName("").Build()
	assertInvalidAccountName(t, err, "group builder validation failed: [invalid SAMAccountName: uid cannot be empty]")
	_, err = NewComputerBuilder().WithSAMAccountName("").Build()
	assertInvalidAccountName(t, err, "computer builder validation failed: [invalid SAMAccountName: uid cannot be empty]")
}
