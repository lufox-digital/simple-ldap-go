package ldap

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const wrongPassword = "Wr0ngPassw0rd!"

// passwordChecks are the calls that verify the password of an account.
func passwordChecks() map[string]func(l *LDAP, uid, dn, password string) error {
	return map[string]func(l *LDAP, uid, dn, password string) error{
		"CheckPasswordForSAMAccountName": func(l *LDAP, uid, _, password string) error {
			_, err := l.CheckPasswordForSAMAccountName(uid, password)
			return err
		},
		"CheckPasswordForSAMAccountNameContext": func(l *LDAP, uid, _, password string) error {
			_, err := l.CheckPasswordForSAMAccountNameContext(context.Background(), uid, password)
			return err
		},
		"CheckPasswordForDN": func(l *LDAP, _, dn, password string) error {
			_, err := l.CheckPasswordForDN(dn, password)
			return err
		},
		"CheckPasswordForDNContext": func(l *LDAP, _, dn, password string) error {
			_, err := l.CheckPasswordForDNContext(context.Background(), dn, password)
			return err
		},
		"ChangePasswordForSAMAccountName": func(l *LDAP, uid, _, password string) error {
			return l.ChangePasswordForSAMAccountName(uid, password, "N3wPassw0rd!")
		},
		"WithCredentials": func(l *LDAP, _, dn, password string) error {
			_, err := l.WithCredentials(dn, password)
			return err
		},
	}
}

// A bind that the directory refuses because of the account is an authentication
// error in every password check, and one that it cannot answer is not. The code
// of the directory stays in the chain.
func TestIsAuthenticationError_RefusedAccount(t *testing.T) {
	t.Parallel()

	checks := passwordChecks()
	checks["New with WithUserCredentials"] = func(l *LDAP, _, dn, password string) error {
		_, err := New(*l.config, dn, password, WithUserCredentials())
		return err
	}
	for code, want := range map[uint16]bool{
		ldap.LDAPResultInappropriateAuthentication: true, ldap.LDAPResultInvalidCredentials: true,
		ldap.LDAPResultUnwillingToPerform: true, ldap.LDAPResultConstraintViolation: true,
		ldap.LDAPResultBusy: false, ldap.LDAPResultUnavailable: false, ldap.LDAPResultOther: false,
	} {
		server := newFakeLDAPServer(t, answerUserAndGroup)
		server.onBind(func(_, password string) int64 {
			if password == wrongPassword {
				return int64(code)
			}
			return ldap.LDAPResultSuccess
		})
		for poolName, pool := range map[string]*PoolConfig{"direct": nil, "pooled": {MaxConnections: 2, MinConnections: 1}} {
			client, err := New(Config{Server: server.url(), BaseDN: "DC=example,DC=com", Pool: pool}, setupUser, setupPassword)
			require.NoError(t, err)
			t.Cleanup(func() { _ = client.Close() })
			for name, check := range checks {
				t.Run(fmt.Sprintf("%d/%s/%s", code, poolName, name), func(t *testing.T) {
					err := check(client, "jdoe", stalledUserDN, wrongPassword)
					require.Error(t, err)
					assert.Equal(t, want, IsAuthenticationError(err), "got %v", err)
					assert.True(t, ldap.IsErrorWithCode(err, code), "got %v", err)
				})
			}
		}
	}

	refused := &ldap.Error{ResultCode: ldap.LDAPResultUnwillingToPerform, Err: errors.New("no bind")}
	assert.False(t, IsAuthenticationError(refused), "a refused write is no authentication error")
}

func TestIsAuthenticationError_WrongPassword(t *testing.T) {
	t.Parallel()

	server := newFakeLDAPServer(t, answerUserAndGroup)
	server.onBind(func(_, password string) int64 {
		if password == wrongPassword {
			return ldap.LDAPResultInvalidCredentials
		}
		return ldap.LDAPResultSuccess
	})
	for poolName, pool := range map[string]*PoolConfig{"direct": nil, "pooled": {MaxConnections: 2, MinConnections: 2}} {
		for name, check := range passwordChecks() {
			t.Run(poolName+"/"+name, func(t *testing.T) {
				t.Parallel()
				client, err := New(Config{Server: server.url(), BaseDN: "DC=example,DC=com", Pool: pool}, setupUser, setupPassword)
				require.NoError(t, err)
				defer func() { _ = client.Close() }()

				err = check(client, "jdoe", stalledUserDN, wrongPassword)
				require.Error(t, err)
				assert.True(t, IsAuthenticationError(err), "got %v", err)
				assert.Equal(t, ldap.LDAPResultInvalidCredentials, GetLDAPResultCode(err))
			})
		}
	}
}

// The predicates and GetLDAPResultCode read the code of a go-ldap error inside
// the chain. A code set with WithCode comes first.
func TestGetLDAPResultCode_WrappedGoLDAPError(t *testing.T) {
	t.Parallel()

	refused := ldap.NewError(ldap.LDAPResultInvalidCredentials, errors.New("refused"))
	for name, err := range map[string]error{
		"alone":          refused,
		"in fmt.Errorf":  fmt.Errorf("bind: %w", refused),
		"in LDAPError":   NewLDAPError("Bind", "ldaps://dc.example.com", refused),
		"in both":        fmt.Errorf("check: %w", NewLDAPError("Bind", "ldaps://dc.example.com", refused)),
		"code set first": NewLDAPError("Bind", "ldaps://dc.example.com", errors.New("x")).WithCode(ldap.LDAPResultInvalidCredentials),
	} {
		assert.Equal(t, ldap.LDAPResultInvalidCredentials, GetLDAPResultCode(err), name)
		assert.True(t, IsAuthenticationError(err), name)
		assert.False(t, IsNotFoundError(err), name)
	}

	busy := NewLDAPError("Bind", "ldaps://dc.example.com", refused).WithCode(ldap.LDAPResultBusy)
	assert.Equal(t, ldap.LDAPResultBusy, GetLDAPResultCode(busy))
	assert.False(t, IsAuthenticationError(busy))

	missing := fmt.Errorf("read: %w", ldap.NewError(ldap.LDAPResultNoSuchObject, errors.New("none")))
	assert.True(t, IsNotFoundError(missing))
	assert.True(t, IsNoSuchObjectError(missing))
	assert.False(t, IsAuthenticationError(missing))
	assert.False(t, IsAuthenticationError(ldap.NewError(ldap.ErrorNetwork, errors.New("connection reset"))))
	assert.False(t, IsAuthenticationError(nil))
}
