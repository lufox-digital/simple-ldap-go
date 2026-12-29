package ldap

import (
	"sync/atomic"
	"testing"

	"github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A directory counts refused logins and can lock the account.
func TestNew_SendsARefusedLoginOnce(t *testing.T) {
	t.Parallel()

	create := map[string]func(Config, *LDAP) (*LDAP, error){
		"New": func(config Config, _ *LDAP) (*LDAP, error) { return New(config, stalledUserDN, wrongPassword) },
		"New with user credentials": func(config Config, _ *LDAP) (*LDAP, error) {
			return New(config, stalledUserDN, wrongPassword, WithUserCredentials())
		},
		"WithCredentials": func(_ Config, client *LDAP) (*LDAP, error) {
			return client.WithCredentials(stalledUserDN, wrongPassword)
		},
	}

	for poolName, pool := range map[string]*PoolConfig{
		"direct": nil, "empty pool": {MaxConnections: 2}, "pooled": {MaxConnections: 4, MinConnections: 2},
	} {
		for name, call := range create {
			t.Run(poolName+"/"+name, func(t *testing.T) {
				t.Parallel()
				server := newFakeLDAPServer(t, answerUserAndGroup)
				var refused atomic.Int32
				server.onBind(func(_, password string) int64 {
					if password == wrongPassword {
						refused.Add(1)
						return ldap.LDAPResultInvalidCredentials
					}
					return ldap.LDAPResultSuccess
				})
				config := rejectingConfig(server, pool)
				client, err := New(config, setupUser, setupPassword)
				require.NoError(t, err)
				defer func() { _ = client.Close() }()

				_, err = call(config, client)
				if name == "New" {
					assertClientBindRejected(t, err)
				} else {
					assert.True(t, IsAuthenticationError(err), "got %v", err)
				}
				assert.EqualValues(t, 1, refused.Load())
			})
		}
	}
}

// Any other failure of the pool leaves a client with direct connections.
func TestNew_WorksWithoutThePool(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		answers   []int64 // to the first logins, before the directory accepts all
		skipCheck bool
		logins    int
	}{
		"busy for the first login": {answers: []int64{ldap.LDAPResultBusy}, logins: 2},
		"limit of one connection for each account": {
			answers: []int64{ldap.LDAPResultSuccess, ldap.LDAPResultUnwillingToPerform}, logins: 3,
		},
		"refused login without a check in New": {
			answers: []int64{ldap.LDAPResultInvalidCredentials}, skipCheck: true, logins: 1,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			server := newFakeLDAPServer(t, answerUserAndGroup)
			var logins atomic.Int32
			server.onBind(func(_, _ string) int64 {
				if n := int(logins.Add(1)); n <= len(tc.answers) {
					return tc.answers[n-1]
				}
				return ldap.LDAPResultSuccess
			})
			config := rejectingConfig(server, &PoolConfig{MaxConnections: 4, MinConnections: 2})
			config.SkipConnectionCheck = tc.skipCheck

			client, err := New(config, setupUser, setupPassword)
			require.NoError(t, err)
			defer func() { _ = client.Close() }()
			assert.EqualValues(t, tc.logins, logins.Load())

			_, err = client.FindUserByDN(stalledUserDN)
			assert.NoError(t, err)
		})
	}
}
