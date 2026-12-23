package ldap

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func assertUserBindRefused(t *testing.T, err error) {
	t.Helper()
	require.Error(t, err)
	assert.True(t, IsAuthenticationError(err), "got %v", err)
	assert.NotErrorIs(t, err, ErrClientBindRejected)
}

// The pools hold one connection, or none, after New.
var userCredentialPools = map[string]*PoolConfig{
	"direct":     nil,
	"pooled":     {MaxConnections: 2, MinConnections: 1, GetTimeout: time.Second},
	"empty pool": {MaxConnections: 2, GetTimeout: time.Second},
}

func TestWithUserCredentials_New(t *testing.T) {
	t.Parallel()

	server, _ := newRejectingServer(t)
	for name, pool := range userCredentialPools {
		t.Run(name, func(t *testing.T) {
			_, err := New(rejectingConfig(server, pool), stalledUserDN, wrongPassword, WithUserCredentials())
			assertUserBindRefused(t, err)
		})
	}
}

// The directory refuses the user after New, for example because an
// administrator changed the password.
func TestWithUserCredentials_LaterConnection(t *testing.T) {
	t.Parallel()

	for name, pool := range userCredentialPools {
		t.Run(name, func(t *testing.T) {
			server, rejectClient := newRejectingServer(t)
			client, err := New(rejectingConfig(server, pool), setupUser, setupPassword, WithUserCredentials())
			require.NoError(t, err)
			defer func() { _ = client.Close() }()
			if pool != nil {
				_, err := client.GetConnection() // New left one idle connection
				require.NoError(t, err)
			}
			rejectClient.Store(true)

			_, err = client.GetConnection()
			assertUserBindRefused(t, err)
			_, err = client.FindUserByDN(stalledUserDN)
			assertUserBindRefused(t, err)
		})
	}
}
