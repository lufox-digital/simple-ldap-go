package ldap

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The leak monitor measures how long a connection has been checked out. A
// connection that Get or GetWithCredentials opened for the caller starts at
// zero as well, so the monitor leaves it to the caller.
func TestPool_NewConnectionIsNoLeak(t *testing.T) {
	t.Parallel()

	for name, get := range map[string]func(*ConnectionPool) error{
		"createConnection": func(p *ConnectionPool) error {
			_, err := p.createConnection(context.Background())
			return err
		},
		"GetWithCredentials": func(p *ConnectionPool) error {
			_, err := p.GetWithCredentials(context.Background(), "CN=other,DC=example,DC=com", "secret")
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			pool := newReplacementPool(t)
			require.NoError(t, get(pool))
			assert.Empty(t, pool.detectLeakedConnections(), "a connection in use was taken for a leak")
		})
	}
}
