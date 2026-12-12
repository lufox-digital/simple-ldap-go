package ldap

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// passwordMaxAge reads the policy entry on a connection from the pool. It has
// to give that connection back: with a pool of one, a second lookup of an
// uncached policy must get the same connection instead of waiting for a slot
// that never comes free.
func TestPasswordMaxAge_ReturnsItsPooledConnection(t *testing.T) {
	t.Parallel()

	server := newFakeLDAPServer(t, func(req fakeSearch) fakeResult {
		return fakeResult{entries: []fakeEntry{{dn: req.base, attrs: []fakeAttr{
			{name: "pwdMaxAge", values: []string{"86400"}},
		}}}}
	})
	client := newFakeClient(t, server, &PoolConfig{MaxConnections: 1, MinConnections: 1})

	for _, policyDN := range []string{
		"cn=default,ou=policies,dc=example,dc=com",
		"cn=strict,ou=policies,dc=example,dc=com", // not cached: needs the pool again
	} {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		maxAge, err := client.passwordMaxAge(ctx, policyDN)
		cancel()
		require.NoError(t, err, policyDN)
		assert.Equal(t, 24*time.Hour, maxAge, policyDN)
	}
}
