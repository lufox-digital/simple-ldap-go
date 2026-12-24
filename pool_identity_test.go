package ldap

import (
	"context"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const poolUserA, poolUserB = "CN=alice,DC=example,DC=com", "CN=bob,DC=example,DC=com"

// newIdentityServer starts a server that answers a search with an entry whose
// cn is the DN the connection is bound as.
func newIdentityServer(t *testing.T) *fakeLDAPServer {
	t.Helper()
	return newFakeLDAPServer(t, func(req fakeSearch) fakeResult {
		return fakeResult{entries: []fakeEntry{{dn: req.base, attrs: []fakeAttr{{name: "cn", values: []string{req.boundAs}}}}}}
	})
}

// boundAs asks the server which DN conn is bound as.
func boundAs(t *testing.T, conn *ldap.Conn) string {
	t.Helper()
	res, err := conn.Search(ldap.NewSearchRequest("DC=example,DC=com", ldap.ScopeBaseObject, ldap.NeverDerefAliases,
		0, 0, false, "(objectClass=*)", []string{"cn"}, nil))
	require.NoError(t, err)
	require.Len(t, res.Entries, 1)
	return res.Entries[0].GetAttributeValue("cn")
}

// lendAndReturn takes a connection of dn out of pool and gives it back.
func lendAndReturn(t *testing.T, pool *ConnectionPool, dn string) *ldap.Conn {
	t.Helper()
	conn, err := pool.GetWithCredentials(context.Background(), dn, "pw")
	require.NoError(t, err)
	require.Equal(t, dn, boundAs(t, conn))
	require.NoError(t, pool.Put(conn))
	return conn
}

// Get hands out connections with the credentials of the pool only.
func TestPoolIdentity_GetIgnoresConnectionsOfOthers(t *testing.T) {
	t.Parallel()

	pool := growingPool(t, newIdentityServer(t), 0, 3, 5*time.Second)
	lendAndReturn(t, pool, poolUserA)

	conn, err := pool.Get(context.Background())
	require.NoError(t, err)
	assert.Equal(t, setupUser, boundAs(t, conn))
	require.NoError(t, pool.Put(conn))
	assert.Equal(t, poolCounts{tracked: 2, waiting: 2, total: 2, idle: 2}, countPool(pool), "below the maximum both stay")

	again, err := pool.Get(context.Background())
	require.NoError(t, err)
	assert.Same(t, conn, again, "the idle connection of the pool is behind that of alice")
	other, err := pool.GetWithCredentials(context.Background(), poolUserA, "pw")
	require.NoError(t, err)
	assert.Equal(t, poolUserA, boundAs(t, other))
	assert.Equal(t, int64(2), pool.Stats().PoolMisses)
	assert.Equal(t, int64(2), pool.Stats().PoolHits)
}

// At the maximum one idle connection of another identity makes room at once.
func TestPoolIdentity_FullPoolReplacesOneConnection(t *testing.T) {
	t.Parallel()

	for name, tt := range map[string]struct {
		get  func(*ConnectionPool) (*ldap.Conn, error)
		want string
	}{
		"Get": {func(p *ConnectionPool) (*ldap.Conn, error) { return p.Get(context.Background()) }, setupUser},
		"GetWithCredentials": {func(p *ConnectionPool) (*ldap.Conn, error) {
			return p.GetWithCredentials(context.Background(), "CN=carol,DC=example,DC=com", "pw")
		}, "CN=carol,DC=example,DC=com"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			server := newIdentityServer(t)
			pool := growingPool(t, server, 0, 2, 10*time.Second)
			lendAndReturn(t, pool, poolUserA)
			lendAndReturn(t, pool, poolUserB)

			start := time.Now()
			conn, err := tt.get(pool)
			require.NoError(t, err)
			assert.Less(t, time.Since(start), 5*time.Second)
			assert.Equal(t, tt.want, boundAs(t, conn))
			assert.Equal(t, poolCounts{tracked: 2, checkedOut: 1, waiting: 1, total: 2, active: 1, idle: 1}, countPool(pool))
			assert.Equal(t, 3, server.dials())
			assert.Equal(t, int64(1), pool.Stats().ConnectionsClosed)
		})
	}
}

// A Get that waits at the maximum does not take over the connection another
// user gives back either.
func TestPoolIdentity_WaitingGetReplacesAReturnedConnection(t *testing.T) {
	t.Parallel()

	pool := growingPool(t, newIdentityServer(t), 0, 1, 10*time.Second)
	held, err := pool.GetWithCredentials(context.Background(), poolUserA, "pw")
	require.NoError(t, err)

	got := make(chan *ldap.Conn, 1)
	go func() {
		conn, err := pool.Get(context.Background())
		assert.NoError(t, err)
		got <- conn
	}()
	waitBlockedIn(t, "(*ConnectionPool).waitForIdle")
	require.NoError(t, pool.Put(held))
	conn := <-got
	require.NotNil(t, conn)
	assert.Equal(t, setupUser, boundAs(t, conn))
	assert.Equal(t, poolCounts{tracked: 1, checkedOut: 1, total: 1, active: 1}, countPool(pool))
}

// Without a DN or a password there is no identity to bind as: the call fails
// before it takes or opens a connection, with the error of the password checks.
func TestPoolIdentity_RefusesEmptyCredentials(t *testing.T) {
	t.Parallel()

	server := newIdentityServer(t)
	pool := growingPool(t, server, 1, 2, time.Second)
	want := countPool(pool)
	for name, credentials := range map[string][2]string{
		"no DN": {"", "pw"}, "no password": {poolUserA, ""}, "neither": {"", ""},
	} {
		_, checkErr := NewSecureCredentialSimple(credentials[0], credentials[1])
		require.Error(t, checkErr, name)

		conn, err := pool.GetWithCredentials(context.Background(), credentials[0], credentials[1])
		assert.Nil(t, conn, name)
		require.EqualError(t, err, checkErr.Error(), name)
	}
	assert.Equal(t, 1, server.dials())
	assert.Equal(t, want, countPool(pool))
	assert.Zero(t, pool.Stats().PoolHits)
}
