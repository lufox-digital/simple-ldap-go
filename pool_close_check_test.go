package ldap

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A server that answers no more holds a health check until its timeout of five
// seconds. Close ends the check instead of waiting for it.
func TestPool_CloseEndsHealthCheck(t *testing.T) {
	t.Parallel()

	server, arm, checked, _ := newStalledCheckServer(t)
	pool, err := NewConnectionPool(&PoolConfig{
		MaxConnections: 1, MinConnections: 1, GetTimeout: time.Second,
		HealthCheckInterval: 50 * time.Millisecond, MaxIdleTime: time.Hour,
	}, Config{Server: server.url(), BaseDN: "DC=example,DC=com"}, setupUser, setupPassword, nil)
	require.NoError(t, err)
	arm()
	select {
	case <-checked:
	case <-time.After(5 * time.Second):
		t.Fatal("no health check reached the server")
	}

	start := time.Now()
	require.NoError(t, pool.Close())
	assert.Less(t, time.Since(start), 3*time.Second, "Close waited for the health check")
}
