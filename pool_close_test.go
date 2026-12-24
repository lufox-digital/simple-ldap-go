package ldap

import (
	"context"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Close closes every connection, the lent ones as well.
func TestPool_CloseClosesLentConnections(t *testing.T) {
	t.Parallel()

	pool := growingPool(t, answeringServer(t), 0, 3, 10*time.Second)
	var lent []*ldap.Conn
	for range 3 {
		conn, err := pool.Get(context.Background())
		require.NoError(t, err)
		lent = append(lent, conn)
	}
	require.NoError(t, pool.Close())
	for i, conn := range lent {
		assert.True(t, conn.IsClosing(), "connection %d is still open", i)
	}
	assert.Equal(t, int64(3), pool.Stats().ConnectionsClosed)
}
