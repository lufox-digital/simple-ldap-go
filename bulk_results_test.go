package ldap

import (
	"context"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func bulkModifications(n int) []UserModification {
	out := make([]UserModification, n)
	for i := range out {
		out[i] = UserModification{DN: stalledUserDN, Attributes: map[string][]string{"mail": {"jdoe@example.com"}}}
	}
	return out
}

// A bulk call that the worker pool's own timeout ends reports the items
// without a result, although the caller's context is still live.
func TestBulkOperations_PoolTimeoutIsAnError(t *testing.T) {
	t.Parallel()

	client := newStallingServer(t).client(t, false, nil)
	config := &WorkerPoolConfig{WorkerCount: 1, BufferSize: 100, Timeout: 200 * time.Millisecond}
	results, err := client.BulkModifyUsersContext(context.Background(), bulkModifications(10), config)
	assert.Less(t, len(results), 10)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	assert.ErrorIs(t, err, ErrContextDeadlineExceeded)
}

// With FailFast the first failure stops the pool; the items after it have no
// result, and no context is to blame.
func TestBulkOperations_FailFastIsAnError(t *testing.T) {
	t.Parallel()

	server := newStallingServer(t)
	server.onModify(func(fakeModify) int64 { return ldap.LDAPResultUnwillingToPerform })
	config := &WorkerPoolConfig{WorkerCount: 1, BufferSize: 100, Timeout: time.Minute, FailFast: true}
	results, err := server.client(t, false, nil).BulkModifyUsersContext(context.Background(), bulkModifications(50), config)
	assert.Less(t, len(results), 50)
	require.Error(t, err)
	assert.False(t, IsContextError(err), "got %v", err)
}

// More items than the buffers of the worker pool hold all get a result.
func TestBulkOperations_MoreItemsThanBuffers(t *testing.T) {
	t.Parallel()

	server := newStallingServer(t)
	server.onModify(func(fakeModify) int64 { return ldap.LDAPResultSuccess })
	config := &WorkerPoolConfig{WorkerCount: 2, BufferSize: 1, Timeout: 5 * time.Second}
	results, err := server.client(t, false, nil).BulkModifyUsersContext(context.Background(), bulkModifications(20), config)
	require.NoError(t, err)
	assert.Len(t, results, 20)
}
