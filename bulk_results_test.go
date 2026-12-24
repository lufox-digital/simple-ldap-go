package ldap

import (
	"context"
	"log/slog"
	"sync"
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
	if len(results) == 10 { // the worker may still take every item after the timeout
		require.NoError(t, err)
		for _, result := range results {
			assert.ErrorIs(t, result.Error, context.DeadlineExceeded)
		}
		return
	}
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
	if len(results) == 50 { // the worker may still take every item after the stop
		require.NoError(t, err)
		for _, result := range results {
			assert.Error(t, result.Error)
		}
		return
	}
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

// The result of an item that was processed is delivered, also when the pool
// has stopped and its result buffer is full.
func TestWorkerPool_DeliversAResultAfterTheStop(t *testing.T) {
	t.Parallel()

	for name, buffer := range map[string]int{"no buffer": 0, "full buffer": 1} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			pool := NewWorkerPool[int](&LDAP{config: &Config{}, logger: slog.Default()},
				&WorkerPoolConfig{WorkerCount: buffer + 1, BufferSize: buffer, Timeout: time.Minute})
			var started sync.WaitGroup
			started.Add(buffer + 1)
			for i := range buffer + 1 {
				require.NoError(t, pool.Submit(WorkItem[int]{ID: "write", Data: i, Fn: func(ctx context.Context, _ *LDAP, _ int) error {
					started.Done()
					<-ctx.Done() // the server applied the write all the same
					return nil
				}}))
			}
			started.Wait()
			pool.cancel()
			go pool.Close()

			time.Sleep(100 * time.Millisecond) // the caller is busy with another result
			delivered := 0
			for range pool.Results() {
				delivered++
			}
			assert.Equal(t, buffer+1, delivered)
		})
	}
}
