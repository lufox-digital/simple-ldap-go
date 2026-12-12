package ldap

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The tests below cover issue #286: a search that is already on the wire was
// never bounded by the caller's context, because the library never set a
// request timeout on its go-ldap connections. A server that accepts the search
// and never answers is the reproduction.

// silentDirectory answers nothing: it holds the search open until the test
// ends, the way a stalled load balancer or a half-open TCP connection does.
func silentDirectory(block <-chan struct{}) func(fakeSearch) fakeResult {
	return func(fakeSearch) fakeResult {
		<-block
		return fakeResult{}
	}
}

// silentClient starts a fake server that never answers and a client for it.
// The block channel is closed by the client's cleanup, which runs before the
// server's own cleanup waits for its connections.
func silentClient(t *testing.T) *LDAP {
	t.Helper()

	block := make(chan struct{})
	server := newFakeLDAPServer(t, silentDirectory(block))
	client := newFakeClient(t, server, nil)
	t.Cleanup(func() { close(block) })
	return client
}

func assertDeadlineError(t *testing.T, err error) {
	t.Helper()
	require.Error(t, err)
	assert.True(t,
		errors.Is(err, context.DeadlineExceeded) || strings.Contains(err.Error(), context.DeadlineExceeded.Error()),
		"want a context deadline error, got %v", err)
}

func TestFindGroupByDNContext_DeadlineBoundsTheSearch(t *testing.T) {
	t.Parallel()

	client := silentClient(t)

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	done := make(chan error, 1)
	start := time.Now()
	go func() {
		_, err := client.FindGroupByDNContext(ctx, bigGroupDN)
		done <- err
	}()

	select {
	case err := <-done:
		assertDeadlineError(t, err)
		assert.Less(t, time.Since(start), 3*time.Second,
			"the search should end near its 200ms deadline, not when the server closes")
	case <-time.After(5 * time.Second):
		t.Fatal("FindGroupByDNContext ignored its context deadline: the call was still blocked 5s after the 200ms context expired")
	}
}

func TestFindUserByDNContext_DeadlineBoundsTheSearch(t *testing.T) {
	t.Parallel()

	client := silentClient(t)

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	done := make(chan error, 1)
	start := time.Now()
	go func() {
		_, err := client.FindUserByDNContext(ctx, "CN=someone,OU=Users,DC=example,DC=com")
		done <- err
	}()

	select {
	case err := <-done:
		assertDeadlineError(t, err)
		assert.Less(t, time.Since(start), 3*time.Second,
			"the search should end near its 200ms deadline, not when the server closes")
	case <-time.After(5 * time.Second):
		t.Fatal("FindUserByDNContext ignored its context deadline: the call was still blocked 5s after the 200ms context expired")
	}
}

func TestFindGroupsContext_DeadlineBoundsTheSearch(t *testing.T) {
	t.Parallel()

	client := silentClient(t)

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	done := make(chan error, 1)
	start := time.Now()
	go func() {
		_, err := client.FindGroupsContext(ctx)
		done <- err
	}()

	select {
	case err := <-done:
		assertDeadlineError(t, err)
		assert.Less(t, time.Since(start), 3*time.Second,
			"the search should end near its 200ms deadline, not when the server closes")
	case <-time.After(5 * time.Second):
		t.Fatal("FindGroupsContext ignored its context deadline: the call was still blocked 5s after the 200ms context expired")
	}
}
