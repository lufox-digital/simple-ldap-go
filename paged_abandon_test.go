package ldap

import (
	"context"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The tests below cover how long a call waits for the answer to the request
// that abandons a paged search.

// neverAnswerAbandon serves a paged directory of three groups but holds every
// abandon request until the test ends.
func neverAnswerAbandon(t *testing.T) *fakeLDAPServer {
	t.Helper()
	block := make(chan struct{})
	p := &pagedDirectory{dir: rangedEntries(), maxPageSize: 2}
	server := newFakeLDAPServer(t, func(req fakeSearch) fakeResult {
		if req.paging != nil && req.paging.PagingSize == 0 {
			<-block
		}
		return p.handle(req)
	})
	t.Cleanup(func() { close(block) })
	return server
}

// stopAtFirstEntry leaves a SearchPagedIter loop at its first entry and
// returns how long the loop took to end.
func stopAtFirstEntry(ctx context.Context, t *testing.T, client *LDAP) time.Duration {
	t.Helper()
	start := time.Now()
	for _, err := range client.SearchPagedIter(ctx, subtreeRequest("cn"), 2) {
		require.NoError(t, err)
		break
	}
	return time.Since(start)
}

// A caller that stops early waits for the answer to the abandon request until
// its own context ends, although abandonTimeout is longer.
func TestSearchPagedIter_EarlyStopObeysTheContext(t *testing.T) {
	t.Parallel()

	server := neverAnswerAbandon(t)
	client := newFakeClient(t, server, &PoolConfig{MaxConnections: 1, MinConnections: 1})

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	assert.Less(t, stopAtFirstEntry(ctx, t, client), 2*time.Second,
		"the loop should end near its 300ms deadline")
	assert.Equal(t, []string{"/page", "2/abandon"}, pagedRequests(server))
}

// When abandonTimeout ends the wait, the connection is closed, so its release
// does not add the pool's health check on the same silent server. Not
// parallel, because it sets abandonTimeout.
func TestSearchPagedIter_UnansweredAbandonClosesTheConnection(t *testing.T) {
	old := abandonTimeout
	abandonTimeout = 100 * time.Millisecond
	t.Cleanup(func() { abandonTimeout = old })

	client := newFakeClient(t, neverAnswerAbandon(t), &PoolConfig{MaxConnections: 1, MinConnections: 1})
	assert.Less(t, stopAtFirstEntry(context.Background(), t, client), 2*time.Second,
		"the release waited on a health check")
	assert.Zero(t, client.connPool.Stats().IdleConnections, "the connection is not back in the pool")
}

// The list finders abandon their paged search too, and their wait ends with
// the caller's context as well.
func TestPagedList_AbandonObeysTheContext(t *testing.T) {
	t.Parallel()

	for _, f := range finderCases() {
		t.Run(f.name, func(t *testing.T) {
			t.Parallel()

			ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
			defer cancel()
			dir := f.directory(25, 10)
			dir.entries[f.dn(0)]["memberOf"] = groupDNs(25)
			block := make(chan struct{})
			p := &pagedDirectory{dir: dir, maxPageSize: 10}
			server := newFakeLDAPServer(t, func(req fakeSearch) fakeResult {
				switch {
				case req.paging == nil:
					return fakeResult{resultCode: ldap.LDAPResultBusy} // the range follow-up
				case req.paging.PagingSize == 0:
					<-block
				}
				return p.handle(req)
			})
			client := newPagedClient(t, server, 10)
			t.Cleanup(func() { close(block) })

			start := time.Now()
			_, err := f.list(ctx, client)
			require.Error(t, err)
			assert.True(t, ldap.IsErrorWithCode(err, ldap.LDAPResultBusy), "got %v", err)
			assert.Less(t, time.Since(start), 2*time.Second, "the finder should end near its 300ms deadline")
			assert.Contains(t, pagedRequests(server), "10/abandon")
		})
	}
}
