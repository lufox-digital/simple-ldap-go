package ldap

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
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
		errors.Is(err, context.DeadlineExceeded) || errors.Is(err, ErrContextDeadlineExceeded),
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

func TestFindComputerByDNContext_DeadlineBoundsTheSearch(t *testing.T) {
	t.Parallel()

	client := silentClient(t)

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	done := make(chan error, 1)
	start := time.Now()
	go func() {
		_, err := client.FindComputerByDNContext(ctx, "CN=pc,OU=Computers,DC=example,DC=com")
		done <- err
	}()

	select {
	case err := <-done:
		assertDeadlineError(t, err)
		assert.Less(t, time.Since(start), 3*time.Second,
			"the search should end near its 200ms deadline, not when the server closes")
	case <-time.After(5 * time.Second):
		t.Fatal("FindComputerByDNContext ignored its context deadline: the call was still blocked 5s after the 200ms context expired")
	}
}

func TestFindUserBySAMAccountNameContext_DeadlineBoundsTheSearch(t *testing.T) {
	t.Parallel()

	client := silentClient(t)

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	done := make(chan error, 1)
	start := time.Now()
	go func() {
		_, err := client.FindUserBySAMAccountNameContext(ctx, "someone")
		done <- err
	}()

	select {
	case err := <-done:
		assertDeadlineError(t, err)
		assert.Less(t, time.Since(start), 3*time.Second,
			"the search should end near its 200ms deadline, not when the server closes")
	case <-time.After(5 * time.Second):
		t.Fatal("FindUserBySAMAccountNameContext ignored its context deadline: the call was still blocked 5s after the 200ms context expired")
	}
}

// A server answers a subtree search at the domain root with a referral, not
// with entries. The referral carries no entry, so the helper must keep the
// entries it did get and collect the referral, the way Conn.Search does.
func TestSearchWithContext_KeepsEntriesAndReferrals(t *testing.T) {
	t.Parallel()

	server := newFakeLDAPServer(t, func(fakeSearch) fakeResult {
		return fakeResult{
			entries: []fakeEntry{{
				dn:    "CN=one,DC=example,DC=com",
				attrs: []fakeAttr{{name: "cn", values: []string{"one"}}},
			}},
			referrals: []string{"ldap://other.example.com/DC=other,DC=com"},
		}
	})
	conn, err := ldap.DialURL(server.url())
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })

	result, err := searchWithContext(context.Background(), conn, &ldap.SearchRequest{
		BaseDN: "DC=example,DC=com",
		Scope:  ldap.ScopeWholeSubtree,
		Filter: "(objectClass=*)",
	})
	require.NoError(t, err)
	require.Len(t, result.Entries, 1)
	assert.Equal(t, "CN=one,DC=example,DC=com", result.Entries[0].DN)
	assert.Equal(t, []string{"ldap://other.example.com/DC=other,DC=com"}, result.Referrals)
}

// A closing connection sends nothing, so SearchAsync ends with no message, no
// error and no context error. That must read as a connection error, not as an
// empty result a caller would report as "not found".
func TestSearchWithContext_ClosedConnectionIsAnError(t *testing.T) {
	t.Parallel()

	server := newFakeLDAPServer(t, func(fakeSearch) fakeResult { return fakeResult{} })
	conn, err := ldap.DialURL(server.url())
	require.NoError(t, err)
	require.NoError(t, conn.Close())

	_, err = searchWithContext(context.Background(), conn, &ldap.SearchRequest{
		BaseDN: "DC=example,DC=com",
		Scope:  ldap.ScopeWholeSubtree,
		Filter: "(objectClass=*)",
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "connection closed")
}

// The grace timer can fire just as a complete answer arrives. When it does,
// the collected page and its paging cookie still come back with ctx.Err(), so
// a paged search can abandon the cursor the server left open (#286 review).
func TestFinishAfterContextTimerKeepsTheCollectedPage(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	done := make(chan searchOutcome, 1)
	page := &ldap.SearchResult{Entries: []*ldap.Entry{{DN: "CN=one,DC=example,DC=com"}}}
	go func() {
		time.Sleep(2 * searchResponseGrace)
		done <- searchOutcome{result: page}
	}()

	got, err := finishAfterContext(ctx, done, func() {})
	assert.True(t, errors.Is(err, context.Canceled), "want context.Canceled, got %v", err)
	assert.Same(t, page, got)
}

// closingConn reports an open connection on its first IsClosing call and a
// closing one afterwards, and answers SearchAsync as go-ldap does for a
// connection that started closing before the request was sent: a response
// with no result and no error.
type closingConn struct {
	calls    int
	open     bool           // never closing: an empty answer on an open connection
	entry    *ldap.Entry    // answered before the connection started closing
	controls []ldap.Control // a SearchResultDone's controls, without an entry
}

func (c *closingConn) IsClosing() bool {
	c.calls++
	return !c.open && c.calls > 1
}

func (c *closingConn) SearchAsync(context.Context, *ldap.SearchRequest, int) ldap.Response {
	if c.entry != nil || c.controls != nil {
		return &oneEntryResponse{entry: c.entry, controls: c.controls}
	}
	return emptyResponse{}
}

// oneEntryResponse yields one result, an entry or the controls of a
// SearchResultDone, and ends without an error.
type oneEntryResponse struct {
	entry    *ldap.Entry
	controls []ldap.Control
	read     bool
}

func (r *oneEntryResponse) Entry() *ldap.Entry       { return r.entry }
func (r *oneEntryResponse) Referral() string         { return "" }
func (r *oneEntryResponse) Controls() []ldap.Control { return r.controls }
func (r *oneEntryResponse) Err() error               { return nil }
func (r *oneEntryResponse) Next() bool {
	next := !r.read
	r.read = true
	return next
}

type emptyResponse struct{}

func (emptyResponse) Entry() *ldap.Entry       { return nil }
func (emptyResponse) Referral() string         { return "" }
func (emptyResponse) Controls() []ldap.Control { return nil }
func (emptyResponse) Err() error               { return nil }
func (emptyResponse) Next() bool               { return false }

// A connection that starts closing between the check and the send answers
// nothing; the search reports the network error Conn.Search reports instead
// of an empty result.
func TestSearchWithContext_ConnectionClosingAfterTheCheck(t *testing.T) {
	t.Parallel()

	result, err := searchWithContext(context.Background(), &closingConn{}, &ldap.SearchRequest{
		BaseDN: "dc=example,dc=com", Scope: ldap.ScopeBaseObject, Filter: "(objectClass=*)",
	})
	require.True(t, ldap.IsErrorWithCode(err, ldap.ErrorNetwork), "got %v", err)
	assert.Nil(t, result)

	// On a connection that stays open, the same empty answer is an empty
	// result.
	result, err = searchWithContext(context.Background(), &closingConn{open: true}, &ldap.SearchRequest{
		BaseDN: "dc=example,dc=com", Scope: ldap.ScopeBaseObject, Filter: "(objectClass=*)",
	})
	require.NoError(t, err)
	assert.Empty(t, result.Entries)

	// An answer that arrived before the connection started closing is kept.
	entry := &ldap.Entry{DN: "dc=example,dc=com"}
	result, err = searchWithContext(context.Background(), &closingConn{entry: entry}, &ldap.SearchRequest{
		BaseDN: "dc=example,dc=com", Scope: ldap.ScopeBaseObject, Filter: "(objectClass=*)",
	})
	require.NoError(t, err)
	assert.Equal(t, []*ldap.Entry{entry}, result.Entries)

	// A SearchResultDone with controls arrived, such as the empty last page
	// of a paged search, before the server closed the connection: a complete
	// answer, not a connection that closed before the send.
	paging := ldap.NewControlPaging(10)
	result, err = searchWithContext(context.Background(), &closingConn{controls: []ldap.Control{paging}}, &ldap.SearchRequest{
		BaseDN: "dc=example,dc=com", Scope: ldap.ScopeWholeSubtree, Filter: "(objectClass=*)",
	})
	require.NoError(t, err)
	assert.Empty(t, result.Entries)
	assert.Equal(t, []ldap.Control{paging}, result.Controls)
}
