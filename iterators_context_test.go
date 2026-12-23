package ldap

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The tests below cover SearchIter, SearchPagedIter and GroupMembersIter
// against the fake server of ranged_attributes_test.go: a search that is on
// the wire must end with the caller's context, and an Active Directory
// attribute range must come back complete or as an error, never cut.

// drainEntries collects what an entry iterator yields until it ends.
func drainEntries(seq func(func(*ldap.Entry, error) bool)) ([]*ldap.Entry, error) {
	var entries []*ldap.Entry
	var lastErr error
	for entry, err := range seq {
		if err != nil {
			lastErr = err
			continue
		}
		entries = append(entries, entry)
	}
	return entries, lastErr
}

func subtreeRequest(attributes ...string) *ldap.SearchRequest {
	return ldap.NewSearchRequest(
		"DC=example,DC=com",
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases, 0, 0, false,
		"(objectClass=*)",
		attributes,
		nil,
	)
}

func baseRequest(dn string, attributes ...string) *ldap.SearchRequest {
	return ldap.NewSearchRequest(
		dn,
		ldap.ScopeBaseObject,
		ldap.NeverDerefAliases, 0, 0, false,
		"(objectClass=*)",
		attributes,
		nil,
	)
}

// assertIteratorObeysDeadline runs iterate with a context that expires after
// 200ms against a server that never answers.
func assertIteratorObeysDeadline(t *testing.T, name string, iterate func(ctx context.Context, client *LDAP) error) {
	t.Helper()

	client := silentClient(t)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	done := make(chan error, 1)
	start := time.Now()
	go func() { done <- iterate(ctx, client) }()

	select {
	case err := <-done:
		require.ErrorIs(t, err, context.DeadlineExceeded)
		assert.Less(t, time.Since(start), 3*time.Second,
			"the search should end near its 200ms deadline, not when the server closes")
	case <-time.After(5 * time.Second):
		t.Fatalf("%s ignored its context deadline: the call was still blocked 5s after the 200ms context expired", name)
	}
}

func TestSearchIter_DeadlineBoundsTheSearch(t *testing.T) {
	t.Parallel()

	assertIteratorObeysDeadline(t, "SearchIter", func(ctx context.Context, client *LDAP) error {
		_, err := drainEntries(client.SearchIter(ctx, subtreeRequest("cn")))
		return err
	})
}

func TestSearchPagedIter_DeadlineBoundsTheSearch(t *testing.T) {
	t.Parallel()

	assertIteratorObeysDeadline(t, "SearchPagedIter", func(ctx context.Context, client *LDAP) error {
		_, err := drainEntries(client.SearchPagedIter(ctx, subtreeRequest("cn"), 10))
		return err
	})
}

func TestGroupMembersIter_DeadlineBoundsTheSearch(t *testing.T) {
	t.Parallel()

	assertIteratorObeysDeadline(t, "GroupMembersIter", func(ctx context.Context, client *LDAP) error {
		var lastErr error
		for _, err := range client.GroupMembersIter(ctx, bigGroupDN) {
			if err != nil {
				lastErr = err
			}
		}
		return lastErr
	})
}

// rangedEntries is a directory of three groups; the second one holds more
// members than maxValRange, so it comes back as "member;range=0-9".
func rangedEntries() rangingDirectory {
	return rangingDirectory{
		maxValRange: 10,
		entries: map[string]map[string][]string{
			"CN=a,OU=Groups,DC=example,DC=com": {"cn": {"a"}, "member": memberDNs(3)},
			bigGroupDN:                         {"cn": {"big"}, "member": memberDNs(25)},
			"CN=c,OU=Groups,DC=example,DC=com": {"cn": {"c"}, "member": memberDNs(2)},
		},
	}
}

// assertCompleteMembers checks that every entry carries its whole member list
// under the plain name and no ranged attribute is left.
func assertCompleteMembers(t *testing.T, dir rangingDirectory, entries []*ldap.Entry) {
	t.Helper()
	require.Len(t, entries, len(dir.entries))
	for _, entry := range entries {
		assert.Equal(t, dir.entries[entry.DN]["member"], entry.GetAttributeValues("member"), entry.DN)
		for _, attr := range entry.Attributes {
			assert.NotContains(t, attr.Name, ";range=", "a ranged attribute was returned for %s", entry.DN)
		}
	}
}

func TestSearchIter_CompletesADRanges(t *testing.T) {
	t.Parallel()

	dir := rangedEntries()
	server := newFakeLDAPServer(t, dir.handle)
	client := newFakeClient(t, server, &PoolConfig{MaxConnections: 1, MinConnections: 1})

	entries, err := drainEntries(client.SearchIter(context.Background(), subtreeRequest("cn", "member")))
	require.NoError(t, err)
	assertCompleteMembers(t, dir, entries)
	assert.Equal(t, []string{"member;range=10-*", "member;range=20-*"}, followUpAttributes(server),
		"only the ranged group needs follow-ups")
}

func TestSearchPagedIter_CompletesADRanges(t *testing.T) {
	t.Parallel()

	dir := rangedEntries()
	p := &pagedDirectory{dir: dir, maxPageSize: 2}
	server := newFakeLDAPServer(t, p.handle)
	client := newFakeClient(t, server, &PoolConfig{MaxConnections: 1, MinConnections: 1})

	entries, err := drainEntries(client.SearchPagedIter(context.Background(), subtreeRequest("cn", "member"), 2))
	require.NoError(t, err)
	assertCompleteMembers(t, dir, entries)
	assert.Equal(t, []string{"member;range=10-*", "member;range=20-*"}, followUpAttributes(server))
}

// A range follow-up repeats the caller's controls: with Extended-DN the
// later values must come back in the same form as the first range, and with
// Show-Deleted a follow-up on a deleted object must find it.
func TestSearchIter_FollowUpsCarryTheCallerControls(t *testing.T) {
	t.Parallel()

	dir := rangedEntries()
	server := newFakeLDAPServer(t, dir.handle)
	client := newFakeClient(t, server, &PoolConfig{MaxConnections: 1, MinConnections: 1})

	req := subtreeRequest("cn", "member")
	req.Controls = forwardedControls()
	_, err := drainEntries(client.SearchIter(context.Background(), req))
	require.NoError(t, err)

	want := controlTypes(forwardedControls())
	assert.Equal(t, [][]string{want, want}, recordedFollowUpControls(server))
}

// forwardedControls are the controls a range follow-up repeats: each leaves
// the target of a base search unchanged.
func forwardedControls() []ldap.Control {
	return []ldap.Control{
		ldap.NewControlString(ldap.ControlTypeMicrosoftExtendedDN, false, ""),
		ldap.NewControlMicrosoftShowDeleted(),
		ldap.NewControlString(ldap.ControlTypeMicrosoftShowRecycled, false, ""),
		ldap.NewControlString(ldap.ControlTypeMicrosoftShowDeactivatedLink, false, ""),
		ldap.NewControlString(ldap.ControlTypeMicrosoftSDFlags, false, ""),
		ldap.NewControlString(ldap.ControlTypeMicrosoftDomainScope, false, ""),
	}
}

func controlTypes(controls []ldap.Control) []string {
	types := make([]string, 0, len(controls))
	for _, c := range controls {
		types = append(types, c.GetControlType())
	}
	return types
}

// SearchPagedIter sends the caller's controls with every page, followed by
// its paging control, and repeats them without the paging control in the
// follow-ups; a follow-up that carried it would start a paged search of its
// own.
func TestSearchPagedIter_ForwardsTheCallerControls(t *testing.T) {
	t.Parallel()

	p := &pagedDirectory{dir: rangedEntries(), maxPageSize: 2}
	server := newFakeLDAPServer(t, p.handle)
	client := newFakeClient(t, server, &PoolConfig{MaxConnections: 1, MinConnections: 1})

	req := subtreeRequest("cn", "member")
	req.Controls = forwardedControls()
	_, err := drainEntries(client.SearchPagedIter(context.Background(), req, 2))
	require.NoError(t, err)

	want := controlTypes(forwardedControls())
	assert.Equal(t, [][]string{want, want}, recordedFollowUpControls(server))
	var pages [][]string
	for _, s := range server.recorded() {
		if s.scope == int64(ldap.ScopeWholeSubtree) {
			pages = append(pages, s.controls)
		}
	}
	withPaging := append(slices.Clone(want), ldap.ControlTypePaging)
	assert.Equal(t, [][]string{withPaging, withPaging}, pages)
}

// A control other than those in forwardedControls can change what a base
// search on the entry returns (ASQ searches the entries a DN attribute names,
// DirSync returns changed values only), so the iterators leave the ranges of
// such a search as the server sent them and send no follow-up.
func TestSearchIters_OtherControlLeavesRangesAlone(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		control ldap.Control
		attrs   []fakeAttr
	}{
		{name: "ASQ", control: ldap.NewControlString(ldap.ControlTypeMicrosoftASQ, true, ""),
			attrs: []fakeAttr{{name: "member;range=0-1", values: []string{"CN=a", "CN=b"}}}},
		{name: "DirSync", control: ldap.NewControlString(ldap.ControlTypeDirSync, true, ""),
			attrs: []fakeAttr{
				{name: "member;range=1-1", values: []string{"CN=added"}},
				{name: "member;range=0-0", values: []string{"CN=removed"}},
			}},
	}
	iterators := map[string]func(*LDAP, *ldap.SearchRequest) func(func(*ldap.Entry, error) bool){
		"SearchIter": func(l *LDAP, req *ldap.SearchRequest) func(func(*ldap.Entry, error) bool) {
			return l.SearchIter(context.Background(), req)
		},
		"SearchPagedIter": func(l *LDAP, req *ldap.SearchRequest) func(func(*ldap.Entry, error) bool) {
			return l.SearchPagedIter(context.Background(), req, 10)
		},
	}
	for _, tt := range tests {
		for name, iterate := range iterators {
			t.Run(tt.name+"/"+name, func(t *testing.T) {
				t.Parallel()
				server := newFakeLDAPServer(t, func(fakeSearch) fakeResult {
					return fakeResult{entries: []fakeEntry{{dn: bigGroupDN, attrs: tt.attrs}}}
				})
				client := newFakeClient(t, server, &PoolConfig{MaxConnections: 1, MinConnections: 1})

				req := subtreeRequest("member")
				req.Controls = []ldap.Control{tt.control}
				entries, err := drainEntries(iterate(client, req))
				require.NoError(t, err)
				require.Len(t, entries, 1)
				var got []fakeAttr
				for _, a := range entries[0].Attributes {
					got = append(got, fakeAttr{name: a.Name, values: a.Values})
				}
				assert.Equal(t, tt.attrs, got, "the entry comes back as the server sent it")
				assert.Empty(t, recordedFollowUpControls(server), "no follow-up")
			})
		}
	}
}

// A paging control in the caller's request is replaced by the iterator's,
// so each page carries one.
func TestSearchPagedIter_ReplacesACallerPagingControl(t *testing.T) {
	t.Parallel()

	p := &pagedDirectory{dir: rangedEntries(), maxPageSize: 2}
	server := newFakeLDAPServer(t, p.handle)
	client := newFakeClient(t, server, &PoolConfig{MaxConnections: 1, MinConnections: 1})

	req := subtreeRequest("cn")
	req.Controls = []ldap.Control{ldap.NewControlPaging(500)}
	entries, err := drainEntries(client.SearchPagedIter(context.Background(), req, 2))
	require.NoError(t, err)
	assert.Len(t, entries, 3)
	for _, s := range server.recorded() {
		if s.scope == int64(ldap.ScopeWholeSubtree) {
			assert.Equal(t, []string{ldap.ControlTypePaging}, s.controls)
		}
	}
}

// SearchPagedIter works on a copy of the request: after a stop before the
// last page, which abandons the paged search, the caller's request still
// holds its own controls and returns every entry when it is used again.
func TestSearchPagedIter_LeavesTheRequestUnchanged(t *testing.T) {
	t.Parallel()

	p := &pagedDirectory{dir: rangedEntries(), maxPageSize: 2}
	server := newFakeLDAPServer(t, p.handle)
	client := newFakeClient(t, server, &PoolConfig{MaxConnections: 1, MinConnections: 1})

	req := subtreeRequest("cn", "member")
	req.Controls = []ldap.Control{ldap.NewControlMicrosoftShowDeleted()}
	for entry, err := range client.SearchPagedIter(context.Background(), req, 2) {
		require.NoError(t, err)
		require.NotNil(t, entry)
		break
	}
	assert.Equal(t, []string{ldap.ControlTypeMicrosoftShowDeleted}, controlTypes(req.Controls))

	entries, err := drainEntries(client.SearchPagedIter(context.Background(), req, 2))
	require.NoError(t, err)
	assert.Len(t, entries, 3)
}

// recordedFollowUpControls lists the control types of every range follow-up.
func recordedFollowUpControls(server *fakeLDAPServer) [][]string {
	var out [][]string
	for _, s := range server.recorded() {
		if s.scope == int64(ldap.ScopeBaseObject) && len(s.attributes) == 1 && strings.Contains(s.attributes[0], ";range=") {
			out = append(out, s.controls)
		}
	}
	return out
}

// followUpAttributes lists the attribute of every base-object search with one
// ranged attribute, the shape of a range follow-up.
func followUpAttributes(server *fakeLDAPServer) []string {
	var out []string
	for _, s := range server.recorded() {
		if s.scope == int64(ldap.ScopeBaseObject) && len(s.attributes) == 1 && strings.Contains(s.attributes[0], ";range=") {
			out = append(out, s.attributes[0])
		}
	}
	return out
}

// A failed follow-up must not yield the entry with the values read so far. It
// costs only that entry: the entries after it still arrive.
func TestSearchIter_RangeErrorIsYieldedAndIterationContinues(t *testing.T) {
	t.Parallel()

	dir := rangedEntries()
	server := newFakeLDAPServer(t, func(req fakeSearch) fakeResult {
		if len(req.attributes) == 1 && req.attributes[0] == "member;range=10-*" {
			return fakeResult{resultCode: ldap.LDAPResultBusy}
		}
		return dir.handle(req)
	})
	client := newFakeClient(t, server, nil)

	got, errs := drainAll(client.SearchIter(context.Background(), subtreeRequest("cn", "member")))
	assert.Equal(t, []string{"CN=a,OU=Groups,DC=example,DC=com", "CN=c,OU=Groups,DC=example,DC=com"}, got,
		"the entry with the cut member list is left out, the others arrive")
	require.Len(t, errs, 1)
	assert.True(t, ldap.IsErrorWithCode(errs[0], ldap.LDAPResultBusy), "want the follow-up's error, got %v", errs[0])
	assert.Contains(t, errs[0].Error(), bigGroupDN, "the error names the entry")
}

func TestSearchPagedIter_RangeErrorIsYieldedAndIterationContinues(t *testing.T) {
	t.Parallel()

	p := &pagedDirectory{dir: rangedEntries(), maxPageSize: 2}
	server := newFakeLDAPServer(t, func(req fakeSearch) fakeResult {
		if len(req.attributes) == 1 && req.attributes[0] == "member;range=10-*" {
			return fakeResult{resultCode: ldap.LDAPResultBusy}
		}
		return p.handle(req)
	})
	client := newFakeClient(t, server, nil)

	got, errs := drainAll(client.SearchPagedIter(context.Background(), subtreeRequest("cn", "member"), 2))
	assert.Equal(t, []string{"CN=a,OU=Groups,DC=example,DC=com", "CN=c,OU=Groups,DC=example,DC=com"}, got,
		"the entry on the next page still arrives")
	require.Len(t, errs, 1)
	assert.True(t, ldap.IsErrorWithCode(errs[0], ldap.LDAPResultBusy), "got %v", errs[0])
	for _, s := range server.recorded() {
		if s.paging != nil {
			assert.NotZero(t, s.paging.PagingSize, "the search ran to its end, nothing was abandoned")
		}
	}
}

// A lost connection ends the iteration after its error: every later
// follow-up would fail the same way.
func TestSearchIter_LostConnectionEndsIteration(t *testing.T) {
	t.Parallel()

	dir := twoRangedGroups()
	server := newFakeLDAPServer(t, func(req fakeSearch) fakeResult {
		if len(req.attributes) == 1 && strings.Contains(req.attributes[0], ";range=") {
			return fakeResult{resultCode: resultCloseConnection}
		}
		return dir.handle(req)
	})
	client := newFakeClient(t, server, nil)

	_, errs := drainAll(client.SearchIter(context.Background(), subtreeRequest("cn", "member")))
	require.Len(t, errs, 1, "one error, not one per remaining entry")
	assert.Contains(t, errs[0].Error(), "CN=g1,")
}

func TestSearchPagedIter_LostConnectionEndsIteration(t *testing.T) {
	t.Parallel()

	p := &pagedDirectory{dir: twoRangedGroups(), maxPageSize: 10}
	server := newFakeLDAPServer(t, func(req fakeSearch) fakeResult {
		if len(req.attributes) == 1 && strings.Contains(req.attributes[0], ";range=") {
			return fakeResult{resultCode: resultCloseConnection}
		}
		return p.handle(req)
	})
	client := newFakeClient(t, server, nil)

	_, errs := drainAll(client.SearchPagedIter(context.Background(), subtreeRequest("cn", "member"), 10))
	require.Len(t, errs, 1, "one error, not one per remaining entry")
	assert.Contains(t, errs[0].Error(), "CN=g1,")
}

// A caller that stops at the error is not called again.
func TestSearchIters_StopAtRangeError(t *testing.T) {
	t.Parallel()

	for name, iterate := range map[string]func(*LDAP) func(func(*ldap.Entry, error) bool){
		"SearchIter": func(c *LDAP) func(func(*ldap.Entry, error) bool) {
			return c.SearchIter(context.Background(), subtreeRequest("cn", "member"))
		},
		"SearchPagedIter": func(c *LDAP) func(func(*ldap.Entry, error) bool) {
			return c.SearchPagedIter(context.Background(), subtreeRequest("cn", "member"), 2)
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			p := &pagedDirectory{dir: rangedEntries(), maxPageSize: 2}
			server := newFakeLDAPServer(t, func(req fakeSearch) fakeResult {
				switch {
				case len(req.attributes) == 1 && req.attributes[0] == "member;range=10-*":
					return fakeResult{resultCode: ldap.LDAPResultBusy}
				case req.paging == nil:
					return p.dir.handle(req)
				default:
					return p.handle(req)
				}
			})
			client := newFakeClient(t, server, nil)

			calls := 0
			for _, err := range iterate(client) {
				calls++
				if err != nil {
					break
				}
			}
			assert.Equal(t, 2, calls, "one entry, then the error")
		})
	}
}

// resultCloseConnection makes the fake server close the connection instead of
// answering the search.
const resultCloseConnection = -1

// drainAll collects the DNs and the errors an entry iterator yields.
func drainAll(seq func(func(*ldap.Entry, error) bool)) ([]string, []error) {
	var dns []string
	var errs []error
	for entry, err := range seq {
		if err != nil {
			errs = append(errs, err)
			continue
		}
		dns = append(dns, entry.DN)
	}
	return dns, errs
}

// twoRangedGroups holds two groups whose member lists are ranged.
func twoRangedGroups() rangingDirectory {
	return rangingDirectory{
		maxValRange: 10,
		entries: map[string]map[string][]string{
			"CN=g1,OU=Groups,DC=example,DC=com": {"cn": {"g1"}, "member": memberDNs(25)},
			"CN=g2,OU=Groups,DC=example,DC=com": {"cn": {"g2"}, "member": memberDNs(25)},
		},
	}
}

// A caller that asks for a range itself reads ranges on its own: the iterator
// passes the answer through without a follow-up.
func TestSearchIter_RequestedRangeIsLeftAlone(t *testing.T) {
	t.Parallel()

	dir := rangedEntries()
	server := newFakeLDAPServer(t, dir.handle)
	client := newFakeClient(t, server, nil)

	entries, err := drainEntries(client.SearchIter(context.Background(), baseRequest(bigGroupDN, "member;range=10-*")))
	require.NoError(t, err)
	require.Len(t, entries, 1)
	require.Len(t, entries[0].Attributes, 1)
	assert.Equal(t, "member;range=10-19", entries[0].Attributes[0].Name)
	assert.Len(t, server.recorded(), 1, "no follow-up for a range the caller asked for")
}

// A types-only search returns names without values; the iterator does not
// try to complete a range it holds no values of.
func TestSearchIter_TypesOnlyIsLeftAlone(t *testing.T) {
	t.Parallel()

	server := newFakeLDAPServer(t, func(fakeSearch) fakeResult {
		return fakeResult{entries: []fakeEntry{{dn: bigGroupDN, attrs: []fakeAttr{{name: "member;range=0-9"}}}}}
	})
	client := newFakeClient(t, server, nil)

	req := baseRequest(bigGroupDN, "member")
	req.TypesOnly = true
	entries, err := drainEntries(client.SearchIter(context.Background(), req))
	require.NoError(t, err)
	require.Len(t, entries, 1)
	assert.Equal(t, "member;range=0-9", entries[0].Attributes[0].Name)
	assert.Len(t, server.recorded(), 1)
}

// Cancelling between two pages tells the server to drop the search, as the
// list finders do. Not parallel, because it sets searchResponseGrace: the
// abandon request goes out on an ended context, and a loaded machine may need
// longer than 50ms to deliver it.
func TestSearchPagedIter_CancelSendsAbandon(t *testing.T) {
	old := searchResponseGrace
	searchResponseGrace = 2 * time.Second
	t.Cleanup(func() { searchResponseGrace = old })

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	p := &pagedDirectory{dir: rangedEntries(), maxPageSize: 2}
	server := newFakeLDAPServer(t, p.handle)
	client := newFakeClient(t, server, nil)

	var got []string
	var lastErr error
	for entry, err := range client.SearchPagedIter(ctx, subtreeRequest("cn"), 2) {
		if err != nil {
			lastErr = err
			continue
		}
		got = append(got, entry.DN)
		if len(got) == 2 {
			cancel() // the first page is read, the second not yet requested
		}
	}
	require.ErrorIs(t, lastErr, context.Canceled)
	assert.Len(t, got, 2)
	assert.Equal(t, []string{"/page", "2/abandon"}, pagedRequests(server))
}

// pagedRequests lists the paged searches the server received as
// "<cookie>/page" or, for a request for zero entries, "<cookie>/abandon".
func pagedRequests(server *fakeLDAPServer) []string {
	var pages []string
	for _, s := range server.recorded() {
		if s.paging == nil {
			continue
		}
		kind := "page"
		if s.paging.PagingSize == 0 {
			kind = "abandon"
		}
		pages = append(pages, string(s.paging.Cookie)+"/"+kind)
	}
	return pages
}

// A caller that stops before the last page leaves no paged search open on the
// pooled connection: the iterator abandons it, whether the caller stopped at
// an entry or at a failed range follow-up. After the last page there is
// nothing to abandon.
func TestSearchPagedIter_EarlyStopAbandons(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		stop  func(n int, entry *ldap.Entry, err error) bool
		want  []string
		calls int
	}{
		{name: "break at the first entry", stop: func(n int, _ *ldap.Entry, _ error) bool { return n == 1 },
			want: []string{"/page", "2/abandon"}, calls: 1},
		{name: "break at a failed range follow-up", stop: func(_ int, _ *ldap.Entry, err error) bool { return err != nil },
			want: []string{"/page", "2/abandon"}, calls: 2},
		{name: "break at the last entry", stop: func(n int, _ *ldap.Entry, _ error) bool { return n == 3 },
			want: []string{"/page", "2/page"}, calls: 3},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			p := &pagedDirectory{dir: rangedEntries(), maxPageSize: 2}
			server := newFakeLDAPServer(t, func(req fakeSearch) fakeResult {
				switch {
				case len(req.attributes) == 1 && req.attributes[0] == "member;range=10-*":
					return fakeResult{resultCode: ldap.LDAPResultBusy}
				case req.paging == nil:
					return p.dir.handle(req)
				default:
					return p.handle(req)
				}
			})
			client := newFakeClient(t, server, nil)

			calls := 0
			for entry, err := range client.SearchPagedIter(context.Background(), subtreeRequest("cn", "member"), 2) {
				calls++
				if tt.stop(calls, entry, err) {
					break
				}
			}
			assert.Equal(t, tt.calls, calls)
			assert.Equal(t, tt.want, pagedRequests(server))
		})
	}
}

// SearchIter honours EnforceSizeLimit as Conn.Search does: more entries than
// SizeLimit end the iteration with ErrSizeLimitExceeded.
func TestSearchIter_EnforceSizeLimit(t *testing.T) {
	t.Parallel()

	server := newFakeLDAPServer(t, rangedEntries().handle)
	client := newFakeClient(t, server, nil)

	req := subtreeRequest("cn")
	req.SizeLimit = 2
	req.EnforceSizeLimit = true
	_, err := drainEntries(client.SearchIter(context.Background(), req))
	require.True(t, errors.Is(err, ldap.ErrSizeLimitExceeded), "want ErrSizeLimitExceeded, got %v", err)
}

// With Extended-DN, Active Directory returns the entry's DN in extended form
// (<GUID=...>;<SID=...>;CN=...). A range follow-up searches the plain DN,
// and the yielded entry keeps the DN the server sent.
func TestSearchIter_FollowUpOfAnExtendedDN(t *testing.T) {
	t.Parallel()

	const extended = "<GUID=0a1b2c3d-0000-0000-0000-000000000001>;<SID=S-1-5-21-1-2-3-1104>;" + bigGroupDN
	server := newFakeLDAPServer(t, func(req fakeSearch) fakeResult {
		switch req.base {
		case "DC=example,DC=com":
			return fakeResult{entries: []fakeEntry{{dn: extended, attrs: []fakeAttr{
				{name: "member;range=0-1", values: []string{"CN=m0", "CN=m1"}},
			}}}}
		case bigGroupDN:
			return fakeResult{entries: []fakeEntry{{dn: extended, attrs: []fakeAttr{
				{name: "member;range=2-*", values: []string{"CN=m2"}},
			}}}}
		default:
			return fakeResult{resultCode: ldap.LDAPResultNoSuchObject}
		}
	})
	client := newFakeClient(t, server, &PoolConfig{MaxConnections: 1, MinConnections: 1})

	req := subtreeRequest("member")
	req.Controls = []ldap.Control{ldap.NewControlString(ldap.ControlTypeMicrosoftExtendedDN, false, "")}
	entries, err := drainEntries(client.SearchIter(context.Background(), req))
	require.NoError(t, err)
	require.Len(t, entries, 1)
	assert.Equal(t, extended, entries[0].DN)
	assert.Equal(t, []string{"CN=m0", "CN=m1", "CN=m2"}, entries[0].GetAttributeValues("member"))
}

// When the context ends while the server has stopped answering, each iterator
// closes its connection before handing it back, so the pool's health check,
// which has its own five-second timeout, does not hold the loop on the same
// silent server; the connection does not go back to the pool.
func TestIters_EndedContextDoesNotWaitForTheHealthCheck(t *testing.T) {
	t.Parallel()

	const silentDN = "CN=silent,OU=Groups,DC=example,DC=com"
	iterators := map[string]func(*LDAP, context.Context) error{
		"SearchIter": func(l *LDAP, ctx context.Context) error {
			_, err := drainEntries(l.SearchIter(ctx, ldap.NewSearchRequest(silentDN, ldap.ScopeBaseObject,
				ldap.NeverDerefAliases, 0, 0, false, "(objectClass=*)", []string{"cn"}, nil)))
			return err
		},
		"SearchPagedIter": func(l *LDAP, ctx context.Context) error {
			_, err := drainEntries(l.SearchPagedIter(ctx, ldap.NewSearchRequest(silentDN, ldap.ScopeBaseObject,
				ldap.NeverDerefAliases, 0, 0, false, "(objectClass=*)", []string{"cn"}, nil), 10))
			return err
		},
		"GroupMembersIter": func(l *LDAP, ctx context.Context) error {
			for _, err := range l.GroupMembersIter(ctx, silentDN) {
				if err != nil {
					return err
				}
			}
			return nil
		},
	}
	for name, iterate := range iterators {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			block := make(chan struct{})
			var silent atomic.Bool // set by the iterator's search
			server := newFakeLDAPServer(t, func(req fakeSearch) fakeResult {
				if req.base == silentDN {
					silent.Store(true)
				}
				if silent.Load() {
					<-block // the server stops answering
				}
				return fakeResult{}
			})
			client := newFakeClient(t, server, &PoolConfig{MaxConnections: 1, MinConnections: 1})
			t.Cleanup(func() { close(block) }) // runs before the client's cleanup

			ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			defer cancel()
			start := time.Now()
			err := iterate(client, ctx)
			require.ErrorIs(t, err, context.DeadlineExceeded)
			assert.Less(t, time.Since(start), 2*time.Second, "the release waited on a health check")
			assert.Zero(t, client.connPool.Stats().IdleConnections, "the connection is not back in the pool")
		})
	}
}

// While the context is live, each iterator hands its connection back to the
// pool, and the next call reuses it.
func TestIters_LiveContextReusesTheConnection(t *testing.T) {
	t.Parallel()

	iterators := map[string]func(*LDAP) error{
		"SearchIter": func(l *LDAP) error {
			_, err := drainEntries(l.SearchIter(context.Background(), subtreeRequest("cn")))
			return err
		},
		"SearchPagedIter": func(l *LDAP) error {
			_, err := drainEntries(l.SearchPagedIter(context.Background(), subtreeRequest("cn"), 10))
			return err
		},
		"GroupMembersIter": func(l *LDAP) error {
			for _, err := range l.GroupMembersIter(context.Background(), bigGroupDN) {
				if err != nil {
					return err
				}
			}
			return nil
		},
	}
	for name, iterate := range iterators {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := rangedEntries()
			server := newFakeLDAPServer(t, dir.handle)
			client := newFakeClient(t, server, &PoolConfig{MaxConnections: 1, MinConnections: 1})

			require.NoError(t, iterate(client))
			require.NoError(t, iterate(client))
			assert.Equal(t, 1, server.dials(), "both calls ran on the pooled connection")
		})
	}
}
