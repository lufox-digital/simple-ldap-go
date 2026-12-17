package ldap

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The tests below drive FindUsers, FindGroups and FindComputers against the
// fake server of ranged_attributes_test.go, extended by pagedDirectory to
// answer like a directory with a size limit: an unpaged search that would
// return more entries than the limit ends with sizeLimitExceeded, as Active
// Directory does above MaxPageSize, while a paged search is served page by
// page.

const resultSizeLimitExceeded = 4

// pagedDirectory serves the entries of dir for subtree searches. Searches on
// a base object go to dir unchanged.
type pagedDirectory struct {
	dir rangingDirectory
	// maxPageSize is the most entries one answer holds (AD's MaxPageSize).
	maxPageSize int
	// totalLimit, when above zero, is a limit on the whole paged search, as
	// OpenLDAP applies it with size.prtotal.
	totalLimit int
	// trailingEmptyPage makes a full last page carry a cookie, so that one
	// more, empty, page ends the search.
	trailingEmptyPage bool
	// omitPagingControl makes the server answer without a paging control, as a
	// server that does not support paging does.
	omitPagingControl bool
	// onPage runs when a page, not an abandon request, is served.
	onPage func(fakeSearch)
}

func (p *pagedDirectory) dns() []string {
	var dns []string
	for dn := range p.dir.entries {
		dns = append(dns, dn)
	}
	sort.Strings(dns)
	return dns
}

func (p *pagedDirectory) handle(req fakeSearch) fakeResult {
	if req.scope == int64(ldap.ScopeBaseObject) {
		return p.dir.handle(req)
	}

	dns := p.dns()
	entries := func(from, to int) []fakeEntry {
		var out []fakeEntry
		for _, dn := range dns[from:to] {
			out = append(out, p.dir.entry(dn, req.attributes))
		}
		return out
	}

	if req.paging == nil {
		if len(dns) > p.maxPageSize {
			return fakeResult{entries: entries(0, p.maxPageSize), resultCode: resultSizeLimitExceeded}
		}
		return fakeResult{entries: entries(0, len(dns))}
	}

	if req.paging.PagingSize == 0 {
		// An abandon request: the same search with no entries and the cookie.
		return fakeResult{paging: ldap.NewControlPaging(0)}
	}
	if p.onPage != nil {
		p.onPage(req)
	}

	from := 0
	if len(req.paging.Cookie) > 0 {
		from, _ = strconv.Atoi(string(req.paging.Cookie))
	}
	size := min(int(req.paging.PagingSize), p.maxPageSize)
	to := min(from+size, len(dns))

	if p.totalLimit > 0 && to > p.totalLimit {
		return fakeResult{entries: entries(from, p.totalLimit), resultCode: resultSizeLimitExceeded}
	}

	done := ldap.NewControlPaging(0)
	if to < len(dns) || (p.trailingEmptyPage && to > from) {
		done.SetCookie([]byte(strconv.Itoa(to)))
	}
	if p.omitPagingControl {
		done = nil
	}
	return fakeResult{entries: entries(from, to), paging: done}
}

// finderCase is one of the three list finders with the entries its directory
// holds.
type finderCase struct {
	name string
	// dn returns the DN of entry i.
	dn func(i int) string
	// attrs returns the attributes of entry i.
	attrs func(i int) map[string][]string
	// list calls the finder and returns the DNs it found.
	list func(ctx context.Context, c *LDAP) ([]string, error)
}

func finderCases() []finderCase {
	return []finderCase{
		{
			name: "FindUsers",
			dn:   func(i int) string { return fmt.Sprintf("CN=user%04d,OU=Users,DC=example,DC=com", i) },
			attrs: func(i int) map[string][]string {
				return map[string][]string{"cn": {fmt.Sprintf("user%04d", i)}, "sAMAccountName": {fmt.Sprintf("user%04d", i)}}
			},
			list: func(ctx context.Context, c *LDAP) ([]string, error) {
				users, err := c.FindUsersContext(ctx)
				var dns []string
				for _, u := range users {
					dns = append(dns, u.DN())
				}
				return dns, err
			},
		},
		{
			name: "FindGroups",
			dn:   func(i int) string { return fmt.Sprintf("CN=group%04d,OU=Groups,DC=example,DC=com", i) },
			attrs: func(i int) map[string][]string {
				return map[string][]string{"cn": {fmt.Sprintf("group%04d", i)}}
			},
			list: func(ctx context.Context, c *LDAP) ([]string, error) {
				groups, err := c.FindGroupsContext(ctx)
				var dns []string
				for _, g := range groups {
					dns = append(dns, g.DN())
				}
				return dns, err
			},
		},
		{
			name: "FindComputers",
			dn:   func(i int) string { return fmt.Sprintf("CN=srv%04d,OU=Computers,DC=example,DC=com", i) },
			attrs: func(i int) map[string][]string {
				return map[string][]string{"cn": {fmt.Sprintf("srv%04d", i)}, "sAMAccountName": {fmt.Sprintf("srv%04d$", i)}}
			},
			list: func(ctx context.Context, c *LDAP) ([]string, error) {
				computers, err := c.FindComputersContext(ctx)
				var dns []string
				for _, cm := range computers {
					dns = append(dns, cm.DN())
				}
				return dns, err
			},
		},
	}
}

// directory holds n entries of the finder.
func (f finderCase) directory(n, maxValRange int) rangingDirectory {
	entries := map[string]map[string][]string{}
	for i := range n {
		entries[f.dn(i)] = f.attrs(i)
	}
	return rangingDirectory{maxValRange: maxValRange, entries: entries}
}

func (f finderCase) dns(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = f.dn(i)
	}
	return out
}

// newPagedClient is newFakeClient with a page size.
func newPagedClient(t *testing.T, server *fakeLDAPServer, pageSize uint32) *LDAP {
	t.Helper()
	client, err := New(Config{
		Server:            server.url(),
		BaseDN:            "DC=example,DC=com",
		IsActiveDirectory: true,
		SearchPageSize:    pageSize,
	}, "CN=admin,DC=example,DC=com", "secret")
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })
	return client
}

// pageSizes lists the paging size of each paged search the server received.
func pageSizes(server *fakeLDAPServer) []uint32 {
	var sizes []uint32
	for _, s := range server.recorded() {
		if s.paging != nil {
			sizes = append(sizes, s.paging.PagingSize)
		}
	}
	return sizes
}

func TestPagedList_MoreEntriesThanOnePage(t *testing.T) {
	t.Parallel()

	for _, f := range finderCases() {
		t.Run(f.name, func(t *testing.T) {
			t.Parallel()

			// 25 entries, pages of 10, and a server that answers at most 10
			// entries to anything: only paging reaches all of them.
			p := &pagedDirectory{dir: f.directory(25, 100), maxPageSize: 10}
			server := newFakeLDAPServer(t, p.handle)
			client := newPagedClient(t, server, 10)

			dns, err := f.list(context.Background(), client)
			require.NoError(t, err)
			assert.Equal(t, f.dns(25), dns)

			searches := server.recorded()
			require.Len(t, searches, 3)
			var cookies []string
			for _, s := range searches {
				require.NotNil(t, s.paging, "every search of the list is paged")
				cookies = append(cookies, string(s.paging.Cookie))
				assert.Equal(t, searches[0].conn, s.conn)
			}
			assert.Equal(t, []string{"", "10", "20"}, cookies)
			assert.Equal(t, []uint32{10, 10, 10}, pageSizes(server))
		})
	}
}

func TestPagedList_ExactlyOnePage(t *testing.T) {
	t.Parallel()

	for _, f := range finderCases() {
		for _, trailing := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/trailingEmptyPage=%t", f.name, trailing), func(t *testing.T) {
				t.Parallel()

				p := &pagedDirectory{dir: f.directory(10, 100), maxPageSize: 10, trailingEmptyPage: trailing}
				server := newFakeLDAPServer(t, p.handle)
				client := newPagedClient(t, server, 10)

				dns, err := f.list(context.Background(), client)
				require.NoError(t, err)
				assert.Equal(t, f.dns(10), dns)
				if trailing {
					assert.Len(t, server.recorded(), 2, "the cookie of a full page is followed, the empty page ends the search")
				} else {
					assert.Len(t, server.recorded(), 1)
				}
			})
		}
	}
}

func TestPagedList_Empty(t *testing.T) {
	t.Parallel()

	for _, f := range finderCases() {
		t.Run(f.name, func(t *testing.T) {
			t.Parallel()

			p := &pagedDirectory{dir: f.directory(0, 100), maxPageSize: 10}
			server := newFakeLDAPServer(t, p.handle)
			client := newPagedClient(t, server, 10)

			dns, err := f.list(context.Background(), client)
			require.NoError(t, err)
			assert.Empty(t, dns)
			assert.Len(t, server.recorded(), 1)
		})
	}
}

// A server that does not support paging ignores the control and answers with
// everything and no paging control: that is one page, and the call ends.
func TestPagedList_ServerWithoutPagingSupport(t *testing.T) {
	t.Parallel()

	for _, f := range finderCases() {
		t.Run(f.name, func(t *testing.T) {
			t.Parallel()

			p := &pagedDirectory{dir: f.directory(5, 100), maxPageSize: 10, omitPagingControl: true}
			server := newFakeLDAPServer(t, p.handle)
			client := newPagedClient(t, server, 10)

			dns, err := f.list(context.Background(), client)
			require.NoError(t, err)
			assert.Equal(t, f.dns(5), dns)
			assert.Len(t, server.recorded(), 1)
		})
	}
}

// A directory that answers sizeLimitExceeded to an unpaged search, as Active
// Directory does above MaxPageSize, but serves the same list paged. This is
// the failure of every release up to 1.19.0 on a directory with more than 1000
// users, with the default page size.
func TestPagedList_ServerLimitsUnpagedSearch(t *testing.T) {
	t.Parallel()

	for _, f := range finderCases() {
		t.Run(f.name, func(t *testing.T) {
			t.Parallel()

			p := &pagedDirectory{dir: f.directory(2500, 100), maxPageSize: 1000}
			server := newFakeLDAPServer(t, p.handle)
			client := newPagedClient(t, server, 0) // the default page size

			dns, err := f.list(context.Background(), client)
			require.NoError(t, err)
			assert.Equal(t, f.dns(2500), dns)
			assert.Equal(t, []uint32{1000, 1000, 1000}, pageSizes(server), "the default page size is 1000")
		})
	}
}

// A server that limits the whole paged search (OpenLDAP, size.prtotal) ends it
// with sizeLimitExceeded; the call fails and does not return the entries read
// before.
func TestPagedList_TotalLimitStaysAnError(t *testing.T) {
	t.Parallel()

	for _, f := range finderCases() {
		t.Run(f.name, func(t *testing.T) {
			t.Parallel()

			p := &pagedDirectory{dir: f.directory(45, 100), maxPageSize: 10, totalLimit: 25}
			server := newFakeLDAPServer(t, p.handle)
			client := newPagedClient(t, server, 10)

			dns, err := f.list(context.Background(), client)
			require.Error(t, err)
			assert.True(t, ldap.IsErrorWithCode(err, resultSizeLimitExceeded),
				"the error is the server's sizeLimitExceeded: %v", err)
			assert.Empty(t, dns, "a list cut short by the server's limit is not returned")
		})
	}
}

// Cancelling the context between two pages ends the call with the context's
// error and tells the server to drop the search: a request for zero entries
// that carries the cookie of the page that was not read.
func TestPagedList_CancelSendsAbandon(t *testing.T) {
	old := searchResponseGrace
	searchResponseGrace = 2 * time.Second
	t.Cleanup(func() { searchResponseGrace = old })

	for _, f := range finderCases() {
		t.Run(f.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			t.Cleanup(cancel)

			p := &pagedDirectory{dir: f.directory(25, 100), maxPageSize: 10}
			p.onPage = func(fakeSearch) { cancel() } // the first page is on its way
			server := newFakeLDAPServer(t, p.handle)
			client := newPagedClient(t, server, 10)

			_, err := f.list(ctx, client)
			require.ErrorIs(t, err, context.Canceled)

			searches := server.recorded()
			require.Len(t, searches, 2, "the first page and the abandon request, no second page")
			assert.Equal(t, uint32(10), searches[0].paging.PagingSize)
			require.NotNil(t, searches[1].paging)
			assert.Equal(t, uint32(0), searches[1].paging.PagingSize)
			assert.Equal(t, "10", string(searches[1].paging.Cookie))
			assert.Equal(t, searches[0].conn, searches[1].conn)
		})
	}
}

// A page slower than searchResponseGrace is not read: the call returns the
// context error near the deadline and no abandon request is sent, so the
// server's paged cursor stays open. This is the documented trade-off.
func TestPagedList_CancelWithSlowPageSendsNoAbandon(t *testing.T) {
	old := searchResponseGrace
	searchResponseGrace = 100 * time.Millisecond
	t.Cleanup(func() { searchResponseGrace = old })

	for _, f := range finderCases() {
		t.Run(f.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			t.Cleanup(cancel)

			p := &pagedDirectory{dir: f.directory(25, 100), maxPageSize: 10}
			p.onPage = func(fakeSearch) {
				cancel()
				time.Sleep(400 * time.Millisecond)
			}
			server := newFakeLDAPServer(t, p.handle)
			client := newPagedClient(t, server, 10)

			start := time.Now()
			_, err := f.list(ctx, client)
			require.ErrorIs(t, err, context.Canceled)
			assert.Less(t, time.Since(start), 2*time.Second,
				"the call should end near the cancellation, not wait for the slow page")

			searches := server.recorded()
			require.Len(t, searches, 1, "no abandon request when the page misses the grace period")
			assert.Equal(t, uint32(10), searches[0].paging.PagingSize)
		})
	}
}

// countFollowUps returns the number of searches that are not pages, asserting
// that each names dn and that all searches ran on one connection.
func countFollowUps(t *testing.T, searches []fakeSearch, dn string) int {
	t.Helper()
	followUps := 0
	for _, s := range searches {
		assert.Equal(t, searches[0].conn, s.conn, "all searches of the list ran on one connection")
		if s.paging == nil {
			followUps++
			assert.Equal(t, dn, s.base)
		}
	}
	return followUps
}

// listRanged calls the finder and returns memberOf, and for groups member, of
// the 13th entry, the one the test ranges.
func listRanged(t *testing.T, client *LDAP, finder string) (memberOf, members []string) {
	t.Helper()
	switch finder {
	case "FindUsers":
		users, err := client.FindUsers()
		require.NoError(t, err)
		require.Len(t, users, 25)
		return users[12].Groups, nil
	case "FindGroups":
		groups, err := client.FindGroups()
		require.NoError(t, err)
		require.Len(t, groups, 25)
		return groups[12].MemberOf, groups[12].Members
	default:
		computers, err := client.FindComputers()
		require.NoError(t, err)
		require.Len(t, computers, 25)
		return computers[12].Groups, nil
	}
}

// A server that never answers the abandon request must not keep the finder
// from returning: the wait for that answer is bounded. Not parallel, because
// it sets abandonTimeout.
func TestPagedList_AbandonWaitIsBounded(t *testing.T) {
	old := abandonTimeout
	abandonTimeout = 100 * time.Millisecond
	t.Cleanup(func() { abandonTimeout = old })

	for _, f := range finderCases() {
		t.Run(f.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			t.Cleanup(cancel)

			block := make(chan struct{})
			p := &pagedDirectory{dir: f.directory(25, 100), maxPageSize: 10}
			p.onPage = func(fakeSearch) { cancel() }
			server := newFakeLDAPServer(t, func(req fakeSearch) fakeResult {
				if req.paging != nil && req.paging.PagingSize == 0 {
					<-block // the abandon request is never answered
				}
				return p.handle(req)
			})
			client := newPagedClient(t, server, 10)
			t.Cleanup(func() { close(block) })

			done := make(chan error, 1)
			go func() {
				_, err := f.list(ctx, client)
				done <- err
			}()

			select {
			case err := <-done:
				require.ErrorIs(t, err, context.Canceled)
			case <-time.After(5 * time.Second):
				t.Fatal("the finder waited for the answer to the abandon request")
			}
		})
	}
}

// Active Directory ranges memberOf and member of an entry on a later page; the
// follow-up requests run on the connection of that page.
func TestPagedList_RangesOnLaterPages(t *testing.T) {
	t.Parallel()

	for _, f := range finderCases() {
		t.Run(f.name, func(t *testing.T) {
			t.Parallel()

			dir := f.directory(25, 10)
			// The 12th entry, on the second page, is in 25 groups.
			late := f.dn(12)
			dir.entries[late]["memberOf"] = groupDNs(25)
			if f.name == "FindGroups" {
				dir.entries[late]["member"] = memberDNs(25)
			}

			p := &pagedDirectory{dir: dir, maxPageSize: 10}
			server := newFakeLDAPServer(t, p.handle)
			client := newPagedClient(t, server, 10)

			memberOf, members := listRanged(t, client, f.name)
			if f.name == "FindGroups" {
				assert.Equal(t, memberDNs(25), members)
			}
			assert.Equal(t, groupDNs(25), memberOf)

			assert.Positive(t, countFollowUps(t, server.recorded(), late))
		})
	}
}

// A range follow-up that fails ends the call with that error and abandons the
// paged search.
func TestPagedList_RangeFailureAbandons(t *testing.T) {
	t.Parallel()

	f := finderCases()[0]
	dir := f.directory(25, 10)
	late := f.dn(12)
	dir.entries[late]["memberOf"] = groupDNs(25)

	p := &pagedDirectory{dir: dir, maxPageSize: 10}
	server := newFakeLDAPServer(t, func(req fakeSearch) fakeResult {
		if len(req.attributes) == 1 && req.attributes[0] == "memberOf;range=10-*" {
			return fakeResult{entries: []fakeEntry{{dn: late}}} // no form of the attribute
		}
		return p.handle(req)
	})
	client := newPagedClient(t, server, 10)

	users, err := client.FindUsers()
	require.ErrorIs(t, err, errAttributeRange)
	assert.Empty(t, users)

	last := server.recorded()[len(server.recorded())-1]
	require.NotNil(t, last.paging)
	assert.Equal(t, uint32(0), last.paging.PagingSize)
	assert.Equal(t, "20", string(last.paging.Cookie), "the cookie of the page after the one that failed")
}
