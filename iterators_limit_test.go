package ldap

import (
	"context"
	"testing"

	"github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The tests below cover SearchIter and SearchPagedIter when a time, size or
// administrative limit cuts a search short: the entries the server sent before
// that result reach the caller, and the limit's error comes last.

// drainSteps lists what an entry iterator yields, in order: the DN of an
// entry, or "error".
func drainSteps(seq func(func(*ldap.Entry, error) bool)) (steps []string, errs []error) {
	for entry, err := range seq {
		if err != nil {
			steps = append(steps, "error")
			errs = append(errs, err)
			continue
		}
		steps = append(steps, entry.DN)
	}
	return steps, errs
}

// entryIterators are the two iterators that yield entries, with pages of two.
func entryIterators() map[string]func(context.Context, *LDAP, *ldap.SearchRequest) func(func(*ldap.Entry, error) bool) {
	return map[string]func(context.Context, *LDAP, *ldap.SearchRequest) func(func(*ldap.Entry, error) bool){
		"SearchIter": func(ctx context.Context, l *LDAP, req *ldap.SearchRequest) func(func(*ldap.Entry, error) bool) {
			return l.SearchIter(ctx, req)
		},
		"SearchPagedIter": func(ctx context.Context, l *LDAP, req *ldap.SearchRequest) func(func(*ldap.Entry, error) bool) {
			return l.SearchPagedIter(ctx, req, 2)
		},
	}
}

const (
	groupADN = "CN=a,OU=Groups,DC=example,DC=com"
	groupCDN = "CN=c,OU=Groups,DC=example,DC=com"
)

// A server sends the entries it found before the result that names the limit,
// so they are yielded first and the error last. Any other result code yields
// the error alone.
func TestSearchIters_ResultCodeAfterEntries(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		code uint16
		want []string
	}{
		{"timeLimitExceeded", ldap.LDAPResultTimeLimitExceeded, []string{groupADN, bigGroupDN, "error"}},
		{"sizeLimitExceeded", ldap.LDAPResultSizeLimitExceeded, []string{groupADN, bigGroupDN, "error"}},
		{"adminLimitExceeded", ldap.LDAPResultAdminLimitExceeded, []string{groupADN, bigGroupDN, "error"}},
		{"busy", ldap.LDAPResultBusy, []string{"error"}},
	}
	for _, tt := range tests {
		for name, iterate := range entryIterators() {
			t.Run(tt.name+"/"+name, func(t *testing.T) {
				t.Parallel()

				dir := rangedEntries()
				server := newFakeLDAPServer(t, func(req fakeSearch) fakeResult {
					if req.scope == int64(ldap.ScopeBaseObject) {
						return dir.handle(req)
					}
					return fakeResult{
						entries:    []fakeEntry{dir.entry(groupADN, req.attributes), dir.entry(bigGroupDN, req.attributes)},
						resultCode: int64(tt.code),
					}
				})
				client := newFakeClient(t, server, nil)

				var members []string
				seq := iterate(context.Background(), client, subtreeRequest("cn", "member"))
				steps, errs := drainSteps(func(yield func(*ldap.Entry, error) bool) {
					seq(func(entry *ldap.Entry, err error) bool {
						if entry != nil && entry.DN == bigGroupDN {
							members = entry.GetAttributeValues("member")
						}
						return yield(entry, err)
					})
				})
				assert.Equal(t, tt.want, steps)
				require.Len(t, errs, 1)
				assert.True(t, ldap.IsErrorWithCode(errs[0], tt.code), "got %v", errs[0])
				if len(tt.want) > 1 {
					assert.Equal(t, memberDNs(25), members, "a ranged entry of the cut answer is completed")
				}
			})
		}
	}
}

// The limit can end a later page: the entries of that page arrive as well,
// and the server is not asked for more, since it has ended the search.
func TestSearchPagedIter_LimitOnALaterPage(t *testing.T) {
	t.Parallel()

	p := &pagedDirectory{dir: finderCases()[0].directory(9, 100), maxPageSize: 2, totalLimit: 3}
	server := newFakeLDAPServer(t, p.handle)
	client := newFakeClient(t, server, nil)

	steps, errs := drainSteps(client.SearchPagedIter(context.Background(), subtreeRequest("cn"), 2))
	assert.Equal(t, append(finderCases()[0].dns(3), "error"), steps)
	require.Len(t, errs, 1)
	assert.True(t, ldap.IsErrorWithCode(errs[0], ldap.LDAPResultSizeLimitExceeded), "got %v", errs[0])
	assert.Equal(t, []string{"/page", "2/page"}, pagedRequests(server))
}

// A caller that stops within a cut answer is not called again.
func TestSearchIters_StopWithinALimitedAnswer(t *testing.T) {
	t.Parallel()

	for name, iterate := range entryIterators() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			dir := rangedEntries()
			server := newFakeLDAPServer(t, func(req fakeSearch) fakeResult {
				return fakeResult{
					entries:    []fakeEntry{dir.entry(groupADN, req.attributes), dir.entry(groupCDN, req.attributes)},
					resultCode: ldap.LDAPResultTimeLimitExceeded,
				}
			})
			client := newFakeClient(t, server, nil)

			calls := 0
			for _, err := range iterate(context.Background(), client, subtreeRequest("cn")) {
				require.NoError(t, err)
				calls++
				break
			}
			assert.Equal(t, 1, calls)
		})
	}
}

// With EnforceSizeLimit the client ends the search itself; the entries up to
// the limit arrive before the error, as Conn.Search returns them.
func TestSearchIters_EnforcedSizeLimitYieldsTheEntries(t *testing.T) {
	t.Parallel()

	for name, iterate := range entryIterators() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			dir := rangedEntries()
			server := newFakeLDAPServer(t, func(req fakeSearch) fakeResult {
				return fakeResult{entries: []fakeEntry{
					dir.entry(groupADN, req.attributes), dir.entry(groupCDN, req.attributes),
				}}
			})
			client := newFakeClient(t, server, nil)

			req := subtreeRequest("cn")
			req.SizeLimit = 1
			req.EnforceSizeLimit = true
			steps, errs := drainSteps(iterate(context.Background(), client, req))
			assert.Equal(t, []string{groupADN, "error"}, steps)
			require.Len(t, errs, 1)
			assert.ErrorIs(t, errs[0], ldap.ErrSizeLimitExceeded)
		})
	}
}
