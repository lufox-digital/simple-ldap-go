package ldap

import (
	"context"
	"testing"
	"time"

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

// newCutAnswerServer starts a server that answers a search with two entries, of
// which bigGroupDN has a ranged member attribute, and then the result code. It
// completes the range.
func newCutAnswerServer(t *testing.T, code uint16) *fakeLDAPServer {
	t.Helper()
	dir := rangedEntries()
	return newFakeLDAPServer(t, func(req fakeSearch) fakeResult {
		if req.scope == int64(ldap.ScopeBaseObject) {
			return dir.handle(req)
		}
		return fakeResult{
			entries:    []fakeEntry{dir.entry(groupADN, req.attributes), dir.entry(bigGroupDN, req.attributes)},
			resultCode: int64(code),
		}
	})
}

// recordMembers returns seq, and the members of bigGroupDN once seq has yielded
// it.
func recordMembers(seq func(func(*ldap.Entry, error) bool)) (recorded func(func(*ldap.Entry, error) bool), members *[]string) {
	members = new([]string)
	return func(yield func(*ldap.Entry, error) bool) {
		seq(func(entry *ldap.Entry, err error) bool {
			if entry != nil && entry.DN == bigGroupDN {
				*members = entry.GetAttributeValues("member")
			}
			return yield(entry, err)
		})
	}, members
}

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

				client := newFakeClient(t, newCutAnswerServer(t, tt.code), nil)
				seq, members := recordMembers(iterate(context.Background(), client, subtreeRequest("cn", "member")))
				steps, errs := drainSteps(seq)
				assert.Equal(t, tt.want, steps)
				require.Len(t, errs, 1)
				assert.True(t, ldap.IsErrorWithCode(errs[0], tt.code), "got %v", errs[0])
				if len(tt.want) > 1 {
					assert.Equal(t, memberDNs(25), *members, "a ranged entry of the cut answer is completed")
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

// An error answer that arrives within the grace period after the context has
// ended does not replace the context's error, and no entry follows it. Not
// parallel, because it sets searchResponseGrace.
func TestSearchIters_ErrorAnswerAfterTheContextEnded(t *testing.T) {
	old := searchResponseGrace
	searchResponseGrace = 2 * time.Second
	t.Cleanup(func() { searchResponseGrace = old })

	iterators := entryIterators()
	iterators["GroupMembersIter"] = func(ctx context.Context, l *LDAP, _ *ldap.SearchRequest) func(func(*ldap.Entry, error) bool) {
		return func(yield func(*ldap.Entry, error) bool) {
			for member, err := range l.GroupMembersIter(ctx, bigGroupDN) {
				if !yield(&ldap.Entry{DN: member}, err) {
					return
				}
			}
		}
	}
	entries := []fakeEntry{rangedEntries().entry(groupADN, []string{"cn"})}
	answers := map[string]fakeResult{
		"limit with entries":    {entries: entries, resultCode: ldap.LDAPResultTimeLimitExceeded},
		"limit without entries": {resultCode: ldap.LDAPResultSizeLimitExceeded},
		"other result code":     {entries: entries, resultCode: ldap.LDAPResultBusy},
	}
	for name, iterate := range iterators {
		for answerName, answer := range answers {
			t.Run(name+"/"+answerName, func(t *testing.T) {
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				server := newFakeLDAPServer(t, func(fakeSearch) fakeResult {
					cancel()
					time.Sleep(100 * time.Millisecond) // the client notices the end first
					return answer
				})
				client := newFakeClient(t, server, nil)

				steps, errs := drainSteps(iterate(ctx, client, subtreeRequest("cn")))
				assert.Equal(t, []string{"error"}, steps)
				require.Len(t, errs, 1)
				assert.ErrorIs(t, errs[0], context.Canceled)
			})
		}
	}
}

// An error that arrives after the context has ended keeps the entries that
// came before it, on both ways out of the grace period.
func TestFinishAfterContext_ErrorKeepsTheResult(t *testing.T) {
	t.Parallel()

	for name, delay := range map[string]time.Duration{"within the grace period": 0, "after it": 2 * searchResponseGrace} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			page := &ldap.SearchResult{Entries: []*ldap.Entry{{DN: groupADN}}}
			limit := ldap.NewError(ldap.LDAPResultTimeLimitExceeded, context.DeadlineExceeded)
			done := make(chan searchOutcome, 1)
			time.AfterFunc(delay, func() { done <- searchOutcome{result: page, err: limit} })

			got, err := finishAfterContext(ctx, done, func() {})
			assert.Same(t, page, got)
			assert.Equal(t, limit, err)
		})
	}
}
