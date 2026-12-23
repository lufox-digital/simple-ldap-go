package ldap

import (
	"context"
	"iter"
	"log/slog"
	"slices"

	"github.com/go-ldap/ldap/v3"
)

// SearchIter performs an LDAP search and returns an iterator over the results.
// This allows for memory-efficient processing of large result sets.
// The iterator supports early termination by the caller.
// If circuit breaker is configured, it provides fast failure when LDAP is down.
//
// The search ends when ctx ends, also while the server has not answered yet;
// the iterator then yields ctx.Err(). An attribute that Active Directory
// returned in ranges ("member;range=0-1499") is completed on the same
// connection before its entry is yielded, so an entry carries the whole value
// list under the plain attribute name. A failed follow-up is yielded as an
// error, which names the entry, instead of that entry, and the iteration goes
// on with the next entry: a group deleted between the search and its
// follow-up, or a busy or time-limited answer, costs that one entry, and the
// caller decides whether to stop. The iteration ends after the error when ctx
// has ended or the connection is lost, since every later follow-up would fail
// the same way. Attributes the request itself names with a range option are
// passed through unchanged, and so is every entry of a request that carries a
// control the follow-ups do not repeat (see followUpControls), such as ASQ or
// DirSync.
func (l *LDAP) SearchIter(ctx context.Context, searchRequest *ldap.SearchRequest) iter.Seq2[*ldap.Entry, error] {
	return func(yield func(*ldap.Entry, error) bool) {
		// Get connection with circuit breaker protection
		conn, err := l.GetConnectionProtectedContext(ctx)
		if err != nil {
			yield(nil, err)
			return
		}
		defer l.releaseIteratorConnection(ctx, "SearchIter", conn)

		// Perform the search
		search := boundedSearch(ctx, conn)
		result, err := search(searchRequest)
		if err != nil {
			yield(nil, err)
			return
		}

		// Iterate over entries
		for _, entry := range result.Entries {
			// Check for context cancellation
			select {
			case <-ctx.Done():
				yield(nil, ctx.Err())
				return
			default:
			}

			if !l.yieldCompletedEntry(ctx, conn, search, searchRequest, entry, yield) {
				return
			}
		}
	}
}

// yieldCompletedEntry completes the ranges of entry and yields it, or yields
// the follow-up's error, which names the entry, in its place. It reports
// whether SearchIter goes on: not when the caller stopped, and not after an
// error when the connection or ctx is gone.
func (l *LDAP) yieldCompletedEntry(ctx context.Context, conn *ldap.Conn, search searchFunc,
	req *ldap.SearchRequest, entry *ldap.Entry, yield func(*ldap.Entry, error) bool) bool {
	if err := l.completeEntryRanges(ctx, "SearchIter", search, req, entry); err != nil {
		return yield(nil, err) && !rangeErrorEndsSearch(ctx, conn, err)
	}
	return yield(entry, nil)
}

// SearchPagedIter performs a paged LDAP search and returns an iterator.
// This is more memory-efficient for very large result sets as it fetches
// results in chunks from the server.
// If circuit breaker is configured, it provides fast failure when LDAP is down.
//
// Each page ends when ctx ends, as SearchIter does, and Active Directory
// ranges are completed in the same way, including how a failed follow-up is
// yielded. When ctx ends between two pages, or a follow-up fails because ctx
// ended or the connection was lost, the paged search is abandoned on the
// server with a request for zero entries that carries the last cookie, as the
// list finders do; the call waits at most 5 seconds for that request's answer.
// A caller that stops the loop before the last page, at an entry or at an
// error, gets the same: the paged search is abandoned before the iterator
// returns. The pages carry the request's controls followed by the
// iterator's paging control, on a copy, so searchRequest is unchanged when
// the iterator returns.
func (l *LDAP) SearchPagedIter(ctx context.Context, searchRequest *ldap.SearchRequest, pageSize uint32) iter.Seq2[*ldap.Entry, error] {
	return func(yield func(*ldap.Entry, error) bool) {
		// Get connection with circuit breaker protection
		conn, err := l.GetConnectionProtectedContext(ctx)
		if err != nil {
			yield(nil, err)
			return
		}
		defer l.releaseIteratorConnection(ctx, "SearchPagedIter", conn)

		// The pages go out on a copy: the caller's controls followed by the
		// paging control, which the iterator advances and the abandon sets
		// to size 0, so the caller's request is unchanged on return. A
		// paging control of the caller's is replaced.
		pagingControl := ldap.NewControlPaging(pageSize)
		pagedRequest := *searchRequest
		pagedRequest.Controls = append(slices.DeleteFunc(slices.Clone(searchRequest.Controls), func(c ldap.Control) bool {
			return c.GetControlType() == ldap.ControlTypePaging
		}), pagingControl)
		search := boundedSearch(ctx, conn)
		abandon := func(req *ldap.SearchRequest) (*ldap.SearchResult, error) {
			return searchBounded(conn, req, abandonTimeout)
		}
		// quit abandons the paged search at cookie; a caller that stops
		// before the last page leaves no search open on the pooled
		// connection.
		quit := func(cookie []byte) {
			l.abandonPagedSearch("SearchPagedIter", abandon, &pagedRequest, pagingControl, cookie)
		}
		// stop abandons the paged search at cookie and yields err.
		stop := func(cookie []byte, err error) {
			quit(cookie)
			yield(nil, err)
		}

		var cookie []byte
		for {
			// Check for context cancellation before each page
			if err := ctx.Err(); err != nil {
				stop(cookie, err)
				return
			}

			response, err := search(&pagedRequest)
			if err != nil {
				// A page that arrived as the context ended still carries
				// the cookie the server needs to drop the search.
				if ctx.Err() != nil && response != nil {
					stop(pagingCookie(response), err)
					return
				}
				yield(nil, err)
				return
			}
			cookie = pagingCookie(response)

			// Yield entries from this page
			for _, entry := range response.Entries {
				// Check for context cancellation
				if err := ctx.Err(); err != nil {
					stop(cookie, err)
					return
				}

				if err := l.completeEntryRanges(ctx, "SearchPagedIter", search, searchRequest, entry); err != nil {
					if rangeErrorEndsSearch(ctx, conn, err) {
						stop(cookie, err)
						return
					}
					if !yield(nil, err) {
						quit(cookie)
						return
					}
					continue
				}

				if !yield(entry, nil) {
					// Caller terminated iteration early
					quit(cookie)
					return
				}
			}

			// An empty cookie, or no paging control at all, ends the search.
			if len(cookie) == 0 {
				return
			}
			pagingControl.SetCookie(cookie)
		}
	}
}

// GroupMembersIter returns an iterator over group members.
// This efficiently handles large groups without loading all members into memory.
//
// For an Active Directory group above MaxValRange the server returns the
// members in ranges; the iterator yields the first range, then requests and
// yields the following ones on the same connection until the last.
//
// Each search ends when ctx ends, also while the server has not answered yet.
func (l *LDAP) GroupMembersIter(ctx context.Context, groupDN string) iter.Seq2[string, error] {
	return func(yield func(string, error) bool) {
		// The connection is held until the last member range has been read:
		// Active Directory keeps the order of the values consistent only
		// across range requests on one connection.
		conn, err := l.GetConnectionProtectedContext(ctx)
		if err != nil {
			yield("", err)
			return
		}
		defer l.releaseIteratorConnection(ctx, "GroupMembersIter", conn)

		search := boundedSearch(ctx, conn)
		result, err := search(ldap.NewSearchRequest(
			groupDN,
			ldap.ScopeBaseObject,
			ldap.NeverDerefAliases, 0, 0, false,
			"(objectClass=*)",
			[]string{"member", "memberUid", "uniqueMember"},
			nil,
		))
		if err != nil {
			yield("", err)
			return
		}

		for _, entry := range result.Entries {
			if !yieldGroupMembers(ctx, search, entry, yield) {
				return
			}
		}
	}
}

// yieldGroupMembers yields the member, memberUid and uniqueMember values of
// entry for GroupMembersIter, following Active Directory member ranges with
// search. It returns false when iteration has to stop: the caller broke out
// of the loop, the context ended, or an error was yielded.
func yieldGroupMembers(ctx context.Context, search searchFunc, entry *ldap.Entry, yield func(string, error) bool) bool {
	stopped := false
	emit := func(values []string) bool {
		for _, value := range values {
			if err := ctx.Err(); err != nil {
				yield("", err)
				stopped = true
				return false
			}
			if !yield(value, nil) {
				stopped = true
				return false
			}
		}
		return true
	}

	members, err := readInitialRange(entry, "member")
	if err != nil {
		yield("", err)
		return false
	}
	if !emit(members.values) {
		return false
	}
	if members.more {
		err := followAttributeRanges(ctx, search, entry.DN, "member", members.next, nil, emit)
		if stopped {
			return false
		}
		if err != nil {
			yield("", err)
			return false
		}
	}

	return emit(entry.GetEqualFoldAttributeValues("memberUid")) && emit(entry.GetEqualFoldAttributeValues("uniqueMember"))
}

// rangeErrorEndsSearch reports whether a failed range follow-up ends the
// iteration: when ctx has ended or the connection is lost, every later
// follow-up would fail the same way.
func rangeErrorEndsSearch(ctx context.Context, conn *ldap.Conn, err error) bool {
	return ctx.Err() != nil || conn.IsClosing()
}

// releaseIteratorConnection hands an iterator's connection back. When ctx has
// ended, a request the server has not answered may still be on the wire, and
// Put's health check would wait up to its own five seconds on the same
// server, so the connection is closed first: the pool has no call to drop a
// connection, but Put drops one whose health check fails, and a closed
// connection fails it. While ctx is live the connection goes back as usual.
func (l *LDAP) releaseIteratorConnection(ctx context.Context, operation string, conn *ldap.Conn) {
	if ctx.Err() != nil {
		_ = conn.Close()
	}
	if releaseErr := l.ReleaseConnection(conn); releaseErr != nil {
		l.logger.Debug("connection_release_error",
			slog.String("operation", operation),
			slog.String("error", releaseErr.Error()))
	}
}
