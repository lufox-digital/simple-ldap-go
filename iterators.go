package ldap

import (
	"context"
	"iter"
	"log/slog"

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
// list under the plain attribute name; a failed follow-up is yielded as an
// error instead of the entry. Attributes the request itself names with a range
// option are passed through unchanged.
func (l *LDAP) SearchIter(ctx context.Context, searchRequest *ldap.SearchRequest) iter.Seq2[*ldap.Entry, error] {
	return func(yield func(*ldap.Entry, error) bool) {
		// Get connection with circuit breaker protection
		conn, err := l.GetConnectionProtectedContext(ctx)
		if err != nil {
			yield(nil, err)
			return
		}
		defer func() {
			if releaseErr := l.ReleaseConnection(conn); releaseErr != nil {
				l.logger.Debug("connection_release_error",
					slog.String("operation", "SearchIter"),
					slog.String("error", releaseErr.Error()))
			}
		}()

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

			if err := l.completeEntryRanges(ctx, "SearchIter", search, searchRequest, entry); err != nil {
				yield(nil, err)
				return
			}

			if !yield(entry, nil) {
				// Caller terminated iteration early
				return
			}
		}
	}
}

// SearchPagedIter performs a paged LDAP search and returns an iterator.
// This is more memory-efficient for very large result sets as it fetches
// results in chunks from the server.
// If circuit breaker is configured, it provides fast failure when LDAP is down.
//
// Each page ends when ctx ends, as SearchIter does, and Active Directory
// ranges are completed in the same way. When ctx ends between two pages, or
// completing a range fails, the paged search is abandoned on the server with a
// request for zero entries that carries the last cookie, as the list finders
// do; the call waits at most 5 seconds for that request's answer.
func (l *LDAP) SearchPagedIter(ctx context.Context, searchRequest *ldap.SearchRequest, pageSize uint32) iter.Seq2[*ldap.Entry, error] {
	return func(yield func(*ldap.Entry, error) bool) {
		// Get connection with circuit breaker protection
		conn, err := l.GetConnectionProtectedContext(ctx)
		if err != nil {
			yield(nil, err)
			return
		}
		defer func() {
			if releaseErr := l.ReleaseConnection(conn); releaseErr != nil {
				l.logger.Debug("connection_release_error",
					slog.String("operation", "SearchPagedIter"),
					slog.String("error", releaseErr.Error()))
			}
		}()

		pagingControl := ldap.NewControlPaging(pageSize)
		searchRequest.Controls = []ldap.Control{pagingControl}
		search := boundedSearch(ctx, conn)
		abandon := func(req *ldap.SearchRequest) (*ldap.SearchResult, error) {
			return searchBounded(conn, req, abandonTimeout)
		}
		// stop abandons the paged search at cookie and yields err.
		stop := func(cookie []byte, err error) {
			l.abandonPagedSearch("SearchPagedIter", abandon, searchRequest, pagingControl, cookie)
			yield(nil, err)
		}

		var cookie []byte
		for {
			// Check for context cancellation before each page
			if err := ctx.Err(); err != nil {
				stop(cookie, err)
				return
			}

			response, err := search(searchRequest)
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
					stop(cookie, err)
					return
				}

				if !yield(entry, nil) {
					// Caller terminated iteration early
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
		defer func() {
			if releaseErr := l.ReleaseConnection(conn); releaseErr != nil {
				l.logger.Debug("connection_release_error",
					slog.String("operation", "GroupMembersIter"),
					slog.String("error", releaseErr.Error()))
			}
		}()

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
		err := followAttributeRanges(ctx, search, entry.DN, "member", members.next, emit)
		if stopped {
			return false
		}
		if err != nil {
			yield("", err)
			return false
		}
	}

	return emit(entry.GetAttributeValues("memberUid")) && emit(entry.GetAttributeValues("uniqueMember"))
}
