package ldap

import (
	"context"
	"errors"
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
// *AttributeRangeError, which names the entry, instead of that entry, and the
// iteration goes on with the next entry: a group deleted between the search
// and its follow-up, or a busy or time-limited answer, costs that one entry,
// and the caller decides whether to stop. When ctx has ended or the connection
// is lost, every later follow-up would fail the same way, so the iteration
// ends after an error that is not an *AttributeRangeError. Attributes the
// request itself names with a range option are passed through unchanged, and so
// is every entry of a request that carries a control the follow-ups do not
// repeat (see followUpControls), such as ASQ or DirSync.
//
// When the search runs into a time, size or administrative limit, the server
// sends the entries it found so far before that result. The iterator yields
// those entries first and the limit's error last. When ctx has ended by then,
// the iterator yields ctx.Err() alone.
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
		err = contextErrorFirst(ctx, err)
		if err != nil && !limitReached(result, err) {
			yield(nil, err)
			return
		}

		goOn, endErr := l.yieldEntries(ctx, "SearchIter", conn, search, searchRequest, result.Entries, yield)
		if goOn {
			endErr = err // the limit that cut the answer short, or nil
		}
		if endErr != nil {
			yield(nil, endErr)
		}
	}
}

// contextErrorFirst returns ctx.Err() in place of err, the error of a search,
// when ctx has ended: the iterators promise the context's error, also when an
// error answer arrives within searchResponseGrace.
func contextErrorFirst(ctx context.Context, err error) error {
	if err != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

// limitReached reports whether a search ended at a limit with result holding
// the entries found until then: the server's time, size or administrative
// limit, or the size limit the client enforces (EnforceSizeLimit).
func limitReached(result *ldap.SearchResult, err error) bool {
	return result != nil && (errors.Is(err, ldap.ErrSizeLimitExceeded) || ldap.IsErrorAnyOf(err,
		ldap.LDAPResultTimeLimitExceeded, ldap.LDAPResultSizeLimitExceeded, ldap.LDAPResultAdminLimitExceeded))
}

// yieldEntries completes the ranges of each entry and yields it, or yields an
// *AttributeRangeError in its place. goOn is false when the iteration has to
// end: with a nil err the caller stopped, otherwise err is the error the
// iterator still has to yield, because ctx or the connection is gone.
func (l *LDAP) yieldEntries(ctx context.Context, operation string, conn *ldap.Conn, search searchFunc,
	req *ldap.SearchRequest, entries []*ldap.Entry, yield func(*ldap.Entry, error) bool) (goOn bool, err error) {
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return false, err
		}

		rangeErr := l.completeEntryRanges(ctx, operation, search, req, entry)
		switch {
		case rangeErr == nil:
			goOn = yield(entry, nil)
		case rangeErrorEndsSearch(ctx, conn):
			return false, rangeErr.Err
		default:
			goOn = yield(nil, rangeErr)
		}
		if !goOn {
			return false, nil
		}
	}
	return true, nil
}

// SearchPagedIter performs a paged LDAP search and returns an iterator.
// This is more memory-efficient for very large result sets as it fetches
// results in chunks from the server.
// If circuit breaker is configured, it provides fast failure when LDAP is down.
//
// Each page ends when ctx ends, as SearchIter does, and Active Directory
// ranges are completed in the same way, including how a failed follow-up is
// yielded. A page that ends at a limit yields its entries before the error,
// also as in SearchIter, and is the last one. When ctx ends between two pages,
// or a follow-up fails because ctx ended or the connection was lost, the paged
// search is abandoned on the server with a request for zero entries that
// carries the last cookie, as the list finders do; the call waits for that
// request's answer until ctx ends, but at most 5 seconds. A caller that stops the loop before the last page, at an entry or at an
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
			return searchAbandon(ctx, conn, req)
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
			err = contextErrorFirst(ctx, err)
			if err != nil && !limitReached(response, err) {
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

			goOn, endErr := l.yieldEntries(ctx, "SearchPagedIter", conn, search, searchRequest, response.Entries, yield)
			if !goOn {
				quit(cookie)
				if endErr != nil {
					yield(nil, endErr)
				}
				return
			}
			if err != nil {
				// An answer cut at a limit has no cookie to go on with.
				yield(nil, err)
				return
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
		if err := contextErrorFirst(ctx, err); err != nil {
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
func rangeErrorEndsSearch(ctx context.Context, conn *ldap.Conn) bool {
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
