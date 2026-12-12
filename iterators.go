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
		result, err := conn.Search(searchRequest)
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
		controls := []ldap.Control{pagingControl}

		for {
			// Check for context cancellation before each page
			select {
			case <-ctx.Done():
				yield(nil, ctx.Err())
				return
			default:
			}

			searchRequest.Controls = controls
			response, err := conn.Search(searchRequest)
			if err != nil {
				yield(nil, err)
				return
			}

			// Yield entries from this page
			for _, entry := range response.Entries {
				// Check for context cancellation
				select {
				case <-ctx.Done():
					yield(nil, ctx.Err())
					return
				default:
				}

				if !yield(entry, nil) {
					// Caller terminated iteration early
					return
				}
			}

			// Check for paging control in response
			pagingResult := ldap.FindControl(response.Controls, ldap.ControlTypePaging)
			if ctrl, ok := pagingResult.(*ldap.ControlPaging); ok {
				if len(ctrl.Cookie) == 0 {
					// No more pages
					break
				}
				// Update cookie for next page
				pagingControl.SetCookie(ctrl.Cookie)
			} else {
				// No paging control in response, we're done
				break
			}
		}
	}
}

// GroupMembersIter returns an iterator over group members.
// This efficiently handles large groups without loading all members into memory.
//
// For an Active Directory group above MaxValRange the server returns the
// members in ranges; the iterator yields the first range, then requests and
// yields the following ones on the same connection until the last.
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

		result, err := conn.Search(ldap.NewSearchRequest(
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
			if !yieldGroupMembers(ctx, conn.Search, entry, yield) {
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

	members, err := readAttributeRange(entry, "member")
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
