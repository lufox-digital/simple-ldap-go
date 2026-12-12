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
// yields the following ones until the last.
func (l *LDAP) GroupMembersIter(ctx context.Context, groupDN string) iter.Seq2[string, error] {
	return func(yield func(string, error) bool) {
		var (
			rangedDN  string
			nextRange int
			moreRange bool
		)

		searchRequest := ldap.NewSearchRequest(
			groupDN,
			ldap.ScopeBaseObject,
			ldap.NeverDerefAliases, 0, 0, false,
			"(objectClass=*)",
			[]string{"member", "memberUid", "uniqueMember"},
			nil,
		)

		for entry, err := range l.SearchIter(ctx, searchRequest) {
			if err != nil {
				yield("", err)
				return
			}

			memberRange, err := readAttributeRange(entry, "member")
			if err != nil {
				yield("", err)
				return
			}
			if memberRange.more {
				rangedDN, nextRange, moreRange = entry.DN, memberRange.next, true
			}

			// Yield each member
			members := append(
				memberRange.values,
				entry.GetAttributeValues("memberUid")...,
			)
			members = append(members, entry.GetAttributeValues("uniqueMember")...)

			for _, member := range members {
				// Check for context cancellation
				select {
				case <-ctx.Done():
					yield("", ctx.Err())
					return
				default:
				}

				if !yield(member, nil) {
					return
				}
			}
		}

		if moreRange {
			l.yieldMemberRanges(ctx, rangedDN, nextRange, yield)
		}
	}
}

// yieldMemberRanges requests the member ranges of dn from next on and yields
// each member, for GroupMembersIter. It is called after SearchIter has
// released its connection, so taking one here cannot wait on a pool whose
// only connection the iterator still holds.
func (l *LDAP) yieldMemberRanges(ctx context.Context, dn string, next int, yield func(string, error) bool) {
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

	stopped := false
	var cancelled error
	err = followAttributeRanges(ctx, conn.Search, dn, "member", next, func(values []string) bool {
		for _, member := range values {
			if cancelled = ctx.Err(); cancelled != nil {
				return false
			}
			if !yield(member, nil) {
				stopped = true
				return false
			}
		}
		return true
	})
	if err == nil {
		err = cancelled
	}
	if err != nil && !stopped {
		yield("", err)
	}
}
