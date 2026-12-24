package ldap

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/go-ldap/ldap/v3"
)

// defaultSearchPageSize is the page size of the list searches when
// Config.SearchPageSize is zero. It is Active Directory's default
// MaxPageSize, the most entries a domain controller returns for one page or
// for an unpaged search.
const defaultSearchPageSize uint32 = 1000

// abandonTimeout bounds the wait for the answer to the request that abandons a
// paged search, for a caller whose context lasts longer or has no deadline.
// go-ldap has no default request timeout, so without a bound a server that
// never answers would keep the finder from returning the error it is already
// returning.
var abandonTimeout = 5 * time.Second

func (l *LDAP) searchPageSize() uint32 {
	if l.config.SearchPageSize > 0 {
		return l.config.SearchPageSize
	}
	return defaultSearchPageSize
}

// searchPagedWithRanges runs req through search as a paged search (RFC 2696)
// and follows the server's cookie until the last page. In every entry it
// completes each attribute in ranged that Active Directory split into ranges
// (see completeRanges), on c, before it requests the next page.
//
// Active Directory answers an unpaged search, or a page, with at most
// MaxPageSize entries and sizeLimitExceeded; paging is how a list longer than
// that is read. A server that applies a limit to the whole paged search, as
// OpenLDAP does with size.prtotal, ends it with sizeLimitExceeded, and that is
// returned as an error rather than as the entries read so far.
//
// When ctx ends between two pages, or completing an entry's ranges fails, the
// paged search is abandoned with a request for zero entries that carries the
// last cookie, so the server can release it. searchAbandon bounds the wait for
// that request's answer.
func (l *LDAP) searchPagedWithRanges(ctx context.Context, operation string, c *ldap.Conn, search searchFunc, req *ldap.SearchRequest, ranged ...string) (*ldap.SearchResult, error) {
	paging := ldap.NewControlPaging(l.searchPageSize())
	req.Controls = append(req.Controls, paging)
	abandon := func(req *ldap.SearchRequest) (*ldap.SearchResult, error) {
		return searchAbandon(ctx, c, req)
	}
	return l.searchPages(ctx, operation, search, abandon, req, paging, ranged)
}

// searchAbandon sends req, the request that abandons a paged search, on c and
// waits for its answer until ctx ends, but at most abandonTimeout. When ctx has
// already ended the request still goes out, and its answer gets
// searchResponseGrace. It is searchWithContext with a timeout, so it reports a
// closing connection as an error.
//
// A server that lets abandonTimeout pass gets its connection closed: that
// releases the paged search as well, and the pool's health check would wait
// for the same silent server when the connection is handed back.
func searchAbandon(ctx context.Context, c *ldap.Conn, req *ldap.SearchRequest) (*ldap.SearchResult, error) {
	bounded, cancel := context.WithTimeout(ctx, abandonTimeout)
	defer cancel()
	result, err := searchWithContext(bounded, c, req)
	if ctx.Err() == nil && errors.Is(err, context.DeadlineExceeded) {
		_ = closeBounded(c)
	}
	return result, err
}

// searchPages runs the paged search req, whose controls hold paging, through
// search, and abandons it through abandon. See searchPagedWithRanges.
func (l *LDAP) searchPages(ctx context.Context, operation string, search, abandon searchFunc, req *ldap.SearchRequest, paging *ldap.ControlPaging, ranged []string) (*ldap.SearchResult, error) {
	result := &ldap.SearchResult{}
	for {
		page, err := search(req)
		if err != nil {
			// If the context ended while this page was on the wire, a page
			// with its cookie may still have arrived: abandon it as between
			// two pages. Otherwise the server ended the search with this
			// answer, so there is nothing left to abandon.
			if ctx.Err() != nil && page != nil {
				l.abandonPagedSearch(operation, abandon, req, paging, pagingCookie(page))
			}
			return nil, err
		}
		cookie := pagingCookie(page)

		for _, entry := range page.Entries {
			for _, name := range ranged {
				if err := l.completeRanges(ctx, operation, search, entry, name, nil); err != nil {
					l.abandonPagedSearch(operation, abandon, req, paging, cookie)
					return nil, err
				}
			}
		}
		result.Entries = append(result.Entries, page.Entries...)

		if len(cookie) == 0 {
			return result, nil
		}
		if err := ctx.Err(); err != nil {
			l.abandonPagedSearch(operation, abandon, req, paging, cookie)
			return nil, err
		}
		paging.SetCookie(cookie)
	}
}

// pagingCookie returns the cookie of the paging control in page; it is empty
// on the last page and when the server sent no paging control, which a server
// that does not support paging omits.
func pagingCookie(page *ldap.SearchResult) []byte {
	if control, ok := ldap.FindControl(page.Controls, ldap.ControlTypePaging).(*ldap.ControlPaging); ok {
		return control.Cookie
	}
	return nil
}

// abandonPagedSearch tells the server that the paged search whose next page
// cookie names is not continued: RFC 2696 asks for the same request with a
// page size of zero and that cookie. A failure is logged and otherwise
// ignored, since the caller is already returning another error.
func (l *LDAP) abandonPagedSearch(operation string, abandon searchFunc, req *ldap.SearchRequest, paging *ldap.ControlPaging, cookie []byte) {
	if len(cookie) == 0 {
		return
	}
	paging.PagingSize = 0
	paging.SetCookie(cookie)
	if _, err := abandon(req); err != nil {
		l.logger.Debug("paged_search_abandon_failed",
			slog.String("operation", operation),
			slog.String("error", err.Error()))
	}
}
