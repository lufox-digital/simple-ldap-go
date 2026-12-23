package ldap

import (
	"context"
	"errors"
	"time"

	"github.com/go-ldap/ldap/v3"
)

// searchResponseGrace is how long a response already on its way may take to
// arrive after ctx ends. A paged search needs the cookie of that response to
// abandon the search on the server instead of leaving its cursor open.
var searchResponseGrace = 50 * time.Millisecond

// asyncSearcher is the part of *ldap.Conn that searchWithContext uses.
type asyncSearcher interface {
	IsClosing() bool
	SearchAsync(ctx context.Context, searchRequest *ldap.SearchRequest, bufferSize int) ldap.Response
}

type searchOutcome struct {
	result *ldap.SearchResult
	err    error
}

// collectSearchResponse reads all entries, referrals and controls of response.
// A referral carries no entry, so the nil entries SearchAsync yields for a
// referral are skipped rather than appended.
//
// With req.EnforceSizeLimit, an entry beyond req.SizeLimit ends the reading
// with ldap.ErrSizeLimitExceeded, as Conn.Search does for a server that
// ignores the limit.
func collectSearchResponse(response ldap.Response, req *ldap.SearchRequest) searchOutcome {
	result := &ldap.SearchResult{}
	for response.Next() {
		if entry := response.Entry(); entry != nil {
			if req.EnforceSizeLimit && req.SizeLimit > 0 && len(result.Entries) >= req.SizeLimit {
				return searchOutcome{result, ldap.ErrSizeLimitExceeded}
			}
			result.Entries = append(result.Entries, entry)
		}
		if referral := response.Referral(); referral != "" {
			result.Referrals = append(result.Referrals, referral)
		}
		if controls := response.Controls(); len(controls) > 0 {
			result.Controls = append(result.Controls, controls...)
		}
	}
	return searchOutcome{result, response.Err()}
}

// finishAfterContext waits up to searchResponseGrace for an answer already on
// its way when ctx ended. A complete answer is returned with ctx.Err() so a
// paged search can abandon with its cookie. An error answer wins over ctx.Err()
// and comes with the entries before it, as from a search ctx did not end; the
// iterators report ctx.Err() instead (see contextErrorFirst).
func finishAfterContext(ctx context.Context, done <-chan searchOutcome, stop context.CancelFunc) (*ldap.SearchResult, error) {
	timer := time.NewTimer(searchResponseGrace)
	defer timer.Stop()

	select {
	case out := <-done:
		if out.err != nil {
			return out.result, out.err
		}
		return out.result, ctx.Err()
	case <-timer.C:
		stop()
		out := <-done
		if out.err != nil {
			return out.result, out.err
		}
		return out.result, ctx.Err()
	}
}

// boundedSearch returns the search function the *Context finders pass to
// searchWithRanges and searchPagedWithRanges: one search on c that ends when
// ctx ends.
func boundedSearch(ctx context.Context, c *ldap.Conn) searchFunc {
	return func(req *ldap.SearchRequest) (*ldap.SearchResult, error) {
		return searchWithContext(ctx, c, req)
	}
}

// searchWithContext runs one search that ends when ctx ends, not when the
// server decides to answer.
//
// go-ldap's Conn.Search waits on the response channel until the answer arrives
// or the connection breaks, and only a request timeout set with SetTimeout
// gives it another way out; the library never set one. Conn.SearchAsync
// selects on ctx while it waits (v3.4.15, response.go), so the call ends when
// the deadline passes. A response already on its way gets searchResponseGrace
// to arrive so a paged search can read its cookie and abandon the search. No
// AbandonRequest is sent for other searches: the request stays on the wire and
// a late answer for it is discarded.
//
// A request left this way leaves no entry on the dirty read queue: the search
// goroutine finishes its message and the connection can be reused.
//
// A server can answer with a referral instead of, or as well as, entries. A
// referral carries no entry, so it is collected into Referrals and the caller
// sees the same result Conn.Search would have returned.
//
// The DN finders and the Active Directory lookup in FindUserBySAMAccountName
// wrap the error through WrapLDAPError, which makes it match the context's error
// and ErrContextDeadlineExceeded; the other finders return the context's error
// unwrapped. errors.Is with context.DeadlineExceeded finds both.
//
// It is used by the DN searches (FindUserByDN, FindGroupByDN), the object
// searches (FindComputerByDN, FindUserBySAMAccountName,
// FindComputerBySAMAccountName, FindUserByMail) and the list searches
// (FindGroups, FindUsers, FindComputers), and by the iterators SearchIter,
// SearchPagedIter and GroupMembersIter. searchWithRanges and
// searchPagedWithRanges take it too, so the Active Directory range follow-ups
// are bounded by the caller's context. searchAbandon uses it for the request
// that abandons a paged search, with abandonTimeout as a second bound. A
// cancellation while a page is in flight sends an abandon only when the page
// arrives within searchResponseGrace. The other operations that take a ctx
// still call Conn.Search; issue #286 tracks them.
func searchWithContext(ctx context.Context, c asyncSearcher, req *ldap.SearchRequest) (*ldap.SearchResult, error) {
	// A closing connection answers nothing: SearchAsync's goroutine returns
	// without a message, so Next is false and Err is nil, which a caller would
	// read as "no such user" instead of a connection error. The check is
	// repeated after an empty answer, for a connection that started closing
	// in between.
	if c.IsClosing() {
		return nil, ldap.NewError(ldap.ErrorNetwork, errors.New("ldap: connection closed"))
	}

	// The search itself runs on its own context so an answer already on the
	// wire when ctx ends can still be read. finishAfterContext stops it.
	searchCtx, stop := context.WithCancel(context.Background())
	defer stop()

	response := c.SearchAsync(searchCtx, req, 0)
	done := make(chan searchOutcome, 1)
	go func() {
		done <- collectSearchResponse(response, req)
	}()

	select {
	case out := <-done:
		if out.err == nil && len(out.result.Entries) == 0 && len(out.result.Referrals) == 0 &&
			len(out.result.Controls) == 0 && c.IsClosing() {
			// The connection started closing after the check above, and
			// SearchAsync's goroutine returned without sending. go-ldap
			// yields nothing for a SearchResultDone without controls
			// (v3.4.15, decodeSearchResultDone), so an empty answer the
			// server completed and then closed the connection after reads
			// the same and is reported as this error too; a Done with
			// controls, such as a page's paging control, is a result.
			return nil, ldap.NewError(ldap.ErrorNetwork, errors.New("ldap: connection closed"))
		}
		return out.result, out.err
	case <-ctx.Done():
		return finishAfterContext(ctx, done, stop)
	}
}
