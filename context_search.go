package ldap

import (
	"context"

	"github.com/go-ldap/ldap/v3"
)

// searchWithContext runs one search that ends when ctx ends, not when the
// server decides to answer.
//
// go-ldap's Conn.Search waits on the response channel until the answer arrives
// or the connection breaks, and only a request timeout set with SetTimeout
// gives it another way out; the library never set one. Conn.SearchAsync
// selects on ctx while it waits (v3.4.15, response.go), so the call returns as
// soon as the deadline passes and the request is abandoned on the wire.
//
// A request abandoned this way leaves no entry on the dirty read queue: the
// search goroutine finishes its message and the connection can be reused, but
// a late answer for that message id is discarded.
//
// It is used for the searches that carry the caller's context. Searches made
// from methods without a ctx argument still use Conn.Search and are still
// unbounded by a deadline; issue #286 tracks wiring them up.
func searchWithContext(ctx context.Context, c *ldap.Conn, req *ldap.SearchRequest) (*ldap.SearchResult, error) {
	response := c.SearchAsync(ctx, req, 0)

	result := &ldap.SearchResult{}
	for response.Next() {
		result.Entries = append(result.Entries, response.Entry())
		if controls := response.Controls(); len(controls) > 0 {
			result.Controls = append(result.Controls, controls...)
		}
	}
	if err := response.Err(); err != nil {
		return nil, err
	}
	// SearchAsync stops without an error when ctx ends, so the context is the
	// only place the reason is recorded.
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return result, nil
}
