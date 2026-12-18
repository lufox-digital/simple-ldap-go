package ldap

import (
	"context"
	"time"

	"github.com/go-ldap/ldap/v3"
)

// modifyWithContext runs one modify that ends when ctx ends, not when the
// server decides to answer.
//
// go-ldap's Conn.Modify takes no context and waits until the answer arrives
// or the connection breaks (v3.4.15, modify.go). A context that has ended
// before the call sends nothing. Otherwise the modify runs in its own
// goroutine; when ctx ends first, an answer already on its way gets
// searchResponseGrace to arrive, as in searchWithContext, and the call then
// returns ctx's error. The request stays on the wire: the server may still
// apply it, and the goroutine ends with its late answer or when the
// connection closes.
func modifyWithContext(ctx context.Context, c *ldap.Conn, req *ldap.ModifyRequest) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	done := make(chan error, 1)
	go func() {
		done <- c.Modify(req)
	}()

	select {
	case err := <-done:
		return err
	case <-ctx.Done():
	}

	timer := time.NewTimer(searchResponseGrace)
	defer timer.Stop()
	select {
	case err := <-done:
		return err
	case <-timer.C:
		return ctx.Err()
	}
}
