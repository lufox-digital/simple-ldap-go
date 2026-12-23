package ldap

import (
	"context"
	"time"

	"github.com/go-ldap/ldap/v3"
)

// writeWithContext runs write, one add, modify, delete or password change on a
// connection, and ends when ctx ends, not when the server decides to answer.
//
// The write methods of go-ldap's Conn take no context and wait until the
// answer arrives or the connection breaks (v3.4.15). A context that has ended
// before the call sends nothing. Otherwise the write runs in its own
// goroutine; when ctx ends first, an answer already on its way gets
// searchResponseGrace to arrive, as in searchWithContext, and the call then
// returns ctx's error. The request stays on the wire: the server may still
// apply it, and the goroutine ends with its late answer or when the
// connection closes, which releaseConnectionContext does.
func writeWithContext(ctx context.Context, write func() error) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	done := make(chan error, 1)
	go func() {
		done <- write()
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

// modifyWithContext is Conn.Modify through writeWithContext.
func modifyWithContext(ctx context.Context, c *ldap.Conn, req *ldap.ModifyRequest) error {
	return writeWithContext(ctx, func() error { return c.Modify(req) })
}

// addWithContext is Conn.Add through writeWithContext.
func addWithContext(ctx context.Context, c *ldap.Conn, req *ldap.AddRequest) error {
	return writeWithContext(ctx, func() error { return c.Add(req) })
}

// deleteWithContext is Conn.Del through writeWithContext.
func deleteWithContext(ctx context.Context, c *ldap.Conn, req *ldap.DelRequest) error {
	return writeWithContext(ctx, func() error { return c.Del(req) })
}
