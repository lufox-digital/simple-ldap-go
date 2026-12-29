package ldap

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
)

// defaultBindTimeout ends a bind whose context has no deadline: neither the
// caller nor WithTimeout set a limit. It is as long as ldap.DefaultTimeout,
// which bounds a dial when neither Config.DialTimeout nor a dialer is set.
var defaultBindTimeout = 60 * time.Second

// closeWait is how long closeBounded waits for go-ldap to finish a write.
const closeWait = 100 * time.Millisecond

// closeBounded closes conn. Conn.Close waits for go-ldap's writer before it
// closes the socket, and the writer may be blocked on a peer that does not
// read. The request timeout bounds that wait. Conn.Close holds a mutex
// meanwhile, so one close without a limit makes every other close wait too;
// this package therefore closes connections only here.
//
// The limit does not hold when go-ldap's queue is full as well (v3.4.15). That
// takes more than ten requests on one connection that had begun when the writer
// blocked; a later request does not reach the queue. An operation of this
// package has one request at a time on its connection, so only an application
// that sends from many goroutines on one lent connection gets there.
func closeBounded(conn *ldap.Conn) error {
	conn.SetTimeout(closeWait)
	return conn.Close()
}

// setDialTimeout makes config dial with a net.Dialer that gives up after
// timeout. A dial option added later can replace that dialer.
func (config *Config) setDialTimeout(timeout time.Duration) {
	config.dialer = &net.Dialer{Timeout: timeout}
	config.DialOptions = append(config.DialOptions, ldap.DialWithDialer(config.dialer))
}

// dialContext connects to config.Server, with the TLS handshake for ldaps://,
// and gives up when ctx ends.
//
// ldap.DialURL takes no context, so it runs in its own goroutine. When ctx
// ends first, that goroutine closes a connection that is still established.
// It ends with ctx's deadline for a dialer of this package (see dialOptions),
// otherwise with the timeout of the dialer. A cancelled ctx without a deadline
// therefore ends the wait of the caller only: the goroutine and its socket stay
// until the dialer's timeout.
func dialContext(ctx context.Context, config *Config) (*ldap.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	type outcome struct {
		conn *ldap.Conn
		err  error
	}
	done := make(chan outcome)
	go func() {
		conn, err := ldap.DialURL(config.Server, dialOptions(ctx, config)...)
		select {
		case done <- outcome{conn, err}:
		case <-ctx.Done():
			if conn != nil {
				_ = closeBounded(conn)
			}
		}
	}()

	select {
	case out := <-done:
		// The dialer has the same deadline and can notice it before ctx does.
		if deadline, ok := ctx.Deadline(); out.err == nil || !ok || time.Now().Before(deadline) {
			return out.conn, out.err
		}
		<-ctx.Done()
	case <-ctx.Done():
	}
	return nil, fmt.Errorf("connecting to the server: %w", ctx.Err())
}

// dialOptions returns config's dial options after the ones for DialTimeout and
// TLSConfig, which they override, with ctx's deadline on the dialer
// unless the caller supplied one through WithDialOptions or
// Config.DialOptions: go-ldap does not let a caller's dialer be read back.
func dialOptions(ctx context.Context, config *Config) []ldap.DialOpt {
	deadline, _ := ctx.Deadline() // the zero time is no deadline

	fallback := &net.Dialer{Timeout: ldap.DefaultTimeout, Deadline: deadline}
	if config.DialTimeout > 0 {
		fallback.Timeout = config.DialTimeout
	}
	opts := []ldap.DialOpt{ldap.DialWithDialer(fallback)}
	if config.TLSConfig != nil {
		opts = append(opts, ldap.DialWithTLSConfig(config.TLSConfig))
	}
	opts = append(opts, config.DialOptions...) // a later option replaces an earlier one
	if config.dialer != nil && usesDialer(opts, config.dialer) {
		dialer := *config.dialer
		dialer.Deadline = deadline
		opts = append(opts, ldap.DialWithDialer(&dialer))
	}
	return opts
}

// warnUnverifiedCertificate logs when the client does not verify the
// certificate of its ldaps:// server. It cannot tell for a TLS configuration in
// a dial option of the caller, which go-ldap does not let be read back. A
// configuration with a verification function of its own is not reported.
func (l *LDAP) warnUnverifiedCertificate() {
	if !strings.HasPrefix(strings.ToLower(l.config.Server), "ldaps://") {
		return
	}
	opts := dialOptions(context.Background(), l.config)
	for _, candidate := range []struct {
		source    string
		tlsConfig *tls.Config
	}{{"WithTLS", l.config.optionTLS}, {"Config.TLSConfig", l.config.TLSConfig}} {
		if candidate.tlsConfig == nil || !usesTLSConfig(opts, candidate.tlsConfig) {
			continue
		}
		c := candidate.tlsConfig
		if c.InsecureSkipVerify && c.VerifyConnection == nil && c.VerifyPeerCertificate == nil {
			l.logger.Warn("tls_certificate_verification_disabled",
				slog.String("server", l.config.Server),
				slog.String("source", candidate.source),
				slog.String("risk", "InsecureSkipVerify is set: any server that answers at this address is accepted"),
				slog.String("recommendation", "add the CA of the server to RootCAs and unset InsecureSkipVerify"))
		}
		return
	}
}

// usesTLSConfig reports whether a dial with opts uses tlsConfig (see
// usesDialer).
func usesTLSConfig(opts []ldap.DialOpt, tlsConfig *tls.Config) bool {
	var got, want ldap.DialContext
	for _, opt := range opts {
		opt(&got)
	}
	ldap.DialWithDialer(nil)(&got) // compare the TLS configuration only
	ldap.DialWithTLSConfig(tlsConfig)(&want)
	return got == want
}

// usesDialer reports whether a dial with opts uses dialer. The fields of
// ldap.DialContext are not exported, but two of its values can be compared.
func usesDialer(opts []ldap.DialOpt, dialer *net.Dialer) bool {
	var got, want ldap.DialContext
	for _, opt := range opts {
		opt(&got)
	}
	ldap.DialWithTLSConfig(nil)(&got) // compare the dialer only
	ldap.DialWithDialer(dialer)(&want)
	return got == want
}

// bindContext binds conn and gives up when ctx ends, or after
// defaultBindTimeout when ctx has no deadline. conn is closed when it gives up:
// the identity of a connection with an unanswered bind is unknown, and
// closing it is what ends the wait.
func bindContext(ctx context.Context, conn *ldap.Conn, bindDN, bindPassword string) error {
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, defaultBindTimeout)
		defer cancel()
	}

	closed := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(closed)
		_ = closeBounded(conn)
	})
	err := conn.Bind(bindDN, bindPassword)
	if stop() {
		return err
	}
	<-closed
	return fmt.Errorf("waiting for the answer to the bind: %w", ctx.Err())
}

// withOperationTimeout returns ctx limited by the operation timeout, if one is
// set.
func (l *LDAP) withOperationTimeout(ctx context.Context) (context.Context, context.CancelFunc) {
	if l.operationTimeout <= 0 {
		return ctx, func() { /* ctx is the caller's, so there is nothing to release */ }
	}
	return context.WithTimeout(ctx, l.operationTimeout)
}

// bind binds an established connection, within the operation timeout (see
// bindContext).
func (l *LDAP) bind(ctx context.Context, conn *ldap.Conn, bindDN, bindPassword string) error {
	ctx, cancel := l.withOperationTimeout(ctx)
	defer cancel()
	return bindContext(ctx, conn, bindDN, bindPassword)
}

// openPool creates the client's connection pool, within ctx. A connection the
// pool opens later is set up within the operation timeout when that is shorter
// than the pool's ConnectionTimeout.
//
// A client whose pool cannot be created works with direct connections, so the
// error is logged only. It is returned when the directory refused the login: a
// direct connection would send the same login again, and the directory can lock
// the account after a few refusals.
func (l *LDAP) openPool(ctx context.Context, start time.Time) error {
	// The limit below goes into a copy: config.Pool belongs to the caller.
	poolConfig := poolConfigFor(l.config.Pool)
	if poolConfig.ConnectionTimeout <= 0 {
		poolConfig.ConnectionTimeout = defaultPoolConnectionTimeout
	}
	if l.operationTimeout > 0 {
		poolConfig.ConnectionTimeout = min(poolConfig.ConnectionTimeout, l.operationTimeout)
	}

	pool, err := newConnectionPoolContext(ctx, poolConfig, *l.config, l.user, l.password, l.logger)
	if err != nil {
		l.logger.Error("connection_pool_initialization_failed",
			slog.String("server", l.config.Server),
			slog.String("error", err.Error()),
			slog.Duration("duration", time.Since(start)))
		if refusesLogin(err) && !errors.Is(err, errLaterConnection) && !l.config.SkipConnectionCheck {
			return l.clientBindError(err)
		}
		// Log error but continue without pool - fallback to direct connections
		l.logger.Warn("continuing_without_connection_pool",
			slog.String("server", l.config.Server),
			slog.String("reason", "pool initialization failed"))
		return nil
	}

	l.connPool = pool
	l.logger.Info("connection_pool_initialized",
		slog.String("server", l.config.Server),
		slog.Int("max_connections", pool.config.MaxConnections),
		slog.Int("min_connections", pool.config.MinConnections))
	return nil
}

// checkConnection verifies within ctx that the server accepts the client's
// credentials, and gives the connection back. refused is the refusal that
// openPool returned, which is the answer already.
func (l *LDAP) checkConnection(ctx context.Context, refused error) error {
	if refused != nil {
		return refused
	}

	if l.connPool == nil {
		conn, err := l.createDirectConnection(ctx)
		if err != nil {
			return err
		}
		l.logCheckRelease(l.ReleaseConnection(conn))
		return nil
	}

	conn, err := l.connPool.Get(ctx)
	if err != nil {
		return fmt.Errorf("failed to get connection from pool: %w", l.clientBindError(err))
	}
	// The check took a connection out of the pool; without this it stays
	// checked out for the life of the client, so ActiveConnections never falls
	// back to zero and one slot of MaxConnections is gone.
	l.logCheckRelease(l.connPool.putContext(ctx, conn))
	return nil
}

func (l *LDAP) logCheckRelease(err error) {
	if err != nil {
		l.logger.Warn("initial_connection_release_failed",
			slog.String("server", l.config.Server),
			slog.String("error", err.Error()))
	}
}
