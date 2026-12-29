package ldap

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-ldap/ldap/v3"
)

var (
	// ErrPoolClosed is returned when attempting to use a closed connection pool
	ErrPoolClosed = errors.New("connection pool is closed")
	// ErrPoolExhausted is returned when the pool has reached max connections and timeout is reached
	ErrPoolExhausted = errors.New("connection pool exhausted")
	// ErrConnectionUnhealthy is returned when a connection fails health checks
	ErrConnectionUnhealthy = errors.New("connection is unhealthy")
)

// defaultPoolConnectionTimeout is the default of PoolConfig.ConnectionTimeout.
const defaultPoolConnectionTimeout = 30 * time.Second

// closedCheckInterval is how often a pool at MaxConnections looks for lent
// connections that were closed, which it is not told about.
const closedCheckInterval = 100 * time.Millisecond

// PoolConfig holds configuration options for the connection pool
type PoolConfig struct {
	// MaxConnections is the maximum number of concurrent connections (default: 10)
	MaxConnections int
	// MinConnections is the number of connections that the pool opens at its
	// start and keeps when it closes idle ones (default: 2). The pool can hold
	// fewer for a while: a connection that is closed because the context of its
	// caller ended is replaced by a later call or by the next health check. When
	// the directory refuses the credentials of the pool, the pool opens none on
	// its own until Get has opened one, because repeated refusals can lock the
	// account.
	MinConnections int
	// MaxIdleTime is the maximum time a connection can remain idle before cleanup (default: 5min)
	MaxIdleTime time.Duration
	// HealthCheckInterval is how frequently to check connection health (default: 30s)
	HealthCheckInterval time.Duration
	// ConnectionTimeout is the timeout for establishing new connections: the
	// dial, the TLS handshake and the bind together (default: 30s)
	ConnectionTimeout time.Duration
	// GetTimeout is how long Get and GetWithCredentials wait for a connection
	// when MaxConnections are open and none is idle (default: 10s). Below
	// MaxConnections they open one at once, within ConnectionTimeout.
	GetTimeout time.Duration

	// Self-healing configuration
	// EnableSelfHealing enables automatic leak detection and recovery (default: true)
	EnableSelfHealing bool
	// LeakDetectionThreshold is the duration after which a connection is suspected as leaked (default: 5min)
	LeakDetectionThreshold time.Duration
	// LeakEvictionThreshold is the duration after which a leaked connection is force-evicted
	// (default: 10min, or twice LeakDetectionThreshold when that is longer)
	LeakEvictionThreshold time.Duration
}

// DefaultPoolConfig returns a PoolConfig with sensible defaults
func DefaultPoolConfig() *PoolConfig {
	return &PoolConfig{
		MaxConnections:         10,
		MinConnections:         2,
		MaxIdleTime:            5 * time.Minute,
		HealthCheckInterval:    30 * time.Second,
		ConnectionTimeout:      defaultPoolConnectionTimeout,
		GetTimeout:             10 * time.Second,
		EnableSelfHealing:      true,
		LeakDetectionThreshold: 5 * time.Minute,
		LeakEvictionThreshold:  10 * time.Minute,
	}
}

// PoolStats provides statistics and metrics about the connection pool
type PoolStats struct {
	// ActiveConnections is the number of connections currently in use
	ActiveConnections int32
	// IdleConnections is the number of connections available in the pool
	IdleConnections int32
	// TotalConnections is the total number of connections (active + idle)
	TotalConnections int32
	// PoolHits is the number of successful connection retrievals from pool
	PoolHits int64
	// PoolMisses is the number of times new connections had to be created
	PoolMisses int64
	// HealthChecksPassed is the number of successful health checks
	HealthChecksPassed int64
	// HealthChecksFailed is the number of failed health checks
	HealthChecksFailed int64
	// ConnectionsCreated is the total number of connections created
	ConnectionsCreated int64
	// ConnectionsClosed is the total number of connections closed
	ConnectionsClosed int64
	// LeakedConnections is the number of leaked connections detected and evicted
	LeakedConnections int64
	// SelfHealingEvents is the number of self-healing recovery operations
	SelfHealingEvents int64
}

// ConnectionCredentials stores authentication information for a pooled connection.
// This enables per-user connection tracking and credential-aware connection reuse
// in multi-user scenarios (e.g., web applications, multi-tenant systems).
type ConnectionCredentials struct {
	DN       string // Distinguished Name for LDAP bind
	Password string // Password for LDAP bind
}

// pooledConnection wraps an LDAP connection with metadata for pool management
type pooledConnection struct {
	conn         *ldap.Conn
	openTime     time.Duration // what the dial, the TLS handshake and the bind took
	createdAt    time.Time
	lastUsed     time.Time
	checkedOutAt time.Time // Time when connection was marked as in-use (for leak detection)
	usageCount   int64
	isHealthy    bool
	inUse        bool
	credentials  *ConnectionCredentials // Tracks connection credentials for multi-user pooling
}

// ConnectionPool manages a pool of LDAP connections with health monitoring and lifecycle management.
// ConnectionPool is safe for concurrent use by multiple goroutines.
type ConnectionPool struct {
	config     *PoolConfig
	ldapConfig Config
	user       string
	password   string
	logger     *slog.Logger

	// Pool management
	connections []*pooledConnection
	available   chan *pooledConnection
	mu          sync.RWMutex
	closed      bool
	// opening counts the places reserved for connections that are being
	// dialled. With connections it never exceeds MaxConnections. A dial whose
	// caller has given up has no place any more; it can go on in the background
	// beside a new one until ConnectionTimeout, and its connection is closed.
	opening int
	// freed is closed, and replaced, when a place below MaxConnections becomes
	// free, so that every caller that waits at the maximum tries again.
	freed chan struct{}
	// fills are the connections that the pool is opening on its own.
	fills []*fill
	// fastestOpen is the shortest time that a connection took to open, zero
	// before the first one. An outage can only make an opening longer.
	fastestOpen time.Duration
	// refill is the last connection of the refill that is running, nil when none
	// is. There is one refill at a time.
	refill *fill
	// refillFailed is set when a refill has failed since the last health check
	// began. The next one tries again.
	refillFailed bool
	// loginRefused is set when the directory refuses a login for Get or for the
	// pool itself, until the next such login that succeeds.
	loginRefused bool

	// Statistics (atomic counters for thread safety)
	stats PoolStats

	// Background tasks
	healthCheckStop chan struct{}
	cleanupStop     chan struct{}
	wg              sync.WaitGroup
	// background is the context of the requests that the pool sends on its own.
	// Close cancels it, so that it does not wait for a server that is silent.
	background       context.Context
	cancelBackground context.CancelFunc

	// Connection tracking for proper cleanup
	connMap   map[*ldap.Conn]*pooledConnection
	connMapMu sync.RWMutex
}

// NewConnectionPool creates a new connection pool with the specified configuration
func NewConnectionPool(config *PoolConfig, ldapConfig Config, user, password string, logger *slog.Logger) (*ConnectionPool, error) {
	return newConnectionPoolContext(context.Background(), config, ldapConfig, user, password, logger)
}

// poolConfigWithDefaults returns a copy of config with the defaults for what is
// not set or out of range. The caller may share config between goroutines, so
// the pool does not write into it.
func poolConfigWithDefaults(config *PoolConfig) *PoolConfig {
	if config == nil {
		return DefaultPoolConfig()
	}
	config = poolConfigFor(config)

	if config.MaxConnections <= 0 {
		config.MaxConnections = 10
	}
	if config.MinConnections < 0 {
		config.MinConnections = 0
	}
	if config.MinConnections > config.MaxConnections {
		config.MinConnections = config.MaxConnections
	}
	if config.MaxIdleTime <= 0 {
		config.MaxIdleTime = 5 * time.Minute
	}
	if config.HealthCheckInterval <= 0 {
		config.HealthCheckInterval = 30 * time.Second
	}
	if config.ConnectionTimeout <= 0 {
		config.ConnectionTimeout = defaultPoolConnectionTimeout
	}
	if config.GetTimeout <= 0 {
		config.GetTimeout = 10 * time.Second
	}
	if config.LeakDetectionThreshold <= 0 {
		config.LeakDetectionThreshold = 5 * time.Minute
	}
	if config.LeakEvictionThreshold <= 0 {
		config.LeakEvictionThreshold = max(10*time.Minute, 2*config.LeakDetectionThreshold)
	}
	return config
}

// newConnectionPoolContext is NewConnectionPool with a limit for the opening
// of the minimum connections: it fails when ctx ends before that is done.
func newConnectionPoolContext(ctx context.Context, config *PoolConfig, ldapConfig Config, user, password string, logger *slog.Logger) (*ConnectionPool, error) {
	config = poolConfigWithDefaults(config)
	if logger == nil {
		logger = slog.Default()
	}

	background, cancelBackground := context.WithCancel(context.Background())
	pool := &ConnectionPool{
		config:          config,
		ldapConfig:      ldapConfig,
		user:            user,
		password:        password,
		logger:          logger,
		connections:     make([]*pooledConnection, 0, config.MaxConnections),
		available:       make(chan *pooledConnection, config.MaxConnections),
		healthCheckStop: make(chan struct{}),
		cleanupStop:     make(chan struct{}),
		connMap:         make(map[*ldap.Conn]*pooledConnection),
		freed:           make(chan struct{}),

		background:       background,
		cancelBackground: cancelBackground,
	}

	// Pre-warm the pool with minimum connections
	if err := pool.warmPool(ctx); err != nil {
		logger.Error("pool_warm_failed", slog.String("error", err.Error()))
		_ = pool.Close() // the connections opened before the one that failed
		return nil, err
	}

	// Start background tasks
	pool.startBackgroundTasks()

	logger.Info("connection_pool_created",
		slog.Int("max_connections", config.MaxConnections),
		slog.Int("min_connections", config.MinConnections),
		slog.Duration("max_idle_time", config.MaxIdleTime),
		slog.Duration("health_check_interval", config.HealthCheckInterval))

	return pool, nil
}

// Get retrieves a connection with the credentials of the pool. When none is idle
// it opens one, or at MaxConnections waits up to GetTimeout for one and then
// returns ErrPoolExhausted. An idle connection that GetWithCredentials bound as
// somebody else is never handed out; at MaxConnections one is closed to make
// room.
func (p *ConnectionPool) Get(ctx context.Context) (*ldap.Conn, error) {
	conn, err := p.acquire(ctx, nil, func(conn *pooledConnection) bool {
		return p.isConnectionHealthyContext(ctx, conn)
	})
	if err != nil {
		return nil, err
	}
	if conn == nil {
		return p.openReserved(ctx, nil)
	}

	p.logger.Debug("connection_retrieved_from_pool",
		slog.Time("created_at", conn.createdAt),
		slog.Int64("usage_count", conn.usageCount))
	return conn.conn, nil
}

// acquire takes an idle connection with the credentials creds, or with those of
// the pool when creds is nil, out of the pool if usable accepts it. It returns
// nil without an error when the caller has to open a connection instead: next
// has then reserved the place for it, which openReserved uses. At
// MaxConnections it waits, up to GetTimeout, for an idle connection or a free
// place.
func (p *ConnectionPool) acquire(ctx context.Context, creds *ConnectionCredentials, usable func(*pooledConnection) bool) (*pooledConnection, error) {
	// An ended context would fail the check of a healthy connection.
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	timeoutCtx, cancel := context.WithTimeout(ctx, p.config.GetTimeout)
	defer cancel()

	preferIdle := true
	for {
		conn, err := p.nextOrWait(timeoutCtx, creds, preferIdle)
		if err != nil {
			return nil, p.endedWait(ctx, err)
		}
		if conn == nil {
			return nil, nil // a place is reserved
		}

		if conn.hasCredentials(creds) && usable(conn) {
			p.checkOut(conn)
			return conn, nil
		}
		p.closeConnection(conn)
		atomic.AddInt32(&p.stats.IdleConnections, -1)
		// Every idle connection to a server that is gone would cost a health
		// check, so the next step after a failed one is a dial.
		preferIdle = false
	}
}

// nextOrWait is next for a caller that waits at MaxConnections until ctx ends.
// It returns an idle connection, or nil when it has reserved a place.
func (p *ConnectionPool) nextOrWait(ctx context.Context, creds *ConnectionCredentials, preferIdle bool) (*pooledConnection, error) {
	for {
		conn, freed, err := p.next(creds, preferIdle)
		if err != nil || conn != nil || freed == nil {
			return conn, err
		}
		if conn, err = p.waitForIdle(ctx, freed); err != nil || conn != nil {
			return conn, err
		}
	}
}

// waitForIdle waits at MaxConnections for an idle connection, whatever its
// credentials: acquire closes one with other credentials to make room. It
// returns nil when a place became free instead, and ctx's error when ctx ends
// first. A caller keeps its turn as long as it waits here: the channel serves
// the callers in the order in which they came.
func (p *ConnectionPool) waitForIdle(ctx context.Context, freed <-chan struct{}) (*pooledConnection, error) {
	select {
	case conn, ok := <-p.available:
		if !ok {
			// Close closed the channel while this call waited.
			return nil, ErrPoolClosed
		}
		return conn, nil
	case <-freed:
		return nil, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// endedWait returns the error for a caller whose wait ended with err: the error
// of its own context when that has ended, and ErrPoolExhausted when GetTimeout
// has.
func (p *ConnectionPool) endedWait(ctx context.Context, err error) error {
	if errors.Is(err, ErrPoolClosed) {
		return err
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}
	atomic.AddInt64(&p.stats.PoolMisses, 1)
	return ErrPoolExhausted
}

// next returns an idle connection with the credentials creds, if preferIdle is
// set and there is one. Otherwise it reserves a place for a connection that is
// about to be opened, and returns nothing. At MaxConnections, where lent
// connections that are closed do not count, it returns the channel that is
// closed when a place becomes free, and limits the dials of the pool itself. All of it happens under one lock, so callers
// that open connections at the same time stay within the maximum, and a caller
// waits only while the pool is at it.
func (p *ConnectionPool) next(creds *ConnectionCredentials, preferIdle bool) (idle *pooledConnection, freed <-chan struct{}, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.closed {
		return nil, nil, ErrPoolClosed
	}
	if preferIdle {
		if conn := p.takeIdleLocked(creds); conn != nil {
			return conn, nil, nil
		}
	}
	if p.fullLocked() {
		p.dropClosedLocked()
	}
	if p.fullLocked() {
		p.limitFillsLocked()
		return nil, p.freed, nil
	}
	p.opening++
	return nil, nil, nil
}

// fullLocked reports whether the pool is at MaxConnections. The caller holds
// p.mu.
func (p *ConnectionPool) fullLocked() bool {
	return len(p.connections)+p.opening >= p.config.MaxConnections
}

// dropClosedWhenFull is dropClosedLocked for a pool at MaxConnections. It wakes
// the callers that wait when it frees a place.
func (p *ConnectionPool) dropClosedWhenFull() {
	p.mu.Lock()
	defer p.mu.Unlock()

	if !p.closed && p.fullLocked() {
		p.dropClosedLocked()
	}
}

// dropClosedLocked removes the lent connections that are closed, which makes
// their places free: their callers closed them instead of giving them back, or
// the server did. A later Put does not find such a connection and only closes
// it again. The caller holds p.mu.
func (p *ConnectionPool) dropClosedLocked() {
	p.connMapMu.Lock()
	defer p.connMapMu.Unlock()

	for conn, pooledConn := range p.connMap {
		if !conn.IsClosing() {
			continue
		}
		delete(p.connMap, conn)
		p.untrackLocked(pooledConn)
		atomic.AddInt32(&p.stats.ActiveConnections, -1)
		atomic.AddInt32(&p.stats.TotalConnections, -1)
		atomic.AddInt64(&p.stats.ConnectionsClosed, 1)
	}
}

// takeIdleLocked takes the first idle connection with the credentials creds out
// of p.available and leaves the others there. It returns nil without one. The
// caller holds p.mu for writing, so nothing is added to the channel meanwhile
// and putting a connection back does not block.
func (p *ConnectionPool) takeIdleLocked(creds *ConnectionCredentials) *pooledConnection {
	for range len(p.available) {
		select {
		case conn := <-p.available:
			if conn == nil {
				continue
			}
			if conn.hasCredentials(creds) {
				return conn
			}
			p.available <- conn
		default:
			return nil // a waiting caller took it
		}
	}
	return nil
}

// hasCredentials reports whether c was bound with creds, or with the
// credentials of the pool when creds is nil.
func (c *pooledConnection) hasCredentials(creds *ConnectionCredentials) bool {
	if c.credentials == nil || creds == nil {
		return c.credentials == nil && creds == nil
	}
	return *c.credentials == *creds
}

// placeFreedLocked wakes the callers that wait in acquire. The caller holds
// p.mu.
func (p *ConnectionPool) placeFreedLocked() {
	close(p.freed)
	p.freed = make(chan struct{})
}

// checkOut records that conn, which was idle, is in use.
func (p *ConnectionPool) checkOut(conn *pooledConnection) {
	now := time.Now()
	conn.inUse = true
	conn.lastUsed = now
	conn.checkedOutAt = now
	atomic.AddInt64(&conn.usageCount, 1)
	atomic.AddInt32(&p.stats.ActiveConnections, 1)
	atomic.AddInt32(&p.stats.IdleConnections, -1)
	atomic.AddInt64(&p.stats.PoolHits, 1)

	p.connMapMu.Lock()
	p.connMap[conn.conn] = conn
	p.connMapMu.Unlock()
}

// Put returns a connection to the pool
func (p *ConnectionPool) Put(conn *ldap.Conn) error {
	return p.putContext(context.Background(), conn)
}

// putContext is Put for a caller that waits for the health check until ctx
// ends. A connection whose check has not ended by then is closed.
func (p *ConnectionPool) putContext(ctx context.Context, conn *ldap.Conn) error {
	_, err := p.checkIn(ctx, conn)
	return err
}

// checkIn is putContext that also reports whether conn is idle in the pool now.
// It is not when the pool did not lend it or its health check failed; it is
// closed then, which is no error for the caller that gives it back.
func (p *ConnectionPool) checkIn(ctx context.Context, conn *ldap.Conn) (idle bool, err error) {
	if conn == nil {
		return false, nil
	}

	p.mu.RLock()
	if p.closed {
		p.mu.RUnlock()
		if err := closeBounded(conn); err != nil {
			p.logger.Debug("connection_close_error",
				slog.String("operation", "Put"),
				slog.String("error", err.Error()))
		}
		return false, ErrPoolClosed
	}
	p.mu.RUnlock()

	// Find the pooled connection wrapper
	p.connMapMu.Lock()
	pooledConn, exists := p.connMap[conn]
	if exists {
		delete(p.connMap, conn)
	}
	p.connMapMu.Unlock()

	if !exists {
		// Connection not from pool, close directly
		if err := closeBounded(conn); err != nil {
			p.logger.Debug("connection_close_error",
				slog.String("operation", "Put"),
				slog.String("error", err.Error()))
		}
		return false, nil
	}

	pooledConn.inUse = false
	lastUsed := time.Now()
	pooledConn.lastUsed = lastUsed

	// Check if connection is still healthy before returning to pool
	if p.isConnectionHealthyContext(ctx, pooledConn) {
		// Read what the log needs before the send. Once pooledConn is on
		// p.available another goroutine's Get may own it and write lastUsed
		// and usageCount, so touching it after the send is a data race.
		usageCount := atomic.LoadInt64(&pooledConn.usageCount)

		returned, err := p.offer(pooledConn)
		if err != nil {
			// Close ran during the health check and has already closed
			// every pool connection, this one included.
			return false, err
		}
		if returned {
			atomic.AddInt32(&p.stats.ActiveConnections, -1)
			atomic.AddInt32(&p.stats.IdleConnections, 1)
			p.logger.Debug("connection_returned_to_pool",
				slog.Time("last_used", lastUsed),
				slog.Int64("usage_count", usageCount))
			return true, nil
		}
		// Pool is full, close the connection
		p.closeConnection(pooledConn)
		atomic.AddInt32(&p.stats.ActiveConnections, -1)
		return false, nil
	} else {
		// Connection is unhealthy, close it
		p.closeConnection(pooledConn)
		atomic.AddInt32(&p.stats.ActiveConnections, -1)
		return false, nil
	}
}

// offer puts conn on p.available. It reports false when the channel is full
// and ErrPoolClosed when the pool is closed.
//
// Close closes p.available while it holds p.mu, so the closed check and the
// send happen under one read lock: a send can then never meet a closed
// channel. The send does not wait, so the lock is never held while the
// channel is full.
func (p *ConnectionPool) offer(conn *pooledConnection) (bool, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()

	if p.closed {
		return false, ErrPoolClosed
	}

	select {
	case p.available <- conn:
		return true, nil
	default:
		return false, nil
	}
}

// GetWithCredentials returns a connection from the pool authenticated with specific credentials.
// This method enables per-user connection pooling in multi-user scenarios where different
// users need separate authenticated connections.
//
// The pool will:
// - Reuse existing connections with matching credentials
// - Create new connections when no matching credentials found
// - Prevent credential mixing for security
//
// Use cases:
// - Web applications with per-user LDAP operations
// - Multi-tenant systems
// - Delegated operations on behalf of authenticated users
//
// Example:
//
//	// User A's connection
//	connA, err := pool.GetWithCredentials(ctx, "cn=userA,dc=example,dc=com", "passwordA")
//	if err != nil {
//	    return err
//	}
//	defer pool.Put(connA)
//
//	// User B's connection (different connection from User A)
//	connB, err := pool.GetWithCredentials(ctx, "cn=userB,dc=example,dc=com", "passwordB")
//	if err != nil {
//	    return err
//	}
//	defer pool.Put(connB)
//
// An empty dn or password is an error: a bind without a password is an
// anonymous one, which many servers accept.
func (p *ConnectionPool) GetWithCredentials(ctx context.Context, dn, password string) (*ldap.Conn, error) {
	if err := (&DefaultCredentialProvider{username: dn, password: password}).ValidateCredentials(); err != nil {
		return nil, fmt.Errorf("credential validation failed: %w", err)
	}
	creds := &ConnectionCredentials{
		DN:       dn,
		Password: password,
	}

	conn, err := p.acquire(ctx, creds, func(conn *pooledConnection) bool {
		return p.canReuseConnection(conn, creds)
	})
	if err != nil {
		return nil, err
	}
	if conn == nil {
		return p.openReserved(ctx, creds)
	}

	p.logger.Debug("connection_retrieved_with_credentials",
		slog.String("dn", dn),
		slog.Time("created_at", conn.createdAt),
		slog.Int64("usage_count", conn.usageCount))
	return conn.conn, nil
}

// canReuseConnection determines if a connection can be reused for the given credentials.
// A connection can be reused if:
// - It's healthy
// - It hasn't exceeded MaxIdleTime
// - Credentials match (or both are nil for readonly connections)
func (p *ConnectionPool) canReuseConnection(conn *pooledConnection, creds *ConnectionCredentials) bool {
	// Check health status
	if !conn.isHealthy {
		return false
	}

	now := time.Now()

	// Check idle time expiry
	if now.Sub(conn.lastUsed) > p.config.MaxIdleTime {
		return false
	}

	return conn.hasCredentials(creds)
}

// createConnectionWithCredentials creates a new LDAP connection with specific credentials
func (p *ConnectionPool) createConnectionWithCredentials(ctx context.Context, creds *ConnectionCredentials) (*ldap.Conn, error) {
	_, freed, err := p.next(creds, false)
	if err != nil {
		return nil, err
	}
	if freed != nil {
		atomic.AddInt64(&p.stats.PoolMisses, 1)
		return nil, ErrPoolExhausted
	}
	return p.openReserved(ctx, creds)
}

// Stats returns current pool statistics
func (p *ConnectionPool) Stats() PoolStats {
	return PoolStats{
		ActiveConnections:  atomic.LoadInt32(&p.stats.ActiveConnections),
		IdleConnections:    atomic.LoadInt32(&p.stats.IdleConnections),
		TotalConnections:   atomic.LoadInt32(&p.stats.TotalConnections),
		PoolHits:           atomic.LoadInt64(&p.stats.PoolHits),
		PoolMisses:         atomic.LoadInt64(&p.stats.PoolMisses),
		HealthChecksPassed: atomic.LoadInt64(&p.stats.HealthChecksPassed),
		HealthChecksFailed: atomic.LoadInt64(&p.stats.HealthChecksFailed),
		ConnectionsCreated: atomic.LoadInt64(&p.stats.ConnectionsCreated),
		ConnectionsClosed:  atomic.LoadInt64(&p.stats.ConnectionsClosed),
	}
}

// Close shuts down the pool and closes all connections
func (p *ConnectionPool) Close() error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil
	}
	p.closed = true
	p.mu.Unlock()

	// Stop background tasks
	close(p.healthCheckStop)
	close(p.cleanupStop)
	p.cancelBackground()
	p.wg.Wait()

	// Close all connections
	p.mu.Lock()
	defer p.mu.Unlock()

	// Drain available channel
	for {
		select {
		case conn := <-p.available:
			if conn != nil {
				p.closeConnectionLocked(conn)
			}
		default:
			goto closeDirect
		}
	}

closeDirect:
	// Close any remaining connections. closeConnectionLocked removes each from
	// p.connections, so the loop goes over a copy.
	for _, conn := range slices.Clone(p.connections) {
		if conn != nil && conn.conn != nil {
			p.closeConnectionLocked(conn)
		}
	}

	p.connections = nil
	close(p.available)

	p.logger.Info("connection_pool_closed",
		slog.Int64("total_created", atomic.LoadInt64(&p.stats.ConnectionsCreated)),
		slog.Int64("total_closed", atomic.LoadInt64(&p.stats.ConnectionsClosed)))

	return nil
}

// errLaterConnection marks the failure of a connection that the pool opened
// after another one: the credentials have worked before.
var errLaterConnection = errors.New("opening another connection")

// warmPool pre-populates the pool with minimum connections
func (p *ConnectionPool) warmPool(ctx context.Context) error {
	for i := range p.config.MinConnections {
		conn, err := p.createConnection(ctx)
		if err != nil {
			p.logger.Error("pool_warm_connection_failed",
				slog.Int("attempt", i+1),
				slog.String("error", err.Error()))
			if i > 0 {
				return fmt.Errorf("%w: %w", errLaterConnection, err)
			}
			return err
		}

		// Return the connection to the pool to make it available for use.
		// Without this, warmed connections remain marked as inUse=true and are never
		// added to the available channel, causing all Get() calls to timeout.
		if err := p.putContext(ctx, conn); err != nil {
			p.logger.Error("pool_warm_put_failed",
				slog.Int("attempt", i+1),
				slog.String("error", err.Error()))
			// Continue warming pool even if Put fails
		}
		// The health check closes a connection it could not finish in time.
		if err := ctx.Err(); err != nil {
			return err
		}
	}

	p.logger.Debug("pool_warmed",
		slog.Int("connections_created", p.config.MinConnections))

	return nil
}

// createConnection creates a new LDAP connection and adds it to the pool
func (p *ConnectionPool) createConnection(ctx context.Context) (*ldap.Conn, error) {
	return p.createConnectionWithCredentials(ctx, nil)
}

// openReserved opens a connection in the place that is reserved for it, and gives
// the place back at once when that fails or ctx ends. The connection is bound with creds, or with
// the credentials of the pool when creds is nil, and is checked out.
func (p *ConnectionPool) openReserved(ctx context.Context, creds *ConnectionCredentials) (*ldap.Conn, error) {
	start := time.Now()
	conn, err := p.dialAndBind(ctx, creds)
	if err != nil {
		p.mu.Lock()
		p.opening--
		if creds == nil && refusesLogin(err) {
			p.loginRefused = true
		}
		p.placeFreedLocked()
		p.mu.Unlock()
		return nil, err
	}

	pooledConn := &pooledConnection{
		conn:         conn,
		openTime:     time.Since(start),
		credentials:  creds,
		createdAt:    time.Now(),
		lastUsed:     time.Now(),
		checkedOutAt: time.Now(),
		usageCount:   1,
		isHealthy:    true,
		inUse:        true,
	}
	if !p.track(pooledConn) {
		return nil, ErrPoolClosed
	}

	// Add to connection map for tracking
	p.connMapMu.Lock()
	p.connMap[conn] = pooledConn
	p.connMapMu.Unlock()

	// Update statistics
	atomic.AddInt32(&p.stats.ActiveConnections, 1)
	atomic.AddInt32(&p.stats.TotalConnections, 1)
	atomic.AddInt64(&p.stats.ConnectionsCreated, 1)
	atomic.AddInt64(&p.stats.PoolMisses, 1)

	p.logger.Debug("connection_created",
		slog.String("server", p.ldapConfig.Server),
		slog.Duration("duration", time.Since(start)),
		slog.Int("total_connections", int(atomic.LoadInt32(&p.stats.TotalConnections))))

	return conn, nil
}

// dialAndBind connects to the server and binds with creds, or with the
// credentials of the pool when creds is nil, within ConnectionTimeout.
func (p *ConnectionPool) dialAndBind(ctx context.Context, creds *ConnectionCredentials) (*ldap.Conn, error) {
	bindDN, bindPassword := p.user, p.password
	if creds != nil {
		bindDN, bindPassword = creds.DN, creds.Password
	}

	connCtx, cancel := context.WithTimeout(ctx, p.config.ConnectionTimeout)
	defer cancel()

	start := time.Now()
	p.logger.Debug("creating_new_connection",
		slog.String("server", p.ldapConfig.Server),
		slog.String("dn", bindDN))

	conn, err := dialContext(connCtx, &p.ldapConfig)
	if err != nil {
		p.logger.Error("connection_dial_failed",
			slog.String("server", p.ldapConfig.Server),
			slog.String("error", err.Error()),
			slog.Duration("duration", time.Since(start)))
		return nil, err
	}

	if err = bindContext(connCtx, conn, bindDN, bindPassword); err != nil {
		if closeErr := closeBounded(conn); closeErr != nil {
			p.logger.Debug("connection_close_error",
				slog.String("operation", "dialAndBind"),
				slog.String("error", closeErr.Error()))
		}
		p.logger.Error("connection_bind_failed",
			slog.String("server", p.ldapConfig.Server),
			slog.String("dn", bindDN),
			slog.String("error", err.Error()),
			slog.Duration("duration", time.Since(start)))
		return nil, err
	}
	return conn, nil
}

// isConnectionHealthy checks if a connection is still usable. Close ends a
// check that waits for the server.
func (p *ConnectionPool) isConnectionHealthy(conn *pooledConnection) bool {
	return p.isConnectionHealthyContext(p.background, conn)
}

// isConnectionHealthyContext is isConnectionHealthy for a caller that waits
// until ctx ends. A connection that has not answered by then counts as
// unhealthy, and the caller has to close it.
func (p *ConnectionPool) isConnectionHealthyContext(ctx context.Context, conn *pooledConnection) bool {
	if conn == nil || conn.conn == nil {
		return false
	}

	// Check if connection has been idle too long
	if time.Since(conn.lastUsed) > p.config.MaxIdleTime {
		p.logger.Debug("connection_idle_too_long",
			slog.Duration("idle_time", time.Since(conn.lastUsed)),
			slog.Duration("max_idle", p.config.MaxIdleTime))
		return false
	}

	// Perform a simple bind operation to test connection health
	// We'll use a no-op search as it's less intrusive than re-binding
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	// Create a minimal search request to test connection
	searchReq := &ldap.SearchRequest{
		BaseDN:       p.ldapConfig.BaseDN,
		Scope:        ldap.ScopeBaseObject,
		DerefAliases: ldap.NeverDerefAliases,
		Filter:       "(objectClass=*)",
		Attributes:   []string{"1.1"}, // Request no attributes for efficiency
		SizeLimit:    1,
	}

	done := make(chan bool, 1)
	var searchErr error

	go func() {
		_, searchErr = conn.conn.Search(searchReq)
		done <- true
	}()

	select {
	case <-done:
		healthy := searchErr == nil
		if healthy {
			atomic.AddInt64(&p.stats.HealthChecksPassed, 1)
		} else {
			atomic.AddInt64(&p.stats.HealthChecksFailed, 1)
			p.logger.Debug("connection_health_check_failed",
				slog.String("error", searchErr.Error()),
				slog.Time("created_at", conn.createdAt))
		}
		conn.isHealthy = healthy
		return healthy
	case <-ctx.Done():
		atomic.AddInt64(&p.stats.HealthChecksFailed, 1)
		p.logger.Debug("connection_health_check_timeout",
			slog.Time("created_at", conn.createdAt))
		conn.isHealthy = false
		return false
	}
}

// track adds a connection the pool has just created to p.connections, in the
// place that is reserved for it. When
// Close ran while the connection was being dialled, it closes the connection
// instead and returns false: Close has already closed every connection it
// knew of, so nothing would close this one.
func (p *ConnectionPool) track(conn *pooledConnection) bool {
	p.mu.Lock()
	p.opening--
	if p.fastestOpen == 0 || conn.openTime < p.fastestOpen {
		p.fastestOpen = conn.openTime
	}
	if conn.credentials == nil {
		p.loginRefused = false
	}
	if !p.closed {
		p.connections = append(p.connections, conn)
		p.mu.Unlock()
		return true
	}
	p.mu.Unlock()

	if err := closeBounded(conn.conn); err != nil {
		p.logger.Debug("connection_close_error",
			slog.String("operation", "track"),
			slog.String("error", err.Error()))
	}
	return false
}

// closeConnection safely closes a pooled connection and updates statistics.
// The caller must not hold p.mu; closeConnectionLocked is for callers that do.
func (p *ConnectionPool) closeConnection(conn *pooledConnection) {
	if conn == nil || conn.conn == nil {
		return
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	p.closeConnectionLocked(conn)
}

// closeConnectionLocked is closeConnection for a caller that holds p.mu,
// which guards p.connections.
func (p *ConnectionPool) closeConnectionLocked(conn *pooledConnection) {
	if conn == nil || conn.conn == nil {
		return
	}

	// Remove from connection map
	p.connMapMu.Lock()
	delete(p.connMap, conn.conn)
	p.connMapMu.Unlock()

	// Every caller of the pool waits for p.mu, so the close must not wait for a
	// server that does not read.
	if err := closeBounded(conn.conn); err != nil {
		p.logger.Debug("connection_close_error",
			slog.String("error", err.Error()))
	}
	atomic.AddInt32(&p.stats.TotalConnections, -1)
	atomic.AddInt64(&p.stats.ConnectionsClosed, 1)

	p.untrackLocked(conn)

	p.logger.Debug("connection_closed",
		slog.Time("created_at", conn.createdAt),
		slog.Int64("usage_count", atomic.LoadInt64(&conn.usageCount)),
		slog.Duration("lifetime", time.Since(conn.createdAt)))
}

// untrackLocked removes conn from p.connections, which makes its place free.
// The caller holds p.mu.
func (p *ConnectionPool) untrackLocked(conn *pooledConnection) {
	if i := slices.Index(p.connections, conn); i >= 0 {
		p.connections = slices.Delete(p.connections, i, i+1)
		p.placeFreedLocked()
	}
}

// startBackgroundTasks starts health checking and cleanup routines
func (p *ConnectionPool) startBackgroundTasks() {
	p.runEvery(p.config.HealthCheckInterval, p.healthCheckStop, p.performHealthChecks)
	p.runEvery(p.config.MaxIdleTime/2, p.cleanupStop, p.cleanupIdleConnections) // twice per idle period
	p.runEvery(closedCheckInterval, p.cleanupStop, p.dropClosedWhenFull)

	// Leak monitoring routine for self-healing
	if p.config.EnableSelfHealing {
		// Every half of the detection threshold, to catch leaks early
		p.runEvery(p.config.LeakDetectionThreshold/2, p.cleanupStop, p.monitorLeaks)
	}
}

// runEvery runs task in the background every interval until stop is closed.
func (p *ConnectionPool) runEvery(interval time.Duration, stop <-chan struct{}, task func()) {
	p.wg.Go(func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()

		for {
			select {
			case <-ticker.C:
				task()
			case <-stop:
				return
			}
		}
	})
}

// performHealthChecks checks the connections that are idle when it starts, one
// at a time, closes the unhealthy ones and refills the pool up to
// MinConnections. It asks the server without holding p.mu, so the other
// connections stay available. The one that is being checked still counts towards
// MaxConnections and as idle.
func (p *ConnectionPool) performHealthChecks() {
	p.mu.Lock()
	idle := len(p.available)
	p.refillFailed = false
	p.mu.Unlock()

	removed := 0
	for range idle {
		conn := p.takeForCheck()
		if conn == nil {
			break // all are in use, or the pool is closed
		}
		if p.isConnectionHealthy(conn) {
			if returned, err := p.offer(conn); returned || err != nil {
				continue // Close closes the connections of a closed pool
			}
		}
		p.closeConnection(conn)
		atomic.AddInt32(&p.stats.IdleConnections, -1)
		removed++
		p.refillToMinimum() // the rest of the check can wait for a silent server
	}
	p.refillToMinimum()

	if removed > 0 {
		p.logger.Debug("health_check_completed",
			slog.Int("unhealthy_removed", removed),
			slog.Int("total_connections", int(atomic.LoadInt32(&p.stats.TotalConnections))))
	}
}

// takeForCheck takes the connection that has been idle longest out of
// p.available. It returns nil when none is idle or the pool is closed.
func (p *ConnectionPool) takeForCheck() *pooledConnection {
	p.mu.RLock()
	defer p.mu.RUnlock()

	if p.closed {
		return nil
	}
	select {
	case conn := <-p.available:
		return conn
	default:
		return nil
	}
}

// fillPatience is how long a dial of the pool itself at least keeps its place
// after its start when a caller waits for one (see limitFillsLocked). It leaves
// room for one lost packet, which TCP sends again after a second.
const fillPatience = 3 * time.Second

// fill is a connection that the pool opens on its own, while no caller asked
// for it: a refill of the health check or the replacement of a leaked one.
type fill struct {
	ctx     context.Context // ends the dial, the bind and the health check
	cancel  context.CancelFunc
	started time.Time
	limit   *time.Timer // calls cancel, nil as long as no caller has waited
}

// startFillLocked reserves a place for a connection that the pool opens on its
// own until ctx ends, which cancel ends early; openFill opens it. The caller
// holds p.mu and has checked that a place is free.
func (p *ConnectionPool) startFillLocked(ctx context.Context, cancel context.CancelFunc) *fill {
	f := &fill{ctx: ctx, cancel: cancel, started: time.Now()}
	p.opening++
	p.fills = append(p.fills, f)
	return f
}

// openFill opens the connection of f and makes it available to the next caller.
// openReserved hands out a connection that is checked out, as Get needs it;
// checkIn gives it back. A connection that fails the health check there is
// closed, which is ErrConnectionUnhealthy.
func (p *ConnectionPool) openFill(f *fill) error {
	defer p.endFill(f)

	conn, err := p.openReserved(f.ctx, nil)
	if err != nil {
		return err
	}
	idle, err := p.checkIn(f.ctx, conn)
	if err == nil && !idle {
		return ErrConnectionUnhealthy
	}
	return err
}

// endFill releases what f holds and takes it out of p.fills.
func (p *ConnectionPool) endFill(f *fill) {
	f.cancel()

	p.mu.Lock()
	defer p.mu.Unlock()
	if f.limit != nil {
		f.limit.Stop()
	}
	if i := slices.Index(p.fills, f); i >= 0 {
		p.fills = slices.Delete(p.fills, i, i+1)
	}
}

// limitFillsLocked limits the dials of the pool itself, because a caller waits
// for a place: each ends after fillPatience, or after twice the shortest time
// that a connection took to open, if that is longer. Without that limit, a dial
// that the server never answers holds its place until ConnectionTimeout. The
// limit stays when the caller has gone. The dials of other callers have none.
//
// The time that the caller has left does not count: a caller in a hurry would
// end a dial that is about to succeed, and have less time for its own.
//
// The caller of limitFillsLocked holds p.mu.
func (p *ConnectionPool) limitFillsLocked() {
	patience := max(fillPatience, 2*p.fastestOpen)
	for _, f := range p.fills {
		if f.limit == nil {
			f.limit = time.AfterFunc(patience-time.Since(f.started), f.cancel)
		}
	}
}

// refillToMinimum opens the connections that are missing below MinConnections
// in the background, one after the other. After a failure it opens none until
// the next health check, so a server that is down costs at most one dial for
// each check.
func (p *ConnectionPool) refillToMinimum() {
	f := p.nextRefill(nil, nil)
	if f == nil {
		return
	}

	go func() {
		for f != nil {
			err := p.openFill(f)
			if err != nil {
				p.logger.Debug("health_check_replacement_failed",
					slog.String("error", err.Error()))
			}
			f = p.nextRefill(f, err)
		}
	}()
}

// nextRefill reserves the place for the next connection of a refill. last is
// the one before it, which ended with err, and nil for the first. It returns
// nil when the refill is over or another one runs.
//
// After a refused login there is no refill until a caller has logged in: a
// directory can lock the account after a few refusals, for everybody who uses
// it. A growing pause between the attempts would only delay that.
func (p *ConnectionPool) nextRefill(last *fill, err error) *fill {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.refill != last {
		return nil // another refill runs
	}
	p.refill = nil
	if err != nil {
		p.refillFailed = true
	}
	missing := p.config.MinConnections - len(p.connections) - p.opening
	if p.closed || p.loginRefused || p.refillFailed || missing <= 0 {
		return nil
	}
	p.refill = p.startFillLocked(context.WithTimeout(p.background, p.config.ConnectionTimeout))
	return p.refill
}

// refusesLogin reports whether err, from a bind, is the refusal of an account
// or its password by the directory, with the result codes that
// IsAuthenticationError names for the bind of a user. An answer such as busy or
// unavailable is none.
func refusesLogin(err error) bool {
	return isLDAPCodeMatch(err, uint16(ldap.LDAPResultInvalidCredentials), uint16(ldap.LDAPResultInappropriateAuthentication),
		uint16(ldap.LDAPResultUnwillingToPerform), uint16(ldap.LDAPResultConstraintViolation))
}

// errLoginRefused ends the replacement of a leaked connection after a refused
// login (see nextRefill).
var errLoginRefused = errors.New("the directory refused the credentials of the pool")

// addIdleConnection opens a connection and makes it available to the next
// caller, within ctx. It returns ErrPoolExhausted when no place is free, and
// errLoginRefused after a refused login.
func (p *ConnectionPool) addIdleConnection(ctx context.Context) error {
	p.mu.Lock()
	var err error
	switch {
	case p.closed:
		err = ErrPoolClosed
	case p.loginRefused:
		err = errLoginRefused
	case p.fullLocked():
		err = ErrPoolExhausted
	}
	if err != nil {
		p.mu.Unlock()
		return err
	}
	f := p.startFillLocked(context.WithCancel(ctx))
	p.mu.Unlock()

	return p.openFill(f)
}

// cleanupIdleConnections removes connections that have been idle too long
func (p *ConnectionPool) cleanupIdleConnections() {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.closed {
		return
	}

	currentTotal := len(p.connections)
	if currentTotal <= p.config.MinConnections {
		return // Don't go below minimum
	}

	var cleanedUp int
	availableCount := len(p.available)

	for range min(availableCount, currentTotal-p.config.MinConnections) {
		select {
		case conn := <-p.available:
			if conn != nil && time.Since(conn.lastUsed) > p.config.MaxIdleTime {
				p.closeConnectionLocked(conn)
				atomic.AddInt32(&p.stats.IdleConnections, -1)
				cleanedUp++
				currentTotal--
			} else if conn != nil {
				// Return non-expired connection to pool
				select {
				case p.available <- conn:
				default:
					// Pool is full, this shouldn't happen but handle it
					p.closeConnectionLocked(conn)
					atomic.AddInt32(&p.stats.IdleConnections, -1)
				}
			}
		default:
		}
	}

	if cleanedUp > 0 {
		p.logger.Debug("idle_connections_cleaned",
			slog.Int("cleaned_up", cleanedUp),
			slog.Int("remaining_total", int(atomic.LoadInt32(&p.stats.TotalConnections))))
	}
}

// detectLeakedConnections scans the connection map for connections that have been checked out for too long
// Returns a list of connections that are suspected or confirmed leaks based on thresholds
func (p *ConnectionPool) detectLeakedConnections() []*pooledConnection {
	if !p.config.EnableSelfHealing {
		return nil
	}

	p.connMapMu.RLock()
	defer p.connMapMu.RUnlock()

	var leaked []*pooledConnection
	now := time.Now()

	for _, conn := range p.connMap {
		if !conn.inUse {
			continue // Skip idle connections
		}

		timeCheckedOut := now.Sub(conn.checkedOutAt)

		// Check if connection has been checked out longer than eviction threshold
		if timeCheckedOut > p.config.LeakEvictionThreshold {
			leaked = append(leaked, conn)
			p.logger.Warn("connection_leak_detected",
				slog.String("connection_id", fmt.Sprintf("%p", conn.conn)),
				slog.Duration("checked_out_duration", timeCheckedOut),
				slog.Duration("threshold", p.config.LeakEvictionThreshold),
				slog.String("action", "force_eviction"))
		} else if timeCheckedOut > p.config.LeakDetectionThreshold {
			// Log warning for suspected leaks (between detection and eviction threshold)
			p.logger.Warn("connection_leak_suspected",
				slog.String("connection_id", fmt.Sprintf("%p", conn.conn)),
				slog.Duration("checked_out_duration", timeCheckedOut),
				slog.Duration("detection_threshold", p.config.LeakDetectionThreshold),
				slog.Duration("eviction_threshold", p.config.LeakEvictionThreshold))
		}
	}

	return leaked
}

// recoverFromLeak handles a leaked connection by force-closing it and creating a replacement
// This allows the pool to self-heal when connections are not properly returned
func (p *ConnectionPool) recoverFromLeak(conn *pooledConnection) error {
	p.connMapMu.Lock()
	delete(p.connMap, conn.conn)
	p.connMapMu.Unlock()

	// Force close the leaked connection
	if conn.conn != nil {
		if err := closeBounded(conn.conn); err != nil {
			p.logger.Debug("leaked_connection_close_error",
				slog.String("connection_id", fmt.Sprintf("%p", conn.conn)),
				slog.String("error", err.Error()))
		}
	}

	// Update metrics
	atomic.AddInt64(&p.stats.LeakedConnections, 1)
	atomic.AddInt64(&p.stats.SelfHealingEvents, 1)
	atomic.AddInt32(&p.stats.ActiveConnections, -1)
	atomic.AddInt32(&p.stats.TotalConnections, -1)
	atomic.AddInt64(&p.stats.ConnectionsClosed, 1)

	// Remove from connections slice
	p.mu.Lock()
	p.untrackLocked(conn)
	currentTotal := len(p.connections)
	p.mu.Unlock()

	// Try to create a replacement connection if we're below max
	if currentTotal < p.config.MaxConnections {
		ctx, cancel := context.WithTimeout(p.background, 10*time.Second)
		defer cancel()

		switch err := p.addIdleConnection(ctx); {
		case errors.Is(err, ErrPoolExhausted):
			// Callers have opened connections in the free places meanwhile.
			p.logger.Debug("self_healing_replacement_not_needed")
		case errors.Is(err, errLoginRefused):
			// A caller that needs a connection opens one.
			p.logger.Debug("self_healing_replacement_skipped",
				slog.String("reason", err.Error()))
		case err != nil:
			p.logger.Error("self_healing_replacement_failed",
				slog.String("error", err.Error()))
			return err
		default:
			p.logger.Info("self_healing_replacement_created")
		}
	}

	p.logger.Info("leak_recovery_completed",
		slog.String("leaked_connection_id", fmt.Sprintf("%p", conn.conn)))

	return nil
}

// claimLeak takes a connection that detectLeakedConnections reported out of the
// checked-out connections, so that a late Put no longer finds it. It returns
// false when the connection is no leak any more: while the monitor handled the
// ones before it, the caller gave it back, and another caller may have checked
// it out since, which starts its time anew.
func (p *ConnectionPool) claimLeak(conn *pooledConnection) bool {
	p.connMapMu.Lock()
	defer p.connMapMu.Unlock()

	if p.connMap[conn.conn] != conn || time.Since(conn.checkedOutAt) <= p.config.LeakEvictionThreshold {
		return false
	}
	delete(p.connMap, conn.conn)
	return true
}

// monitorLeaks runs periodically to detect and recover from connection leaks
func (p *ConnectionPool) monitorLeaks() {
	if !p.config.EnableSelfHealing {
		return
	}

	leaked := p.detectLeakedConnections()
	if len(leaked) == 0 {
		return
	}

	p.logger.Warn("leak_monitor_found_leaks",
		slog.Int("count", len(leaked)))

	for _, conn := range leaked {
		if !p.claimLeak(conn) {
			continue
		}
		if err := p.recoverFromLeak(conn); err != nil {
			p.logger.Error("leak_recovery_failed",
				slog.String("connection_id", fmt.Sprintf("%p", conn.conn)),
				slog.String("error", err.Error()))
		}
	}
}
