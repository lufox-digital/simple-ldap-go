package ldap

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The tests below cover the end of a connection setup, that is the dial, the
// TLS handshake and the bind, against a server that accepts the connection and
// then stops answering.

const (
	setupLimit = 300 * time.Millisecond
	// setupSlack is well below every limit a test does not mean to hit.
	setupSlack = 3 * time.Second
)

// silentListener accepts connections, reads what arrives and never answers.
type silentListener struct {
	net.Listener
	accepted atomic.Int32
	open     atomic.Int32
}

// newSilentListener starts a silentListener. With tlsConfig it completes the
// TLS handshake first, so that only the LDAP bind stays unanswered.
func newSilentListener(t *testing.T, tlsConfig *tls.Config) *silentListener {
	t.Helper()
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	if tlsConfig != nil {
		inner = tls.NewListener(inner, tlsConfig)
	}
	s := &silentListener{Listener: inner}
	done := make(chan struct{})
	t.Cleanup(func() {
		close(done)
		_ = inner.Close()
	})
	go func() {
		for {
			conn, err := inner.Accept()
			if err != nil {
				return
			}
			s.accepted.Add(1)
			s.open.Add(1)
			go func() {
				<-done
				_ = conn.Close()
			}()
			go func() {
				_, _ = io.Copy(io.Discard, conn) // ends when the client closes
				s.open.Add(-1)
			}()
		}
	}()
	return s
}

// assertClientClosed checks that the client connected and has closed every
// connection again.
func (s *silentListener) assertClientClosed(t *testing.T) {
	t.Helper()
	assert.Eventually(t, func() bool { return s.accepted.Load() > 0 && s.open.Load() == 0 },
		setupSlack, 5*time.Millisecond, "a socket stayed open: %d accepted, %d open", s.accepted.Load(), s.open.Load())
}

// testTLS returns a server configuration with a certificate for 127.0.0.1 and
// a client configuration that trusts it.
var testTLS = sync.OnceValues(func() (server, client *tls.Config) {
	s := httptest.NewTLSServer(nil)
	defer s.Close()
	roots := x509.NewCertPool()
	roots.AddCert(s.Certificate())
	return &tls.Config{Certificates: s.TLS.Certificates, MinVersion: tls.VersionTLS12},
		&tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
})

func testClientTLS() *tls.Config {
	_, client := testTLS()
	return client
}

// assertSetupEnds runs setup, which has to fail near setupLimit with
// context.DeadlineExceeded.
func assertSetupEnds(t *testing.T, setup func() error) {
	t.Helper()
	done := make(chan error, 1)
	start := time.Now()
	go func() { done <- setup() }()
	select {
	case err := <-done:
		require.ErrorIs(t, err, context.DeadlineExceeded)
		assert.GreaterOrEqual(t, time.Since(start), setupLimit)
	case <-time.After(setupSlack):
		t.Fatalf("still blocked %s after the setup began, its limit is %s", setupSlack, setupLimit)
	}
}

const (
	setupUser     = "CN=admin,DC=example,DC=com"
	setupPassword = "secret"
)

// silentServers are the points at which a server can stop answering during a
// connection setup. start returns its URL and the listener.
var silentServers = map[string]func(t *testing.T) (string, *silentListener){
	"ldap bind": func(t *testing.T) (string, *silentListener) {
		s := newSilentListener(t, nil)
		return "ldap://" + s.Addr().String(), s
	},
	"ldaps handshake": func(t *testing.T) (string, *silentListener) {
		s := newSilentListener(t, nil)
		return "ldaps://" + s.Addr().String(), s
	},
	"ldaps bind": func(t *testing.T) (string, *silentListener) {
		serverTLS, _ := testTLS()
		s := newSilentListener(t, serverTLS)
		return "ldaps://" + s.Addr().String(), s
	},
}

// Every way to give the setup a limit ends it at each of those points, and
// closes the socket.
func TestConnectionSetup_EndsAtItsLimit(t *testing.T) {
	t.Parallel()

	const long = time.Minute
	connect := func(config Config, opts ...Option) error {
		_, err := New(config, setupUser, setupPassword, append([]Option{WithTLS(testClientTLS())}, opts...)...)
		return err
	}
	pooled := func(config Config) (*ConnectionPool, error) {
		config.DialOptions = []ldap.DialOpt{ldap.DialWithTLSConfig(testClientTLS())}
		return NewConnectionPool(&PoolConfig{MaxConnections: 1, ConnectionTimeout: setupLimit}, config, setupUser, setupPassword, nil)
	}
	setups := map[string]func(Config) error{
		"New with WithTimeout": func(c Config) error { return connect(c, WithTimeout(long, setupLimit)) },
		"New with an operation timeout only": func(c Config) error {
			return connect(c, WithTimeout(0, setupLimit))
		},
		"New with WithConnectionOptions": func(c Config) error {
			return connect(c, WithConnectionOptions(&ConnectionOptions{ConnectionTimeout: long, OperationTimeout: setupLimit}))
		},
		"New with a pool": func(c Config) error {
			c.Pool = &PoolConfig{MaxConnections: 2, MinConnections: 2}
			return connect(c, WithTimeout(long, setupLimit))
		},
		"WithCredentials": func(c Config) error {
			c.SkipConnectionCheck = true
			client, err := New(c, setupUser, setupPassword, WithTLS(testClientTLS()), WithTimeout(long, setupLimit))
			if err != nil {
				return err
			}
			client.config.SkipConnectionCheck = false
			_, err = client.WithCredentials("CN=other,DC=example,DC=com", "secret")
			return err
		},
		"GetConnectionContext": func(c Config) error {
			c.SkipConnectionCheck = true
			client, err := New(c, setupUser, setupPassword, WithTLS(testClientTLS()))
			if err != nil {
				return err
			}
			ctx, cancel := context.WithTimeout(context.Background(), setupLimit)
			defer cancel()
			_, err = client.GetConnectionContext(ctx)
			return err
		},
		"NewConnectionPool": func(c Config) error {
			c.DialOptions = []ldap.DialOpt{ldap.DialWithTLSConfig(testClientTLS())}
			_, err := NewConnectionPool(&PoolConfig{MaxConnections: 1, MinConnections: 1, ConnectionTimeout: setupLimit},
				c, setupUser, setupPassword, nil)
			return err
		},
		"pool createConnection": func(c Config) error {
			pool, err := pooled(c)
			if err != nil {
				return err
			}
			defer func() { _ = pool.Close() }()
			_, err = pool.createConnection(context.Background())
			return err
		},
		"pool GetWithCredentials": func(c Config) error {
			pool, err := pooled(c)
			if err != nil {
				return err
			}
			defer func() { _ = pool.Close() }()
			_, err = pool.GetWithCredentials(context.Background(), setupUser, setupPassword)
			return err
		},
	}
	for point, start := range silentServers {
		for name, setup := range setups {
			t.Run(point+"/"+name, func(t *testing.T) {
				t.Parallel()
				url, listener := start(t)
				assertSetupEnds(t, func() error { return setup(Config{Server: url, BaseDN: "DC=example,DC=com"}) })
				listener.assertClientClosed(t)
			})
		}
	}
}

// With a dialer of the caller's, the setup still ends at the operation
// timeout; the dial left behind ends with that dialer's own timeout.
func TestConnectionSetup_CallerDialer(t *testing.T) {
	t.Parallel()

	for point, start := range silentServers {
		t.Run(point, func(t *testing.T) {
			t.Parallel()
			url, listener := start(t)
			assertSetupEnds(t, func() error {
				_, err := New(Config{Server: url, BaseDN: "DC=example,DC=com"}, setupUser, setupPassword,
					WithTLS(testClientTLS()), WithTimeout(time.Minute, setupLimit),
					WithDialOptions(ldap.DialWithDialer(&net.Dialer{Timeout: 2 * setupLimit})))
				return err
			})
			listener.assertClientClosed(t)
		})
	}
}

// A dial option the caller adds after WithTimeout replaces its dialer. When
// that dial completes after the setup has ended, the connection is closed.
func TestConnectionSetup_LateDialIsClosed(t *testing.T) {
	t.Parallel()

	listener := newSilentListener(t, nil)
	dialer := &net.Dialer{Timeout: time.Minute, Control: func(string, string, syscall.RawConn) error {
		time.Sleep(2 * setupLimit)
		return nil
	}}
	assertSetupEnds(t, func() error {
		_, err := New(Config{Server: "ldap://" + listener.Addr().String(), BaseDN: "DC=example,DC=com"}, setupUser, setupPassword,
			WithTimeout(time.Minute, setupLimit), WithDialOptions(ldap.DialWithDialer(dialer)))
		return err
	})
	assert.Zero(t, listener.accepted.Load(), "the caller's dialer was not used")
	listener.assertClientClosed(t)
}

// When the pool ran into the operation timeout, New does not wait for the
// same server once more with a direct connection.
func TestNew_SilentPoolIsNotRetried(t *testing.T) {
	t.Parallel()

	listener := newSilentListener(t, nil)
	assertSetupEnds(t, func() error {
		_, err := New(Config{
			Server: "ldap://" + listener.Addr().String(), BaseDN: "DC=example,DC=com",
			Pool: &PoolConfig{MaxConnections: 2, MinConnections: 2},
		}, setupUser, setupPassword, WithTimeout(time.Minute, setupLimit))
		return err
	})
	assert.Equal(t, int32(1), listener.accepted.Load())
}

// A cancelled context ends a bind that has no other limit.
func TestConnectionSetup_CancelEndsTheBind(t *testing.T) {
	t.Parallel()

	listener := newSilentListener(t, nil)
	client, err := New(Config{Server: "ldap://" + listener.Addr().String(), BaseDN: "DC=example,DC=com", SkipConnectionCheck: true},
		setupUser, setupPassword)
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(setupLimit, cancel)
	done := make(chan error, 1)
	go func() {
		_, err := client.GetConnectionContext(ctx)
		done <- err
	}()
	select {
	case err := <-done:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(setupSlack):
		t.Fatal("the bind ignored the cancellation")
	}
	listener.assertClientClosed(t)
}

// Without any timeout the bind ends after defaultBindTimeout, which is a
// minute, as go-ldap's own limit for the dial. Not parallel, because it sets
// defaultBindTimeout.
func TestConnectionSetup_DefaultBindTimeout(t *testing.T) {
	require.Equal(t, time.Minute, defaultBindTimeout)
	require.Equal(t, ldap.DefaultTimeout, defaultBindTimeout)
	defaultBindTimeout = setupLimit
	t.Cleanup(func() { defaultBindTimeout = time.Minute })

	listener := newSilentListener(t, nil)
	assertSetupEnds(t, func() error {
		_, err := New(Config{Server: "ldap://" + listener.Addr().String(), BaseDN: "DC=example,DC=com"}, setupUser, setupPassword)
		return err
	})
	listener.assertClientClosed(t)
}

// setupGoroutines counts the goroutines of connection setups and of open
// go-ldap connections.
func setupGoroutines() int {
	buf := make([]byte, 1<<20)
	count := 0
	for stack := range strings.SplitSeq(string(buf[:runtime.Stack(buf, true)]), "\n\n") {
		if strings.Contains(stack, "go-ldap/ldap/v3.") || strings.Contains(stack, ".dialContext") || strings.Contains(stack, ".bindContext") {
			count++
		}
	}
	return count
}

// A setup that ran into its limit leaves no goroutine behind. Not parallel,
// because it counts the goroutines of the process.
func TestConnectionSetup_LeavesNoGoroutine(t *testing.T) {
	for point, start := range silentServers {
		t.Run(point, func(t *testing.T) {
			url, _ := start(t)
			before := setupGoroutines()
			for range 3 {
				_, err := New(Config{Server: url, BaseDN: "DC=example,DC=com"}, setupUser, setupPassword,
					WithTLS(testClientTLS()), WithTimeout(time.Minute, setupLimit))
				require.ErrorIs(t, err, context.DeadlineExceeded)
			}
			assert.Eventually(t, func() bool { return setupGoroutines() <= before }, setupSlack, 10*time.Millisecond,
				"goroutines of the ended setups are still running")
		})
	}
}

// The limit holds for the setup, not for the connection: one that was set up
// in time stays usable after the operation timeout has passed.
func TestConnectionSetup_ConnectionOutlivesTheLimit(t *testing.T) {
	t.Parallel()

	server := newFakeLDAPServer(t, func(fakeSearch) fakeResult { return fakeResult{} })
	client, err := New(Config{Server: server.url(), BaseDN: "DC=example,DC=com"}, setupUser, setupPassword,
		WithTimeout(time.Minute, setupLimit))
	require.NoError(t, err)
	conn, err := client.GetConnection()
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()

	time.Sleep(2 * setupLimit)
	_, err = conn.Search(subtreeRequest("cn"))
	assert.NoError(t, err)
}

// bindFilter forwards connections to an LDAP server and drops the bind
// requests that drop selects, so that they stay unanswered.
type bindFilter struct {
	net.Listener
	conns atomic.Int32 // accepted so far
	open  atomic.Int32
}

// newBindFilter starts a bindFilter in front of server. drop gets the number
// of the connection, the number of the bind on it, both from 1, and its DN.
func newBindFilter(t *testing.T, server *fakeLDAPServer, drop func(conn, bind int, dn string) bool) *bindFilter {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	f := &bindFilter{Listener: listener}
	go func() {
		for {
			client, err := listener.Accept()
			if err != nil {
				return
			}
			number := int(f.conns.Add(1))
			f.open.Add(1)
			go func() {
				defer f.open.Add(-1)
				forwardWithoutBinds(client, server.listener.Addr().String(), func(bind int, dn string) bool {
					return drop(number, bind, dn)
				})
			}()
		}
	}()
	return f
}

func forwardWithoutBinds(client net.Conn, address string, drop func(bind int, dn string) bool) {
	defer func() { _ = client.Close() }()
	upstream, err := net.Dial("tcp", address)
	if err != nil {
		return
	}
	defer func() { _ = upstream.Close() }()
	go func() {
		_, _ = io.Copy(client, upstream)
		_ = client.Close()
	}()
	binds := 0
	for {
		packet, err := ber.ReadPacket(client)
		if err != nil {
			return
		}
		if len(packet.Children) > 1 && packet.Children[1].Tag == ldap.ApplicationBindRequest {
			binds++
			dn, _ := packet.Children[1].Children[1].Value.(string)
			if drop(binds, dn) {
				continue
			}
		}
		if _, err := upstream.Write(packet.Bytes()); err != nil {
			return
		}
	}
}

const verifiedUserDN = "CN=jdoe,OU=Users,DC=example,DC=com"

// newVerifyingClient returns a pooled client behind a bindFilter for a
// directory that holds verifiedUserDN.
func newVerifyingClient(t *testing.T, drop func(conn, bind int, dn string) bool) *LDAP {
	t.Helper()
	server := newFakeLDAPServer(t, func(req fakeSearch) fakeResult {
		if !strings.Contains(req.filter, "jdoe") && req.base != verifiedUserDN {
			return fakeResult{}
		}
		return fakeResult{entries: []fakeEntry{{dn: verifiedUserDN, attrs: []fakeAttr{
			{name: "cn", values: []string{"jdoe"}},
			{name: "sAMAccountName", values: []string{"jdoe"}},
			{name: "userAccountControl", values: []string{"512"}},
		}}}}
	})
	filter := newBindFilter(t, server, drop)
	client, err := New(Config{
		Server: "ldap://" + filter.Addr().String(), BaseDN: "DC=example,DC=com", IsActiveDirectory: true,
		Pool: &PoolConfig{MaxConnections: 2, MinConnections: 2},
	}, setupUser, setupPassword, WithTimeout(time.Minute, setupLimit))
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })
	return client
}

// The bind that verifies a password ends at the operation timeout, for an
// existing user and for the dummy bind of an unknown one.
func TestCheckPassword_UnansweredBindEnds(t *testing.T) {
	t.Parallel()

	checks := map[string]func(*LDAP) error{
		"sAMAccountName": func(l *LDAP) error {
			_, err := l.CheckPasswordForSAMAccountName("jdoe", "Passw0rd!")
			return err
		},
		"DN": func(l *LDAP) error {
			_, err := l.CheckPasswordForDN(verifiedUserDN, "Passw0rd!")
			return err
		},
	}
	for name, check := range checks {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			client := newVerifyingClient(t, func(_, _ int, dn string) bool { return dn != setupUser })
			assertSetupEnds(t, func() error { return check(client) })
		})
	}

	unknown := map[string]func(*LDAP) error{
		"unknown sAMAccountName": func(l *LDAP) error {
			_, err := l.CheckPasswordForSAMAccountName("nobody", "Passw0rd!")
			return err
		},
		"unknown DN": func(l *LDAP) error {
			_, err := l.CheckPasswordForDN("CN=nobody,DC=example,DC=com", "Passw0rd!")
			return err
		},
	}
	for name, check := range unknown {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			client := newVerifyingClient(t, func(_, _ int, dn string) bool { return dn != setupUser })
			start := time.Now()
			require.ErrorIs(t, check(client), ErrUserNotFound)
			assert.Less(t, time.Since(start), setupSlack)
			assert.GreaterOrEqual(t, time.Since(start), setupLimit, "the dummy bind was not sent")
		})
	}
}

// When the service account's rebind after a password check stays unanswered,
// the check still reports its result, and the connection, whose identity is
// unknown, does not go back to the pool.
func TestCheckPassword_UnansweredRebindDropsTheConnection(t *testing.T) {
	t.Parallel()

	client := newVerifyingClient(t, func(_, bind int, _ string) bool { return bind > 2 })
	start := time.Now()
	user, err := client.CheckPasswordForDN(verifiedUserDN, "Passw0rd!")
	require.NoError(t, err)
	assert.Equal(t, verifiedUserDN, user.DN())
	assert.Less(t, time.Since(start), setupSlack)
	assert.Equal(t, int32(1), client.connPool.Stats().TotalConnections)
}

// A pool that cannot open its minimum of connections closes those it opened.
func TestNewConnectionPool_FailedWarmupClosesTheOpenedConnections(t *testing.T) {
	t.Parallel()

	server := newFakeLDAPServer(t, func(fakeSearch) fakeResult { return fakeResult{} })
	filter := newBindFilter(t, server, func(conn, _ int, _ string) bool { return conn == 2 })
	_, err := NewConnectionPool(&PoolConfig{MaxConnections: 2, MinConnections: 2, ConnectionTimeout: setupLimit},
		Config{Server: "ldap://" + filter.Addr().String()}, setupUser, setupPassword, nil)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	assert.Eventually(t, func() bool { return filter.open.Load() == 0 }, setupSlack, 5*time.Millisecond,
		"the first connection stayed open")
}

// New without a connection check keeps returning a client when the server
// does not answer the pool.
func TestNew_SkipConnectionCheckToleratesASilentPool(t *testing.T) {
	t.Parallel()

	listener := newSilentListener(t, nil)
	client, err := New(Config{
		Server: "ldap://" + listener.Addr().String(), BaseDN: "DC=example,DC=com",
		SkipConnectionCheck: true, Pool: &PoolConfig{MaxConnections: 1, MinConnections: 1},
	}, setupUser, setupPassword, WithTimeout(time.Minute, setupLimit))
	require.NoError(t, err)
	assert.Nil(t, client.connPool)
	listener.assertClientClosed(t)
}
