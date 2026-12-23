package ldap

import (
	"context"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newHealthCheckServer starts a server that stops answering the pool's health
// check once stalled is set. It answers every other search.
func newHealthCheckServer(t *testing.T) (server *fakeLDAPServer, stalled *atomic.Bool) {
	t.Helper()
	block := make(chan struct{})
	stalled = &atomic.Bool{}
	server = newFakeLDAPServer(t, func(req fakeSearch) fakeResult {
		if len(req.attributes) == 1 && req.attributes[0] == "1.1" {
			if stalled.Load() {
				<-block
			}
			return fakeResult{}
		}
		stalled.Store(true) // the next health check is the one of the return
		return answerUserAndGroup(req)
	})
	t.Cleanup(func() { close(block) })
	return server, stalled
}

// The health check on the return of a connection ends with the context of the
// operation.
func TestReleaseConnection_HealthCheckEndsWithTheContext(t *testing.T) {
	t.Parallel()

	server, _ := newHealthCheckServer(t)
	client, err := New(Config{Server: server.url(), BaseDN: "DC=example,DC=com",
		Pool: &PoolConfig{MaxConnections: 1, MinConnections: 1}}, setupUser, setupPassword)
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = client.FindUserByDNContext(ctx, stalledUserDN)
	require.NoError(t, err, "the search was answered in time")
	assert.Less(t, time.Since(start), 3*time.Second, "the return waited for the health check's own limit of 5s")
}

// A replacement whose health check fails is closed, so it is reported as an
// error, and at the latest when the context ends.
func TestAddIdleConnection_ReportsADiscardedConnection(t *testing.T) {
	t.Parallel()

	t.Run("health check stalls", func(t *testing.T) {
		t.Parallel()
		server, stalled := newHealthCheckServer(t)
		pool, err := NewConnectionPool(&PoolConfig{MaxConnections: 2, MinConnections: 0},
			Config{Server: server.url(), BaseDN: "DC=example,DC=com"}, setupUser, setupPassword, nil)
		require.NoError(t, err)
		t.Cleanup(func() { _ = pool.Close() })
		stalled.Store(true)

		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		defer cancel()
		start := time.Now()
		require.ErrorIs(t, pool.addIdleConnection(ctx), ErrConnectionUnhealthy)
		assert.Less(t, time.Since(start), 3*time.Second)
		assert.Equal(t, poolCounts{}, countPool(pool))
	})
	t.Run("health check is refused", func(t *testing.T) {
		t.Parallel()
		server := newFakeLDAPServer(t, func(fakeSearch) fakeResult {
			return fakeResult{resultCode: ldap.LDAPResultInsufficientAccessRights}
		})
		pool, err := NewConnectionPool(&PoolConfig{MaxConnections: 2, MinConnections: 0},
			Config{Server: server.url(), BaseDN: "DC=example,DC=com"}, setupUser, setupPassword, nil)
		require.NoError(t, err)
		t.Cleanup(func() { _ = pool.Close() })
		require.ErrorIs(t, pool.addIdleConnection(context.Background()), ErrConnectionUnhealthy)
		assert.Equal(t, poolCounts{}, countPool(pool))
	})
}

// GetConnectionContext returns the context's own error, also when the context
// ends during the setup of the connection.
func TestGetConnectionContext_ReturnsTheBareContextError(t *testing.T) {
	t.Parallel()

	for point, start := range silentServers {
		for poolName, pool := range map[string]*PoolConfig{"direct": nil, "pooled": {MaxConnections: 1, GetTimeout: time.Millisecond}} {
			for name, want := range map[string]error{"deadline": context.DeadlineExceeded, "cancel": context.Canceled} {
				t.Run(strings.Join([]string{point, poolName, name}, "/"), func(t *testing.T) {
					t.Parallel()
					url, _ := start(t)
					client, err := New(Config{Server: url, BaseDN: "DC=example,DC=com", Pool: pool, SkipConnectionCheck: true},
						setupUser, setupPassword, WithTLS(testClientTLS()))
					require.NoError(t, err)
					t.Cleanup(func() { _ = client.Close() })

					ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
					if want == context.Canceled {
						ctx, cancel = context.WithCancel(context.Background())
						time.AfterFunc(200*time.Millisecond, cancel)
					}
					defer cancel()
					_, err = client.GetConnectionContext(ctx)
					assert.True(t, err == want, "got %v", err) // callers compare with ==
				})
			}
		}
	}
}

// newDeafAfterBindServer forwards to server and stops reading a connection
// after the bind of dn, whose answer still arrives.
func newDeafAfterBindServer(t *testing.T, server *fakeLDAPServer, dn string) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	done := make(chan struct{})
	t.Cleanup(func() { close(done); _ = listener.Close() })
	serve := func(client net.Conn) {
		defer func() { _ = client.Close() }()
		upstream, err := net.Dial("tcp", server.listener.Addr().String())
		if err != nil {
			return
		}
		defer func() { _ = upstream.Close() }()
		go func() { _, _ = io.Copy(client, upstream) }()
		for {
			packet, err := ber.ReadPacket(client)
			if err != nil {
				return
			}
			if _, err := upstream.Write(packet.Bytes()); err != nil {
				return
			}
			if op := packet.Children[1]; op.Tag == ldap.ApplicationBindRequest && op.Children[1].Value == dn {
				<-done
				return
			}
		}
	}
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go serve(conn)
		}
	}()
	return "ldap://" + listener.Addr().String()
}

// A password write that the server does not read blocks go-ldap in the write.
// The change ends with its context all the same.
func TestChangePassword_EndsABlockedWrite(t *testing.T) {
	t.Parallel()

	url := newDeafAfterBindServer(t, newFakeLDAPServer(t, answerUserAndGroup), stalledUserDN)
	client, err := New(Config{Server: url, BaseDN: "DC=example,DC=com"}, setupUser, setupPassword)
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })
	tooLong := strings.Repeat("N3wPassw0rd!", 1<<20) // more than the socket buffers hold
	err = assertEndsWithContext(t, client, func(ctx context.Context, l *LDAP) error {
		return l.ChangePasswordForSAMAccountNameContext(ctx, "jdoe", "0ldPassw0rd!", tooLong)
	})
	require.ErrorIs(t, err, context.DeadlineExceeded)
}

// rangeSelector is an object whose type asks for a range of member itself.
type rangeSelector struct {
	stallingObject
	attributes []string
}

func (o *rangeSelector) GetSearchAttributes() []string { return []string{"cn", "member;range=2-3"} }
func (o *rangeSelector) FromEntry(entry *ldap.Entry) (*rangeSelector, error) {
	selected := &rangeSelector{stallingObject: stallingObject{dn: entry.DN}}
	for _, attr := range entry.Attributes {
		selected.attributes = append(selected.attributes, attr.Name)
	}
	return selected, nil
}

// A range that the type itself requests reaches FromEntry as the server
// returned it.
func TestGenericSearch_KeepsARequestedRange(t *testing.T) {
	t.Parallel()

	server := newFakeLDAPServer(t, func(req fakeSearch) fakeResult {
		return fakeResult{entries: []fakeEntry{{dn: stalledGroupDN, attrs: []fakeAttr{
			{name: "cn", values: []string{"staff"}}, {name: "member;range=2-3", values: []string{"CN=c", "CN=d"}},
		}}}}
	})
	client := newFakeClient(t, server, nil)
	want := []string{"cn", "member;range=2-3"}

	found, err := FindByDN[*rangeSelector](context.Background(), client, stalledGroupDN)
	require.NoError(t, err)
	assert.Equal(t, want, found.attributes)
	objects, err := Search[*rangeSelector](context.Background(), client, "(objectClass=group)", "")
	require.NoError(t, err)
	require.Len(t, objects, 1)
	assert.Equal(t, want, objects[0].attributes)
	assert.Len(t, server.recorded(), 2, "a follow-up request was sent")
}
