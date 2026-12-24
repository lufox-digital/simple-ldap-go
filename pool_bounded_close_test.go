package ldap

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/require"
)

// deafServer accepts one connection, answers its bind and reads nothing after
// it.
func deafServer(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	done := make(chan struct{})
	var serving sync.WaitGroup
	t.Cleanup(func() {
		close(done)
		_ = listener.Close()
		serving.Wait()
	})
	serving.Go(func() {
		conn, err := listener.Accept()
		_ = listener.Close()
		if err != nil {
			return
		}
		_ = conn.(*net.TCPConn).SetReadBuffer(4096)
		defer func() { _ = conn.Close() }()
		packet, err := ber.ReadPacket(conn)
		if err != nil {
			return
		}
		messageID, _ := packet.Children[0].Value.(int64)
		(&fakeLDAPServer{}).write(conn, messageID, ldap.ApplicationBindResponse, nil, ldap.LDAPResultSuccess)
		<-done
	})
	return "ldap://" + listener.Addr().String()
}

// waitWriting waits until go-ldap's writer of conn waits for the server.
func waitWriting(t *testing.T, conn *ldap.Conn) {
	t.Helper()
	writer := fmt.Sprintf("(*Conn).processMessages(%p", conn)
	require.Eventually(t, func() bool {
		buf := make([]byte, 1<<20)
		for g := range strings.SplitSeq(string(buf[:runtime.Stack(buf, true)]), "\n\n") {
			if strings.Contains(g, "[IO wait") && strings.Contains(g, writer) {
				return true
			}
		}
		return false
	}, 20*time.Second, 5*time.Millisecond)
}

// A lent connection whose write waits for a server that has stopped reading
// blocks none of the calls that close it, also when two of them do so at the
// same moment. Not parallel: it reads the stacks of all goroutines again and
// again, which slows down tests that measure time.
func TestPool_ClosesAConnectionThatIsWriting(t *testing.T) {
	for name, closeIt := range map[string]func(*ConnectionPool, *ldap.Conn){
		"Close": func(pool *ConnectionPool, _ *ldap.Conn) { _ = pool.Close() },
		"leak monitor": func(pool *ConnectionPool, conn *ldap.Conn) {
			pool.connMapMu.Lock()
			pool.connMap[conn].checkedOutAt = time.Now().Add(-3 * time.Hour)
			pool.connMapMu.Unlock()
			pool.monitorLeaks()
		},
		"Close while Put closes it": func(pool *ConnectionPool, conn *ldap.Conn) {
			pool.wg.Add(1) // holds Close between marking the pool as closed and closing conn
			var calls sync.WaitGroup
			calls.Go(func() { _ = pool.Close() })
			for closed := false; !closed; time.Sleep(time.Millisecond) {
				pool.mu.RLock()
				closed = pool.closed
				pool.mu.RUnlock()
			}
			calls.Go(func() { _ = pool.Put(conn) })
			for !conn.IsClosing() {
				time.Sleep(time.Millisecond)
			}
			pool.wg.Done()
			calls.Wait()
		},
		"Put after the pool gave it up": func(pool *ConnectionPool, conn *ldap.Conn) {
			pool.connMapMu.Lock()
			delete(pool.connMap, conn)
			pool.connMapMu.Unlock()
			_ = pool.Put(conn)
		},
		"ReleaseConnection without a pool": func(_ *ConnectionPool, conn *ldap.Conn) {
			_ = (&LDAP{logger: slog.Default()}).ReleaseConnection(conn)
		},
	} {
		t.Run(name, func(t *testing.T) {
			pool, err := NewConnectionPool(&PoolConfig{
				MaxConnections: 1, HealthCheckInterval: time.Hour, MaxIdleTime: time.Hour, ConnectionTimeout: time.Second,
				EnableSelfHealing: true, LeakDetectionThreshold: time.Hour, LeakEvictionThreshold: 2 * time.Hour,
			}, Config{Server: deafServer(t), BaseDN: "DC=example,DC=com"}, setupUser, setupPassword, nil)
			require.NoError(t, err)
			conn, err := pool.Get(context.Background())
			require.NoError(t, err)

			request := ldap.NewModifyRequest(stalledUserDN, nil)
			request.Replace("description", []string{strings.Repeat("x", 8<<20)}) // more than the socket buffers hold
			go func() { _ = conn.Modify(request) }()
			waitWriting(t, conn)

			closed := make(chan struct{})
			go func() { closeIt(pool, conn); close(closed) }()
			select {
			case <-closed:
			case <-time.After(10 * time.Second):
				t.Fatal("still waiting for the write after 10s")
			}
			go func() { _ = pool.Close() }()
		})
	}
}
