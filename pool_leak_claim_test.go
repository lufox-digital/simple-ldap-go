package ldap

import (
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// onMessage is a log handler that runs do when message is logged.
type onMessage struct {
	message string
	do      func()
}

func (h onMessage) Enabled(context.Context, slog.Level) bool { return true }
func (h onMessage) WithAttrs([]slog.Attr) slog.Handler       { return h }
func (h onMessage) WithGroup(string) slog.Handler            { return h }
func (h onMessage) Handle(_ context.Context, r slog.Record) error {
	if r.Message == h.message {
		h.do()
	}
	return nil
}

// The leak monitor collects the leaked connections first and handles them one
// by one. One that its caller gave back in the meantime, or that another
// caller has checked out since, is no leak any more.
func TestPool_MonitorLeavesAReturnedConnection(t *testing.T) {
	t.Parallel()

	for name, tt := range map[string]struct {
		lentAgain bool
		want      poolCounts
	}{
		"given back": {false, twoIdle},
		"lent again": {true, poolCounts{tracked: 2, checkedOut: 2, total: 2, active: 2}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			pool := newReplacementPool(t)
			conn, err := pool.Get(context.Background())
			require.NoError(t, err)
			pool.connMapMu.Lock()
			pool.connMap[conn].checkedOutAt = time.Now().Add(-3 * time.Hour)
			pool.connMapMu.Unlock()

			pool.logger = slog.New(onMessage{"leak_monitor_found_leaks", func() {
				assert.NoError(t, pool.Put(conn))
				if tt.lentAgain {
					for range 2 {
						_, err := pool.Get(context.Background())
						assert.NoError(t, err)
					}
				}
			}})
			pool.monitorLeaks()
			assert.Equal(t, tt.want, countPool(pool))
			assert.False(t, conn.IsClosing(), "a connection in use, or idle, was closed")
			assert.Zero(t, pool.stats.LeakedConnections)
		})
	}
}
