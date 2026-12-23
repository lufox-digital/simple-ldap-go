package ldap

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The thresholds of the leak monitor have the defaults that PoolConfig names.
func TestPool_LeakThresholdDefaults(t *testing.T) {
	t.Parallel()

	for name, tt := range map[string]struct{ detection, eviction, wantDetection, wantEviction time.Duration }{
		"not set":  {0, 0, 5 * time.Minute, 10 * time.Minute},
		"negative": {-1, -1, 5 * time.Minute, 10 * time.Minute},
		"set":      {time.Hour, 2 * time.Hour, time.Hour, 2 * time.Hour},
	} {
		t.Run(name, func(t *testing.T) {
			var pool *ConnectionPool
			require.NotPanics(t, func() {
				var err error
				pool, err = NewConnectionPool(&PoolConfig{
					MaxConnections: 1, EnableSelfHealing: true,
					LeakDetectionThreshold: tt.detection, LeakEvictionThreshold: tt.eviction,
				}, Config{Server: "ldap://127.0.0.1:1", BaseDN: "DC=example,DC=com"}, setupUser, setupPassword, nil)
				require.NoError(t, err)
			})
			t.Cleanup(func() { _ = pool.Close() })
			assert.Equal(t, tt.wantDetection, pool.config.LeakDetectionThreshold)
			assert.Equal(t, tt.wantEviction, pool.config.LeakEvictionThreshold)
		})
	}
}
