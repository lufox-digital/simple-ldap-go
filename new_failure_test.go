package ldap

import (
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// clientGoroutines counts the goroutines that run a method of a cache, a
// connection pool or a performance monitor.
func clientGoroutines() int {
	buf := make([]byte, 4<<20)
	count := 0
	for stack := range strings.SplitSeq(string(buf[:runtime.Stack(buf, true)]), "\n\n") {
		if strings.Contains(stack, "(*LRUCache).") || strings.Contains(stack, "(*ConnectionPool).") ||
			strings.Contains(stack, "(*PerformanceMonitor).") {
			count++
		}
	}
	return count
}

// A New that fails stops the background work of the parts it had already
// built, since the caller gets no client to close. Not parallel, because it
// counts the goroutines of the process.
func TestNew_FailureLeavesNoGoroutine(t *testing.T) {
	for name, config := range map[string]Config{
		"cache":                  {EnableCache: true},
		"metrics":                {EnableMetrics: true},
		"pool without a minimum": {Pool: &PoolConfig{MaxConnections: 1}},
		"all":                    {EnableOptimizations: true, Pool: &PoolConfig{MaxConnections: 1}},
	} {
		t.Run(name, func(t *testing.T) {
			listener := newSilentListener(t, nil)
			config.Server = "ldap://" + listener.Addr().String()
			config.BaseDN = "DC=example,DC=com"
			before := clientGoroutines()
			for range 3 {
				_, err := New(config, setupUser, setupPassword, WithTimeout(time.Second, 100*time.Millisecond))
				require.Error(t, err)
			}
			if !assert.Eventually(t, func() bool { return clientGoroutines() <= before }, 2*time.Second, 10*time.Millisecond) {
				t.Logf("%d goroutines before, %d after", before, clientGoroutines())
			}
		})
	}
}
