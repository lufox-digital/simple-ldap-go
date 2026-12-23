package ldap

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/require"
)

// Config.DialTimeout ends the dial with the TLS handshake. A dialer from
// WithTimeout or from the caller's dial options comes before it.
func TestConfigDialTimeout(t *testing.T) {
	t.Parallel()

	caller := WithDialOptions(ldap.DialWithDialer(&net.Dialer{Timeout: setupLimit}))
	tests := map[string]struct {
		dialTimeout time.Duration
		connect     func(Config) error
	}{
		"direct": {setupLimit, func(c Config) error {
			_, err := New(c, setupUser, setupPassword, WithTLS(testClientTLS()))
			return err
		}},
		"pool": {setupLimit, func(c Config) error {
			c.DialOptions = []ldap.DialOpt{ldap.DialWithTLSConfig(testClientTLS())}
			_, err := NewConnectionPool(&PoolConfig{MaxConnections: 1, MinConnections: 1}, c, setupUser, setupPassword, nil)
			return err
		}},
		"WithTimeout comes first": {time.Minute, func(c Config) error {
			_, err := New(c, setupUser, setupPassword, WithTimeout(setupLimit, 0))
			return err
		}},
		"the caller's dialer comes first": {time.Minute, func(c Config) error {
			_, err := New(c, setupUser, setupPassword, caller)
			return err
		}},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			url, listener := silentServers["ldaps handshake"](t)
			assertSetupEnds(t, func() error {
				return tt.connect(Config{Server: url, BaseDN: "DC=example,DC=com", DialTimeout: tt.dialTimeout})
			})
			listener.assertClientClosed(t)
		})
	}
}

// DialTimeout limits the dial alone: it does not cut a slow bind short.
func TestConfigDialTimeout_DoesNotLimitTheBind(t *testing.T) {
	t.Parallel()

	listener := newSilentListener(t, nil)
	client, err := New(Config{
		Server: "ldap://" + listener.Addr().String(), BaseDN: "DC=example,DC=com",
		DialTimeout: 100 * time.Millisecond, SkipConnectionCheck: true,
	}, setupUser, setupPassword)
	require.NoError(t, err)
	assertSetupEnds(t, func() error {
		ctx, cancel := context.WithTimeout(context.Background(), setupLimit)
		defer cancel()
		_, err := client.GetConnectionContext(ctx)
		return err
	})
}
