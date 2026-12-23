package ldap

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newPrivateCA returns the TLS configuration of a server on 127.0.0.1 whose
// certificate a private CA has signed, and that of a client that trusts the CA.
func newPrivateCA(t *testing.T) (server, client *tls.Config) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	serverKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "private CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	require.NoError(t, err)
	ca, err = x509.ParseCertificate(caDER)
	require.NoError(t, err)

	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "directory"},
		NotBefore: ca.NotBefore, NotAfter: ca.NotAfter,
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		KeyUsage:    x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, ca, &serverKey.PublicKey, caKey)
	require.NoError(t, err)

	roots := x509.NewCertPool()
	roots.AddCert(ca)
	return &tls.Config{
			Certificates: []tls.Certificate{{Certificate: [][]byte{leafDER}, PrivateKey: serverKey}},
			MinVersion:   tls.VersionTLS12,
		},
		&tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
}

// newPrivateCAServer starts an ldaps:// server that knows one user and returns
// its URL and the configuration of a client that trusts it.
func newPrivateCAServer(t *testing.T) (url string, trusting *tls.Config) {
	t.Helper()
	serverTLS, trusting := newPrivateCA(t)
	server := newStallingServer(t)
	listener, err := tls.Listen("tcp", "127.0.0.1:0", serverTLS)
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go forwardWithoutBinds(conn, server.listener.Addr().String(), func(int, string) bool { return false })
		}
	}()
	return "ldaps://" + listener.Addr().String(), trusting
}

func tlsTestConfig(url string, tlsConfig *tls.Config) Config {
	return Config{Server: url, BaseDN: "DC=example,DC=com", TLSConfig: tlsConfig}
}

// Every connection of a client is dialled with Config.TLSConfig.
func TestConfigTLSConfig_AppliesToEveryConnection(t *testing.T) {
	t.Parallel()

	withClient := func(pool *PoolConfig, use func(*LDAP) error) func(Config) error {
		return func(config Config) error {
			config.Pool = pool
			client, err := New(config, setupUser, setupPassword)
			if err != nil {
				return err
			}
			defer func() { _ = client.Close() }()
			return use(client)
		}
	}
	find := func(l *LDAP) error {
		_, err := l.FindUserByDN(stalledUserDN)
		return err
	}
	for name, connect := range map[string]func(Config) error{
		"direct": withClient(nil, find),
		"pooled": withClient(&PoolConfig{MaxConnections: 2, MinConnections: 1}, func(l *LDAP) error {
			if l.connPool == nil {
				return assert.AnError // New works without a pool it cannot create
			}
			return find(l)
		}),
		"WithCredentials": withClient(nil, func(l *LDAP) error {
			other, err := l.WithCredentials(stalledUserDN, setupPassword)
			if err != nil {
				return err
			}
			defer func() { _ = other.Close() }()
			return find(other)
		}),
		"CheckPasswordForDN": withClient(nil, func(l *LDAP) error {
			_, err := l.CheckPasswordForDN(stalledUserDN, setupPassword)
			return err
		}),
		"password change": withClient(nil, func(l *LDAP) error {
			conn, err := l.dialAndBind(t.Context(), stalledUserDN, setupPassword)
			if err != nil {
				return err
			}
			return conn.Close()
		}),
		"NewConnectionPool": func(config Config) error {
			pool, err := NewConnectionPool(&PoolConfig{MaxConnections: 1, MinConnections: 1}, config, setupUser, setupPassword, nil)
			if err != nil {
				return err
			}
			return pool.Close()
		},
		"NewSecureClient": func(config Config) error {
			client, err := NewSecureClient(config, setupUser, setupPassword)
			if err != nil {
				return err
			}
			return client.Close()
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			url, trusting := newPrivateCAServer(t)
			require.NoError(t, connect(tlsTestConfig(url, trusting)))

			var unknown x509.UnknownAuthorityError
			require.ErrorAs(t, connect(tlsTestConfig(url, nil)), &unknown, "the server is trusted without the CA")
		})
	}
}

// A TLS configuration given as an option comes before the field, and an option
// that is not about TLS leaves the field in place.
func TestConfigTLSConfig_OptionComesFirst(t *testing.T) {
	t.Parallel()

	url, trusting := newPrivateCAServer(t)
	other := &tls.Config{RootCAs: x509.NewCertPool(), MinVersion: tls.VersionTLS12} // trusts nobody
	dialer := &net.Dialer{Timeout: 5 * time.Second}

	for name, tt := range map[string]struct {
		field       *tls.Config
		dialOptions []ldap.DialOpt
		option      Option
		wantErr     bool
	}{
		"WithTLS trusts":               {field: other, option: WithTLS(trusting)},
		"WithTLS does not trust":       {field: trusting, option: WithTLS(other), wantErr: true},
		"DialOptions trusts":           {field: other, dialOptions: []ldap.DialOpt{ldap.DialWithTLSConfig(trusting)}},
		"DialOptions does not trust":   {field: trusting, dialOptions: []ldap.DialOpt{ldap.DialWithTLSConfig(other)}, wantErr: true},
		"WithDialOptions trusts":       {field: other, option: WithDialOptions(ldap.DialWithTLSConfig(trusting))},
		"WithTimeout keeps the field":  {field: trusting, option: WithTimeout(5*time.Second, 5*time.Second)},
		"a dialer keeps the field":     {field: trusting, dialOptions: []ldap.DialOpt{ldap.DialWithDialer(dialer)}},
		"WithTLS(nil) keeps the field": {field: trusting, option: WithTLS(nil)},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			config := tlsTestConfig(url, tt.field)
			config.DialOptions = tt.dialOptions
			var options []Option
			if tt.option != nil {
				options = append(options, tt.option)
			}
			client, err := New(config, setupUser, setupPassword, options...)
			if tt.wantErr {
				var unknown x509.UnknownAuthorityError
				require.ErrorAs(t, err, &unknown)
				return
			}
			require.NoError(t, err)
			require.NoError(t, client.Close())
		})
	}
}
