package ldap

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"log/slog"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newPrivateCA returns the TLS configuration of a server on 127.0.0.1 whose
// certificate a private CA has signed, that of a client that trusts the CA, and
// the CA in PEM form.
func newPrivateCA(t *testing.T) (server, client *tls.Config, caPEM string) {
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
		&tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
}

// newPrivateCAServer starts an ldaps:// server that knows one user and returns
// its URL, the configuration of a client that trusts it, and its CA in PEM form.
func newPrivateCAServer(t *testing.T) (url string, trusting *tls.Config, caPEM string) {
	t.Helper()
	serverTLS, trusting, caPEM := newPrivateCA(t)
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
	return "ldaps://" + listener.Addr().String(), trusting, caPEM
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
			url, trusting, _ := newPrivateCAServer(t)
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

	url, trusting, _ := newPrivateCAServer(t)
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

// The RootCAs of a TLSConfig replace the CAs of the system. An entry without a
// certificate adds no trust.
func TestCreateSecureTLSConfig_RootCAs(t *testing.T) {
	t.Parallel()

	url, _, caPEM := newPrivateCAServer(t)
	_, _, otherPEM := newPrivateCA(t)

	for name, tt := range map[string]struct {
		rootCAs   []string
		wantErr   bool
		wantValid bool
	}{
		"the CA":                 {rootCAs: []string{caPEM}, wantValid: true},
		"a second entry":         {rootCAs: []string{otherPEM, caPEM}, wantValid: true},
		"two in one entry":       {rootCAs: []string{otherPEM + caPEM}, wantValid: true},
		"another CA":             {rootCAs: []string{otherPEM}, wantErr: true, wantValid: true},
		"no certificate in it":   {rootCAs: []string{"/etc/ssl/ca.pem"}, wantErr: true},
		"none, the system's CAs": {wantErr: true, wantValid: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			tlsConfig := CreateSecureTLSConfig(&TLSConfig{RootCAs: tt.rootCAs})
			assert.Equal(t, len(tt.rootCAs) == 0, tlsConfig.RootCAs == nil, "nil means the system's CAs")
			if tt.wantValid {
				require.NoError(t, ValidateTLSConfig(tlsConfig))
			} else {
				require.ErrorContains(t, ValidateTLSConfig(tlsConfig), "no certificate")
			}

			client, err := New(tlsTestConfig(url, tlsConfig), setupUser, setupPassword)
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

// New warns once when the TLS configuration it dials with does not verify the
// server's certificate.
func TestNew_WarnsAboutUnverifiedCertificates(t *testing.T) {
	t.Parallel()

	insecure := &tls.Config{InsecureSkipVerify: true, ServerName: "secret.example.com"} // #nosec G402 -- the case under test
	verifying := &tls.Config{MinVersion: tls.VersionTLS12}
	const server = "ldaps://127.0.0.1:636"

	for name, tt := range map[string]struct {
		server  string
		field   *tls.Config
		options []Option
		source  string // empty means no warning
	}{
		"field":                        {server: server, field: insecure, source: "Config.TLSConfig"},
		"upper case scheme":            {server: "LDAPS://127.0.0.1:636", field: insecure, source: "Config.TLSConfig"},
		"WithTLS":                      {server: server, options: []Option{WithTLS(insecure)}, source: "WithTLS"},
		"WithTLS over the field":       {server: server, field: insecure, options: []Option{WithTLS(insecure)}, source: "WithTLS"},
		"with a dialer":                {server: server, field: insecure, options: []Option{WithTimeout(time.Second, time.Second)}, source: "Config.TLSConfig"},
		"no TLS configuration":         {server: server},
		"VerifyConnection":             {server: server, field: &tls.Config{InsecureSkipVerify: true, VerifyConnection: func(tls.ConnectionState) error { return nil }}},
		"VerifyPeerCertificate":        {server: server, options: []Option{WithTLS(&tls.Config{InsecureSkipVerify: true, VerifyPeerCertificate: func([][]byte, [][]*x509.Certificate) error { return nil }})}},
		"verifying field":              {server: server, field: verifying},
		"WithTLS replaces the field":   {server: server, field: insecure, options: []Option{WithTLS(verifying)}},
		"dial option replaces field":   {server: server, field: insecure, options: []Option{WithDialOptions(ldap.DialWithTLSConfig(verifying))}},
		"dial option replaces WithTLS": {server: server, options: []Option{WithTLS(insecure), WithDialOptions(ldap.DialWithTLSConfig(verifying))}},
		"no TLS connection":            {server: "ldap://127.0.0.1:389", field: insecure},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var buf bytes.Buffer
			config := tlsTestConfig(tt.server, tt.field)
			config.SkipConnectionCheck = true
			config.Logger = slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn}))
			client, err := New(config, setupUser, setupPassword, tt.options...)
			require.NoError(t, err)
			require.NoError(t, client.Close())

			if tt.source == "" {
				assert.Empty(t, buf.String())
				return
			}
			assert.Equal(t, 1, strings.Count(buf.String(), "\n"), buf.String())
			assert.Contains(t, buf.String(), "tls_certificate_verification_disabled")
			assert.Contains(t, buf.String(), "source="+tt.source)
			assert.NotContains(t, buf.String(), setupPassword)
		})
	}
}
