# Security Guide for simple-ldap-go

This document provides comprehensive security guidance for using the simple-ldap-go library safely in production environments.

## Table of Contents

1. [Security Overview](#security-overview)
2. [Threat Model](#threat-model)
3. [Security Features](#security-features)
4. [Secure Configuration](#secure-configuration)
5. [Input Validation](#input-validation)
6. [TLS Security](#tls-security)
7. [Credential Management](#credential-management)
8. [Attack Prevention](#attack-prevention)
9. [Security Monitoring](#security-monitoring)
10. [Best Practices](#best-practices)
11. [Security Checklist](#security-checklist)
12. [Verifying a Release](#verifying-a-release)

## Security Overview

The library verifies server certificates, refuses password writes to Active Directory without `ldaps://`, escapes the filter values it builds, and masks the account name in the `_masked` fields of the log records of a password check. The `error` field and the records of its user lookup, above all those at debug level, hold the name in plain text. The rest of this guide is about what your application sets up with it:

- **TLS**: `Config.TLSConfig`, `WithTLS`, `CreateSecureTLSConfig` and `ValidateTLSConfig`
- **Input validation**: `ValidateDN`, `ValidateLDAPFilter` and `Validator`
- **Injection prevention**: `EscapeFilterValue` for the filters you build yourself
- **Credentials**: `SecureCredential`, which clears its copy of a password
- **Rate limiting**: `RateLimiter`, which your application calls before a password check
- **Security events**: the structured log of the client

### Security Architecture

```
┌──────────────────┐    ┌──────────────────┐    ┌──────────────────┐
│   Application    │    │  simple-ldap-go  │    │   LDAP Server    │
│                  │    │                  │    │                  │
│ Input validation │───→│ Filter escaping  │    │                  │
│ Rate limiting    │    │ TLS settings     │───→│ Secure channel   │
│ Access control   │    │ Structured log   │    │ Access rights    │
└──────────────────┘    └──────────────────┘    └──────────────────┘
```

## Threat Model

### Threats Addressed

1. **LDAP Injection Attacks**
   - Filter manipulation
   - DN traversal attacks  
   - Object enumeration
   - Authentication bypass

2. **Transport Layer Attacks**
   - Man-in-the-middle attacks
   - Certificate spoofing
   - Protocol downgrade attacks
   - Eavesdropping

3. **Credential-based Attacks**
   - Credential theft
   - Password brute force
   - Credential reuse
   - Memory dumps

4. **Denial of Service**
   - Resource exhaustion
   - Connection flooding
   - Complex query attacks

5. **Data Exposure**
   - Sensitive data logging
   - Information disclosure
   - Memory leaks
   - Side-channel attacks

### Attack Vectors

- **Network**: Unencrypted connections, weak TLS configuration
- **Application**: Insufficient input validation, improper error handling
- **Authentication**: Weak credentials, credential exposure
- **Authorization**: Privilege escalation, access control bypass
- **Data**: Information disclosure, sensitive data in logs

## Security Features

### What Is in Effect

| Protection | In effect |
|---------|-------------|
| Certificate and host name verification for `ldaps://` | Always, unless the TLS configuration sets `InsecureSkipVerify` |
| Your TLS settings | When you set `Config.TLSConfig` or pass `WithTLS` |
| `ldaps://` for password writes to Active Directory | Always (`ErrActiveDirectoryMustBeLDAPS`) |
| Escaping of the filter values of the finders | Always |
| Escaping and validation of a filter you pass to `Search` | When you call `EscapeFilterValue` and `ValidateLDAPFilter` |
| Rate limiting of password checks | When you call a `RateLimiter` |
| Restriction to client networks | When your application checks the address; `ValidateIPWhitelist` parses the list |

The library does not read `SecurityConfig`. `DefaultSecurityConfig` returns a set of values that your application can use for its own checks; `Config` has no field for it, and nothing enforces `RequireSecureConnection` or its other fields. Use an `ldaps://` URL to get an encrypted connection.

## Secure Configuration

### Production Configuration

```go
func newProductionClient(username, password, caPEM string) (*ldap.LDAP, error) {
    settings := &ldap.TLSConfig{MinVersion: tls.VersionTLS12}
    if caPEM != "" { // the CA of your directory, in PEM form; empty for a public one
        settings.RootCAs = []string{caPEM}
    }
    tlsConfig := ldap.CreateSecureTLSConfig(settings)
    if err := ldap.ValidateTLSConfig(tlsConfig); err != nil {
        return nil, err
    }

    return ldap.New(ldap.Config{
        Server:            "ldaps://ldap.production.com:636",
        BaseDN:            "DC=production,DC=com",
        IsActiveDirectory: true,
        TLSConfig:         tlsConfig,
        DialTimeout:       10 * time.Second,
        Logger:            slog.New(slog.NewJSONHandler(os.Stdout, nil)),
    }, username, password)
}
```

`Config.TLSConfig` applies to every connection of the client: direct and pooled ones, those of `WithCredentials` and those of a password check. A TLS configuration passed with `WithTLS`, `WithDialOptions` or `Config.DialOptions` replaces it as a whole. Do not change the `tls.Config` after `New`. When it sets `InsecureSkipVerify` without a verification function of its own, `New` logs the warning `tls_certificate_verification_disabled`; for a configuration in a dial option it cannot tell. The field has no effect on an `ldap://` connection, which is not encrypted.

### Development Configuration

```go
// Not encrypted. For a directory on the same machine only.
func newDevelopmentClient(username, password string) (*ldap.LDAP, error) {
    return ldap.New(ldap.Config{
        Server: "ldap://localhost:389",
        BaseDN: "DC=dev,DC=local",
    }, username, password)
}
```

A test server with a self-signed certificate needs no `InsecureSkipVerify`: add its certificate to `RootCAs` as in the production configuration.

## Input Validation

### Validation Layers

1. **Syntax Validation**: Format and structure validation
2. **Content Validation**: Semantic and business logic validation
3. **Escaping**: `EscapeFilterValue` for every value in a filter, the protection against LDAP injection
4. **Length Validation**: Prevent buffer overflow and DoS attacks

### DN Validation

```go
func checkDN(dn string) error {
    trimmed, err := ldap.ValidateDN(dn)
    if err != nil {
        return fmt.Errorf("invalid DN: %w", err)
    }
    fmt.Println(trimmed)
    return nil
}
```

`ValidateDN` refuses a DN that is empty or too long, holds control characters, has no `attribute=value` part, or has an empty component. It returns the DN without surrounding spaces.

### Filter Validation

```go
func checkFilter(filter string) error {
    if _, err := ldap.ValidateLDAPFilter(filter); err != nil {
        return fmt.Errorf("invalid filter: %w", err)
    }
    return nil
}
```

`ValidateLDAPFilter` refuses a filter that is empty or too long, holds control characters, is not enclosed in parentheses, has unbalanced parentheses, or is nested more than 20 levels deep. It does not detect injection: escape the values you put into a filter.

### Comprehensive Validation

```go
func validateInputs(userDN, searchFilter, username, password string) bool {
    validator := ldap.NewValidator(ldap.DefaultValidationConfig())

    dnResult := validator.ValidateDNSyntax(userDN)
    filterResult := validator.ValidateFilter(searchFilter)
    credResult := validator.ValidateCredentials(username, password)

    if !dnResult.Valid {
        log.Printf("DN validation failed: %v", dnResult.Errors)
    }
    if threat := filterResult.ThreatContext; threat != nil {
        log.Printf("suspicious filter: %v, level %s", threat.DetectedThreats, threat.ThreatLevel)
    }
    return dnResult.Valid && filterResult.Valid && credResult.Valid
}
```

## TLS Security

### Secure TLS Configuration

```go
func strictTLSConfig(roots *x509.CertPool) *tls.Config {
    return &tls.Config{
        // TLS 1.2 minimum; the cipher suites of TLS 1.3 are not configurable
        MinVersion: tls.VersionTLS12,
        CipherSuites: []uint16{
            tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
            tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        },

        // The CAs that may sign the server's certificate; nil means the system's
        RootCAs: roots,

        // Only needed when it differs from the host in Config.Server
        ServerName: "ldap.example.com",

        // Further checks, after the certificate has been verified
        VerifyConnection: func(state tls.ConnectionState) error {
            if time.Until(state.PeerCertificates[0].NotAfter) < 30*24*time.Hour {
                return errors.New("server certificate expires within 30 days")
            }
            return nil
        },
    }
}
```

Pass the result as `Config.TLSConfig` or with `WithTLS`.

### Certificate Validation

The TLS stack of Go verifies the chain up to a trusted CA, the host name, the validity period and the use as a server certificate. It does not check whether a certificate has been revoked, and neither does the library: add an OCSP or CRL check in `VerifyConnection` if you need one.

## Credential Management

### Secure Credential Handling

```go
func checkLogin(client *ldap.LDAP, username, password string) error {
    credential, err := ldap.NewSecureCredentialSimple(username, password)
    if err != nil {
        return err
    }
    // Clears the credential's own copy. The strings it was made from stay in
    // memory until the garbage collector frees them.
    defer credential.Zeroize()

    user, pass := credential.GetCredentials()
    _, err = client.CheckPasswordForSAMAccountName(user, pass)
    return err
}
```

### Credential Providers

```go
// vaultProvider holds credentials that were read from a secret store.
type vaultProvider struct {
    username, password string
}

func (p *vaultProvider) GetCredentials() (string, string) { return p.username, p.password }

func (p *vaultProvider) ValidateCredentials() error {
    if p.username == "" || p.password == "" {
        return errors.New("the secret store returned no credentials")
    }
    return nil
}

func (p *vaultProvider) ZeroizeCredentials() error {
    p.username, p.password = "", ""
    return nil
}

func newClientFromVault(config ldap.Config, provider *vaultProvider) (*ldap.LDAP, error) {
    credential, err := ldap.NewSecureCredential(provider)
    if err != nil {
        return nil, err
    }
    defer credential.Zeroize()

    username, password := credential.GetCredentials()
    return ldap.New(config, username, password)
}
```

### Anti-Timing Attack Protection

```go
// Compare secrets in constant time, not with ==.
func sameSecret(provided, stored []byte) bool {
    return subtle.ConstantTimeCompare(provided, stored) == 1
}
```

A password check for an unknown account does a bind as well. That makes the difference in duration between an existing and an unknown account smaller, but it is no guarantee: with a cache, for example, an existing account can be found without a search, while an unknown one is searched for every time. Limit the attempts as shown in [Rate Limiting and DoS Prevention](#rate-limiting-and-dos-prevention).

## Attack Prevention

### LDAP Injection Prevention

#### Safe Filter Construction

```go
func userFilter(name string) (string, error) {
    // Escaping is what prevents injection
    filter := fmt.Sprintf("(sAMAccountName=%s)", ldap.EscapeFilterValue(name))

    return ldap.ValidateLDAPFilter(filter)
}
```

### Rate Limiting and DoS Prevention

The example uses `golang.org/x/text/unicode/norm`.

```go
var (
    errInvalidLogin = errors.New("invalid credentials")
    errUnavailable  = errors.New("service unavailable")
)

// loginAnswer turns the error of a password check into the answer for the user:
// the same for a wrong password and an unknown account. Any other error, such as
// a lost connection or ldap.ErrClientBindRejected for the service account, says
// nothing about the password and is logged for the operator.
func loginAnswer(logger *slog.Logger, err error) error {
    switch {
    case err == nil:
        return nil
    case ldap.IsAuthenticationError(err), errors.Is(err, ldap.ErrUserNotFound):
        return errInvalidLogin
    default:
        logger.Error("password check failed", "error", err)
        return errUnavailable
    }
}

// The client does not limit password checks by itself. Use one limiter for the
// lifetime of the application and close it at the end.
func limitedLogin(ctx context.Context, logger *slog.Logger, limiter *ldap.RateLimiter, client *ldap.LDAP, username, password string) error {
    // On Active Directory use ValidateSAMAccountName
    if password == "" || ldap.ValidateUID(username) != nil {
        return errInvalidLogin
    }

    // The directory finds one account under many spellings of its name, such as
    // other case, full-width letters and repeated spaces. They share a counter
    // here, whether the account exists or not. A directory may ignore further
    // differences, so keep its own lockout policy on as well.
    key := strings.ToLower(strings.Join(strings.Fields(norm.NFKC.String(username)), " "))
    if !limiter.CheckLimit(key) {
        return errors.New("too many attempts")
    }
    admitted := time.Now()

    _, err := client.CheckPasswordForSAMAccountNameContext(ctx, username, password)
    answer := loginAnswer(logger, err)
    switch {
    case answer == nil:
        limiter.RecordSuccess(key)
    case answer == errInvalidLogin:
        limiter.RecordFailure(key)
    case !errors.Is(ctx.Err(), context.Canceled):
        // The directory did not answer, also not until the deadline of the
        // request, so the attempt does not count. One that the client cancelled
        // does: the directory may have checked the password.
        limiter.RecordAborted(key, admitted)
    }
    return answer
}

func newLimiter(logger *slog.Logger) *ldap.RateLimiter {
    return ldap.NewRateLimiter(&ldap.RateLimiterConfig{
        MaxAttempts:     5,
        Window:          15 * time.Minute,
        LockoutDuration: 30 * time.Minute,
        CleanupInterval: 5 * time.Minute,
        MaxEntries:      10000,
    }, logger)
}
```

### Access Control

```go
// The library does not restrict client addresses; your application does.
func addressAllowed(clientIP string) (bool, error) {
    networks, err := ldap.ValidateIPWhitelist([]string{"192.168.0.0/16", "10.0.0.0/8"})
    if err != nil {
        return false, err
    }
    ip := net.ParseIP(clientIP)
    return slices.ContainsFunc(networks, func(n *net.IPNet) bool { return n.Contains(ip) }), nil
}
```

## Security Monitoring

### Security Event Logging

The client writes structured records to `Config.Logger`, for example `authentication_successful`, `authentication_failed` and `password_change_failed`. Password checks mask the account name in the fields `username_masked` and `dn_masked`. The `error` field is not masked and can hold the account name or a DN, and so can other records. The user lookup of a password check logs the search filter with the account name, or the DN, in plain text at debug level, and the DN in a few error records. Restrict access to the log, and do not enable the debug level where it must not hold account names. Pass a logger that writes to the place your monitoring reads:

```go
func newAuditedClient(config ldap.Config, username, password string, auditLog io.Writer) (*ldap.LDAP, error) {
    logger := slog.New(slog.NewJSONHandler(auditLog, &slog.HandlerOptions{Level: slog.LevelInfo}))
    return ldap.New(config, username, password, ldap.WithLogger(logger))
}
```

### Security Metrics

```go
func logLimiterMetrics(limiter *ldap.RateLimiter) {
    metrics := limiter.GetMetrics()
    log.Printf("blocked=%d failed=%d lockouts=%d",
        metrics.BlockedAttempts, metrics.FailedAuth, metrics.ActiveLockouts)
}
```

## Best Practices

### Production Deployment

1. **Always Use LDAPS**: Never use unencrypted LDAP in production
2. **Certificate Validation**: Always validate server certificates
3. **Strong Authentication**: Use complex passwords and consider certificate-based auth
4. **Input Validation**: Validate and escape every value that comes from a user
5. **Rate Limiting**: Put a `RateLimiter` in front of password checks
6. **Security Monitoring**: Collect the client's log
7. **Credential Management**: Use secure credential storage and rotation
8. **Network Security**: Restrict network access to LDAP servers

### Development Guidelines

1. **Security by Default**: Use secure defaults in all configurations
2. **Validate All Inputs**: Never trust user input
3. **Escape LDAP Values**: Always escape filter values properly
4. **Handle Errors Securely**: Don't leak sensitive information in errors
5. **Test Security Features**: Include security tests in your test suite
6. **Regular Updates**: Keep the library updated for security fixes

### Code Examples

#### Secure Authentication

```go
// loginAnswer is defined under Rate Limiting and DoS Prevention.
func authenticateUser(ctx context.Context, logger *slog.Logger, client *ldap.LDAP, username, password string) error {
    // On Active Directory use ValidateSAMAccountName
    if password == "" || ldap.ValidateUID(username) != nil {
        return errInvalidLogin
    }
    _, err := client.CheckPasswordForSAMAccountNameContext(ctx, username, password)
    return loginAnswer(logger, err)
}
```

#### Secure Search

```go
// goldap is github.com/go-ldap/ldap/v3.
func searchUsers(ctx context.Context, client *ldap.LDAP, baseDN, term string) ([]string, error) {
    filter := fmt.Sprintf("(&(objectClass=person)(cn=*%s*))", ldap.EscapeFilterValue(term))
    if _, err := ldap.ValidateLDAPFilter(filter); err != nil {
        return nil, err
    }
    request := goldap.NewSearchRequest(baseDN, goldap.ScopeWholeSubtree,
        goldap.NeverDerefAliases, 0, 0, false, filter, []string{"cn"}, nil)

    var names []string
    for entry, err := range client.SearchPagedIter(ctx, request, 500) {
        if err != nil {
            return nil, err
        }
        names = append(names, entry.GetAttributeValue("cn"))
    }
    return names, nil
}
```

#### Error Handling

```go
func handleLDAPError(logger *slog.Logger, err error) {
    switch {
    case ldap.IsAuthenticationError(err), errors.Is(err, ldap.ErrUserNotFound):
        logger.Info("authentication failed") // the same for an unknown account
    case ldap.IsValidationError(err):
        logger.Warn("input validation failed", "error", err)
    default: // for example a lost connection, or ldap.ErrClientBindRejected
        logger.Error("LDAP operation failed", "error", err)
    }
}
```

## Security Checklist

### Configuration Security

- [ ] Use LDAPS (port 636) in production
- [ ] Configure minimum TLS version (1.2 or higher)
- [ ] Use secure cipher suites only
- [ ] Enable certificate validation
- [ ] Configure proper certificate validation logic
- [ ] Set appropriate connection timeouts
- [ ] Validate input with `Validator`
- [ ] Put a `RateLimiter` in front of password checks
- [ ] Restrict client addresses in your application or network
- [ ] Collect the client's structured log

### Code Security

- [ ] Always escape LDAP filter values
- [ ] Validate all user inputs
- [ ] Use secure credential handling
- [ ] Implement proper error handling
- [ ] Never log sensitive information
- [ ] Use timing-safe comparisons for sensitive data
- [ ] Zeroize credentials after use
- [ ] Handle context cancellation properly
- [ ] Implement proper retry logic with backoff
- [ ] Use structured logging for security events

### Deployment Security

- [ ] Use secure credential storage (vaults, environment variables)
- [ ] Implement credential rotation
- [ ] Monitor security events and alerts
- [ ] Set up intrusion detection
- [ ] Configure network segmentation
- [ ] Implement defense in depth
- [ ] Regular security assessments
- [ ] Keep library updated
- [ ] Monitor for CVEs
- [ ] Test disaster recovery procedures

### Monitoring and Alerting

- [ ] Monitor authentication failures
- [ ] Alert on injection attempts
- [ ] Track rate limit violations
- [ ] Monitor certificate expiry
- [ ] Log all security events
- [ ] Set up SIEM integration
- [ ] Regular security reviews
- [ ] Incident response procedures
- [ ] Security metrics dashboard
- [ ] Automated threat response

## Verifying a Release

Every release ships an SBOM in CycloneDX and SPDX form, a `checksums.txt` over
them, and GitHub build provenance.

The trust chain runs through the checksum file rather than through per-file
signatures: `checksums.txt` lists the SHA-256 of both SBOMs, so verifying that
one file and then the checksums establishes the whole set. Finding a single
signature next to several artifacts is the expected shape, not a gap.

```bash
gh release download v1.23.2 --repo lufox-digital/simple-ldap-go

# Build provenance for the checksum file.
gh attestation verify checksums.txt \
  --repo lufox-digital/simple-ldap-go \
  --signer-workflow lufox-digital/.github/.github/workflows/golib-create-release.yml

# It vouches for the SBOMs.
sha256sum -c checksums.txt
```

Releases published before the organisation rename (2026-12-04) carry the old signer identity `https://github.com/netresearch/…`, so the signer filter above rejects them. Do not widen the pattern to the old name. Verify such a release against the old repository name, the immutable ID of our organisation (`151247`) and a signing time before the rename instead (tested on 2026-12-29 with gh 2.108.0 on `checksums.txt` of v1.18.1):

```bash
set -o pipefail
FILE=checksums.txt
gh attestation download "$FILE" --owner lufox-digital
BUNDLE=$(ls sha256?"$(sha256sum "$FILE" | cut -d' ' -f1)".jsonl)   # the download wrote this file
TZ=UTC gh attestation verify "$FILE" \
  --bundle "$BUNDLE" --repo netresearch/simple-ldap-go \
  --signer-workflow netresearch/.github/.github/workflows/golib-create-release.yml --format json \
  | jq -e 'length > 0 and all(.[]; .verificationResult.signature.certificate.sourceRepositoryOwnerIdentifier == "151247"
      and (.verificationResult.verifiedTimestamps | length > 0 and all(.[]; (.timestamp | sub("\\.[0-9]+"; "") | fromdateiso8601) < ("2026-12-04T07:05:24Z" | fromdateiso8601))))'
```

The file is ours when the last command prints `true` and exits 0. Then check the SBOMs with `sha256sum -c checksums.txt`. Without `--bundle`, `gh` does not find the attestation.

### Cosign signatures

Releases **after v1.14.0** also carry `checksums.txt.sigstore.json`, a keyless
Sigstore bundle over the same file. Signing was disabled between April and July
2026 while a template defect was outstanding, so v1.14.0 and the releases before
it have build provenance but no cosign bundle.

```bash
cosign verify-blob \
  --bundle checksums.txt.sigstore.json \
  --certificate-identity-regexp "^https://github\.com/lufox-digital/\.github/\.github/workflows/golib-create-release\.yml@" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  checksums.txt
```

Releases published before the organisation rename (2026-12-04) carry the old signer identity `https://github.com/netresearch/…`, so this regex rejects them. Do not widen the pattern to the old name. To verify an older release, use its build provenance as described at the start of [Verifying a Release](#verifying-a-release).

The identity is the **reusable** workflow, not this repository: keyless signing
inside a called workflow carries that workflow's `job_workflow_ref`. Verifying
against `lufox-digital/simple-ldap-go` will not match.

## Contact

For additional security concerns or to report security issues, please contact the maintainers through the project's security channels.