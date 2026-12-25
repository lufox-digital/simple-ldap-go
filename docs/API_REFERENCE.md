# simple-ldap-go API Reference

## Table of Contents
- [Client Management](#client-management)
- [Authentication](#authentication)
- [User Operations](#user-operations)
- [Group Operations](#group-operations)
- [Computer Operations](#computer-operations)
- [Cache Management API](#cache-management-api)
- [Builders](#builders)
- [Infrastructure](#infrastructure)
- [Error Types](#error-types)
- [Types and Interfaces](#types-and-interfaces)

---

## Client Management

### Constructor Functions

#### `New`
```go
func New(config Config, username, password string, opts ...Option) (*LDAP, error)
```
Creates a standard LDAP client with the provided configuration and credentials.

`New` dials the server before returning, so it fails when the directory is unreachable. Set `config.SkipConnectionCheck` to skip that round trip and get a client back without it — intended for tests that have no directory, and for callers who do not want initialization to block on the network. It gates the dial and nothing else: the cache, the pool and the performance monitor follow their own flags below, and pool warm-up follows `Pool.MinConnections`.

Until v1.18.0 this was decided by the server's name instead: a host containing `example.`, `localhost`, `test.com` or one of a dozen similar substrings had the dial skipped along with the cache, the pool and the metrics, and `FindUsers` returned fabricated data for it.

When the directory refuses the bind with the given credentials, the error matches `ErrClientBindRejected` and `IsAuthenticationError` is false: a service account that is refused says nothing about a user. Pass `WithUserCredentials()` when a user signs in through `New`:

```go
client, err := ldap.New(config, userDN, password, ldap.WithUserCredentials())
if ldap.IsAuthenticationError(err) {
    // wrong password, or an account that may not log in
}
```

The option holds for every connection of the client, also for one that its pool opens later. It does not check anything by itself: with `config.SkipConnectionCheck` `New` returns a client for every password, so leave that field unset when the result decides whether the user may sign in.

The LDAP client automatically enables optimizations based on the configuration:
- Connection pooling when `config.Pool != nil` (`client.go`)
- Caching when `config.EnableCache` or `config.EnableOptimizations` is true (`client.go`). Both default to false, so a client caches only when asked to.
- Circuit breaker when `config.Resilience.EnableCircuitBreaker` is true (`client.go`)

### Connection Methods

#### `GetConnection`
```go
func (l *LDAP) GetConnection() (*ldap.Conn, error)
```
Returns an LDAP connection. Release it with `ReleaseConnection` rather than `Close` — with pooling enabled the connection belongs to the pool, and closing it directly removes it from circulation.

#### `GetConnectionContext`
```go
func (l *LDAP) GetConnectionContext(ctx context.Context) (*ldap.Conn, error)
```
Returns an LDAP connection with context support for cancellation and timeout.

#### `GetConnectionProtected` / `GetConnectionProtectedContext`
```go
func (l *LDAP) GetConnectionProtected() (*ldap.Conn, error)
func (l *LDAP) GetConnectionProtectedContext(ctx context.Context) (*ldap.Conn, error)
```
As above, but the acquisition goes through the circuit breaker when one is configured (`WithCircuitBreaker`), so a directory that is down fails fast instead of queueing.

#### `ReleaseConnection`
```go
func (l *LDAP) ReleaseConnection(conn *ldap.Conn) error
```
Returns a connection to the pool, or closes it when pooling is disabled.

```go
conn, err := l.GetConnectionContext(ctx)
if err != nil {
    return err
}
defer func() { _ = l.ReleaseConnection(conn) }()
```

#### `ClearCache`
```go
func (l *LDAP) ClearCache()
```
Empties the client's cache. A no-op when caching is disabled.

#### `Close`
```go
func (l *LDAP) Close() error
```
Shuts the client down: drains the connection pool, stops the cache's background cleanup and the performance monitor. Safe to call more than once.

#### Observability snapshots
```go
func (l *LDAP) GetPerformanceStats() PerformanceStats
func (l *LDAP) GetPoolStats() PerformanceStats
func (l *LDAP) GetCacheStats() *CacheStats
func (l *LDAP) GetCircuitBreakerStats() map[string]any
```
Cumulative counters, not deltas — take a baseline and subtract it to measure a window. Not all of them are: the gauges describe state at the moment of the call and go down as well as up, so subtracting a baseline from one measures nothing. Those are the pool figures `ActiveConnections`, `IdleConnections`, `TotalConnections` and `ConnectionPoolRatio`, the derived `CacheHitRatio` and `HitRatio`, the resource readings `MemoryUsageMB` and `GoroutineCount`, the response-time percentiles, and `CacheStats`' `TotalEntries` and `MaxEntries`. With caching disabled `GetCacheStats` returns a zeroed `*CacheStats` rather than `nil`, so a nil check is not the way to detect that caching is off.

#### `WithCredentials`
```go
func (l *LDAP) WithCredentials(dn, password string) (*LDAP, error)
```
Creates a new client instance with different credentials. It checks them with a bind, also when the client was created with `SkipConnectionCheck`, and returns an error when the directory refuses them. They count as those of a user, as with `WithUserCredentials`.

---

## Authentication

### Password Verification

#### `CheckPasswordForSAMAccountName`
```go
func (l *LDAP) CheckPasswordForSAMAccountName(sAMAccountName, password string) (*User, error)
```
Verifies a user's password using their SAM account name.

#### `CheckPasswordForSAMAccountNameContext`
```go
func (l *LDAP) CheckPasswordForSAMAccountNameContext(ctx context.Context, sAMAccountName, password string) (*User, error)
```
Context-aware version of password verification by SAM account name.

#### `CheckPasswordForDN`
```go
func (l *LDAP) CheckPasswordForDN(dn, password string) (*User, error)
```
Verifies a user's password using their distinguished name.

#### `CheckPasswordForDNContext`
```go
func (l *LDAP) CheckPasswordForDNContext(ctx context.Context, dn, password string) (*User, error)
```
Context-aware version of password verification by DN.

### Password Management

#### `ChangePasswordForSAMAccountName`
```go
func (l *LDAP) ChangePasswordForSAMAccountName(sAMAccountName, oldPassword, newPassword string) error
```
Changes a user's password. Requires LDAPS for Active Directory.

#### `ChangePasswordForSAMAccountNameContext`
```go
func (l *LDAP) ChangePasswordForSAMAccountNameContext(ctx context.Context, sAMAccountName, oldPassword, newPassword string) error
```
Context-aware password change operation.

---

## User Operations

### Search Operations

#### `FindUserByDN` / `FindUserByDNContext`
```go
func (l *LDAP) FindUserByDN(dn string) (*User, error)
func (l *LDAP) FindUserByDNContext(ctx context.Context, dn string) (*User, error)
```
Finds a user by their distinguished name.

#### `FindUserBySAMAccountName` / `FindUserBySAMAccountNameContext`
```go
func (l *LDAP) FindUserBySAMAccountName(sAMAccountName string) (*User, error)
func (l *LDAP) FindUserBySAMAccountNameContext(ctx context.Context, sAMAccountName string) (*User, error)
```
Finds a user by their SAM account name.

#### `FindUserByMail` / `FindUserByMailContext`
```go
func (l *LDAP) FindUserByMail(mail string) (*User, error)
func (l *LDAP) FindUserByMailContext(ctx context.Context, mail string) (*User, error)
```
Finds a user by their email address.

#### `FindUsers` / `FindUsersContext`
```go
func (l *LDAP) FindUsers() ([]User, error)
func (l *LDAP) FindUsersContext(ctx context.Context) ([]User, error)
```
Retrieves all users from the directory, page by page (see `Config.SearchPageSize`).

#### `BulkFindUsersBySAMAccountName`
```go
func (l *LDAP) BulkFindUsersBySAMAccountName(ctx context.Context, samAccountNames []string, options *BulkSearchOptions) (map[string]*User, error)
```
Efficiently finds multiple users in a single operation.

### User Management

#### `CreateUser` / `CreateUserContext`
```go
func (l *LDAP) CreateUser(user FullUser, password string) (string, error)
func (l *LDAP) CreateUserContext(ctx context.Context, user FullUser, password string) (string, error)
```
Creates a new user account. Returns the DN of the created user.

#### `DeleteUser` / `DeleteUserContext`
```go
func (l *LDAP) DeleteUser(dn string) error
func (l *LDAP) DeleteUserContext(ctx context.Context, dn string) error
```
Deletes a user account by DN.

#### `ModifyUser` / `ModifyUserContext`
```go
func (l *LDAP) ModifyUser(dn string, attributes map[string][]string) error
func (l *LDAP) ModifyUserContext(ctx context.Context, dn string, attributes map[string][]string) error
```
Modifies attributes of an existing user in the directory.

| Method | Description | Context Support |
|--------|------------|-----------------|
| `ModifyUser` | Modify user attributes | No |
| `ModifyUserContext` | Modify with context support | Yes |

### Account State

#### `EnableUser` / `EnableUserContext`
```go
func (l *LDAP) EnableUser(dn string) error
func (l *LDAP) EnableUserContext(ctx context.Context, dn string) error
```
Clears the `ACCOUNTDISABLE` bit in the user's `userAccountControl`. Active Directory only.

#### `DisableUser` / `DisableUserContext`
```go
func (l *LDAP) DisableUser(dn string) error
func (l *LDAP) DisableUserContext(ctx context.Context, dn string) error
```
Sets the `ACCOUNTDISABLE` bit. The entry and its group memberships are preserved; only authentication is refused.

#### `UnlockUser` / `UnlockUserContext`
```go
func (l *LDAP) UnlockUser(dn string) error
func (l *LDAP) UnlockUserContext(ctx context.Context, dn string) error
```
Clears an account lockout. Separate from a password reset, so callers that only reset passwords do not need the lock attribute's write permission. On Active Directory it writes `lockoutTime = 0`. On OpenLDAP with the password policy overlay (slapo-ppolicy) it reads `pwdAccountLockedTime` and deletes the value it read; the overlay then also deletes the account's `pwdFailureTime` values. The bound account needs read and write access to `pwdAccountLockedTime`, not the Relax control. A lock an administrator set on purpose is left in place and gives `ErrAccountAdministrativelyLocked`; `UnlockUserIncludingAdministrativeLock` removes it. That is every value the overlay reads as time 0: `0000-01-01T00:00:00Z` (the documented `000001010000Z`), `1970-01-01T00:00:00Z`, and a time 2^32 seconds from it as the overlay counts (such as `21060206062816Z`), in any GeneralizedTime notation; a value that is no GeneralizedTime is treated the same way. When the value changes between the read and the delete, the server refuses the delete with result code 16 (`noSuchAttribute`) and nothing is removed; the call then reads `pwdAccountLockedTime` again and returns nil when no value is left (the lock expired or someone else removed it), and the refusal when another value is there. Every outcome is logged with the DN: `user_unlocked` (with `administrative_lock_removed`), `user_not_locked`, `user_unlock_failed` at Warn, and `user_unlock_outcome_unknown` at Warn when the context ended before the server answered the delete. A temporary lockout from `pwdMinDelay` (`pwdAccountTmpLockoutEnd`) cannot be lifted and ends by itself. The delete ends when the context ends; if the server has not answered by then, the call returns the context's error, the server may still apply the delete. Whenever the context has ended, the connection is closed instead of going back to the pool, so the pool's health check does not wait on a server that stopped answering. An empty or malformed DN (as `ValidateDN` judges it) gives `ErrInvalidDN` before any request. Unlocking an account that is not locked succeeds when a base search with the filter `(!(pwdAccountLockedTime=*))` matches the entry, which needs a bound account that may search the attribute, and the subschema named by the root DSE defines `pwdAccountLockedTime`. Otherwise the result is `ErrUnlockNotSupported`, which `errors.Is` also matches as the deprecated `ErrUnlockRequiresActiveDirectory`; that includes a root DSE that names no subschema and a read of the root DSE or the subschema that the server answers with `noSuchObject` or `insufficientAccessRights`. Any other failed read (a busy server, a lost connection, an ended context) is returned as that error, and a refusal of the delete keeps its LDAP result code. An entry that the base search does not return, because the bound account may not see it, gives `ErrUserNotFound`.

#### `UnlockUserIncludingAdministrativeLock` / `UnlockUserIncludingAdministrativeLockContext`
```go
func (l *LDAP) UnlockUserIncludingAdministrativeLock(dn string) error
func (l *LDAP) UnlockUserIncludingAdministrativeLockContext(ctx context.Context, dn string) error
```
As `UnlockUser`, but on OpenLDAP it also removes the lock an administrator set on purpose (a `pwdAccountLockedTime` the overlay reads as time 0, such as `000001010000Z`), and a value that is no GeneralizedTime. On Active Directory it is the same as `UnlockUser`.

#### `UnlockUserForSAMAccountName` / `UnlockUserForSAMAccountNameContext`
```go
func (l *LDAP) UnlockUserForSAMAccountName(sAMAccountName string) error
func (l *LDAP) UnlockUserForSAMAccountNameContext(ctx context.Context, sAMAccountName string) error
```
Resolves the sAMAccountName (on OpenLDAP the uid) to a DN and unlocks that account.

#### `AccountLockStateFor`
```go
func (l *LDAP) AccountLockStateFor(ctx context.Context, dn string) (AccountLockState, error)
```
Reports whether an account is locked, which lock it is, and why the library cannot decide when it cannot, read live from the directory on every call.

```go
type AccountLockState struct {
    Status   AccountLockStatus        // AccountLockUnknown (zero value), AccountNotLocked, AccountLocked
    Kind     AccountLockKind          // set when Status is AccountLocked
    Reason   AccountLockUnknownReason // set when Status is AccountLockUnknown
    LockedAt time.Time
    Until    time.Time

    TemporaryUntil             time.Time // end of a temporary lockout in effect, also beside a stronger lock
    AdministrativeLockRecorded bool      // pwdAccountLockedTime is time 0, whatever Status is
    LockoutNotEnforced         bool      // a recorded lock that the policy ignores
}
```

`Kind` is one of:

- `AccountLockTemporary`: the temporary lockout of `pwdMinDelay` (`pwdAccountTmpLockoutEnd`); it ends at `Until`, and `UnlockUser` cannot lift it.
- `AccountLockDuration`: a `pwdAccountLockedTime` that `pwdLockoutDuration` ends at `Until`; `UnlockUser` lifts it.
- `AccountLockUntilUnlocked`: a `pwdAccountLockedTime` under a policy whose `pwdLockoutDuration` is 0; `UnlockUser` lifts it.
- `AccountLockAdministrative`: a `pwdAccountLockedTime` the overlay reads as time 0 (see `UnlockUser`); `UnlockUser` refuses it with `ErrAccountAdministrativelyLocked`, `UnlockUserIncludingAdministrativeLock` lifts it.
- `AccountLockActiveDirectory`: the Active Directory lockout; `Until` stays zero because the domain's lockout duration is not read.

When several locks are in effect, `Kind` names the strongest one the bound account can read, in the order administrative, until unlocked, duration, temporary; `Until` is the later end of a duration lock and a temporary lockout. `TemporaryUntil` is the end of a temporary lockout in effect beside any kind: removing a stamp lock with `UnlockUser` leaves the account locked until then. It is zero for a `pwdAccountTmpLockoutEnd` that is no time, which locks without a known end.

`Reason` is one of:

- `AccountLockEntryNotReadable`: the bound account may not read the entry (no entry returned, `insufficientAccessRights`, or on OpenLDAP `noSuchObject` without a matched DN). The last answer does not prove that the entry exists: OpenLDAP gives it too for a missing entry when it discloses no ancestor of it.
- `AccountLockAttributeNotReadable`: `pwdAccountLockedTime`, `pwdAccountTmpLockoutEnd` or `pwdPolicySubentry` (on Active Directory `msDS-User-Account-Control-Computed`) shows no value and is not provably absent.
- `AccountLockAttributeNotDefined`: the subschema does not define `pwdAccountLockedTime`; the directory has no ppolicy overlay.
- `AccountLockSchemaNotReadable`: the root DSE names no subschema, or the server answers the read of the root DSE or the subschema with `noSuchObject` or `insufficientAccessRights`.
- `AccountLockNoPolicy`: neither `pwdPolicySubentry` nor `Config.PasswordPolicyDN` names a policy.
- `AccountLockPolicyNotReadable`: the policy entry may not be read: `noSuchObject` without a matched DN (OpenLDAP's answer for an entry the bound account has no disclose access to), `insufficientAccessRights`, no visible `pwdAttribute`, or a hidden `pwdLockout` or `pwdLockoutDuration`.
- `AccountLockValueNotReadable`: a `pwdAccountLockedTime` that is no GeneralizedTime, a `pwdLockoutDuration` or `msDS-User-Account-Control-Computed` that is no integer.

On Active Directory the answer is the lockout bit of `msDS-User-Account-Control-Computed`. On OpenLDAP it follows `account_locked` of the ppolicy overlay in OpenLDAP 2.6.15: `pwdAccountLockedTime` and `pwdAccountTmpLockoutEnd` with `pwdLockout` and `pwdLockoutDuration` of the policy named by the entry's `pwdPolicySubentry` or `Config.PasswordPolicyDN`. A policy without `pwdLockout` TRUE ignores both attributes. A lock in effect is reported as soon as the attribute that holds it and the policy are read, even when another lock attribute cannot be read; for `AccountLockDuration`, `Until` is then a lower bound. `AccountNotLocked` needs every lock attribute without a value to be provably absent: a base search with the filter `(!(attribute=*))` matches, which needs a bound account that may search it. An empty `pwdAccountLockedTime` counts as absent only when, in addition, the subschema defines it; `pwdAccountTmpLockoutEnd` also counts as absent when the subschema can be read and does not define it, as on OpenLDAP 2.4. An absent `pwdPolicySubentry` falls back to `Config.PasswordPolicyDN`; an absent `pwdLockout` means `FALSE` and an absent `pwdLockoutDuration` 0, each only when proven absent. A `pwdAccountTmpLockoutEnd` that is no GeneralizedTime locks, as in the overlay; slapd refuses to store such a value, even as rootdn with the Relax control.

`LockedAt` is the time in `pwdAccountLockedTime` whenever it holds one other than time 0, also for a lock that has ended, has not begun, or that a policy without `pwdLockout` ignores; `Until` is `LockedAt` plus a non-zero `pwdLockoutDuration` in the same cases, so a caller can show "locked from ... until ..." for a lock that is not in effect. `AdministrativeLockRecorded` reports a time-0 `pwdAccountLockedTime` in the same cases, also with `AccountLockUnknown`. `LockoutNotEnforced` is set with `AccountNotLocked` when a lock attribute holds a value the overlay ignores, because the policy has no `pwdLockout` TRUE, the named policy does not exist, or an integer attribute of the policy (such as `pwdMaxFailure`) holds a value outside the 32-bit range, for which the overlay applies no policy; when no lock attribute holds a value the policy is not read and it stays false. Times are read as the overlay reads them, which differs from the calendar for stamps before 1970 or after February 2100 (see `UnlockUser`). Lock windows are compared with the client's clock, while slapd uses its own: near a lock's start or end the result depends on the two clocks agreeing. The time is taken after the last read. On Active Directory `LockedAt` is `lockoutTime` while the account is locked.

A failed read of the root DSE, the subschema or the policy with any other result (a busy server, a lost connection) is returned as an error, as is the error of a context that ends during a read. A missing entry (`noSuchObject` with a matched DN, on Active Directory every `noSuchObject`) matches `ErrUserNotFound`, and an empty or malformed DN (as `ValidateDN` judges it) gives `ErrInvalidDN` before any request. A `pwdPolicySubentry` naming a policy entry that does not exist (`noSuchObject` with a matched DN) is no error: the overlay then applies no policy, not `olcPPolicyDefault`, and accepts the bind, so the state is `AccountNotLocked` with `LockoutNotEnforced`. A `Config.PasswordPolicyDN` that does not exist gives `ErrPasswordPolicyNotFound`. When the context ends during a read, the connection is closed instead of going back to the pool. An integer attribute of the policy that is out of range but hidden from the bound account is not detected, and the lock is then reported as if the policy applied. `pwdStartTime`, `pwdEndTime` and `pwdMaxIdle` are not evaluated.

### Bulk Operations

#### `FindUsersBySAMAccountNames` / `FindUsersBySAMAccountNamesContext`
```go
func (l *LDAP) FindUsersBySAMAccountNames(sAMAccountNames []string) ([]*User, error)
func (l *LDAP) FindUsersBySAMAccountNamesContext(ctx context.Context, sAMAccountNames []string) ([]*User, error)
```
Resolves several accounts in one search rather than one round trip each.

#### `BulkCreateUsers` / `BulkCreateUsersContext`
```go
func (l *LDAP) BulkCreateUsers(users []FullUser, password string) ([]WorkResult[FullUser], error)
func (l *LDAP) BulkCreateUsersContext(ctx context.Context, users []FullUser, password string, config *WorkerPoolConfig) ([]WorkResult[FullUser], error)
```
Creates users through a worker pool. Each `WorkResult` carries its own error, so a partial failure does not discard the successes. The returned error is also not nil when items have no result; the results of the other items come with it, see [Batch Error Handling](ERROR_HANDLING.md#4-batch-error-handling). The same holds for the other two bulk calls below.

#### `BulkModifyUsers` / `BulkModifyUsersContext`
```go
func (l *LDAP) BulkModifyUsers(modifications []UserModification) ([]WorkResult[UserModification], error)
func (l *LDAP) BulkModifyUsersContext(ctx context.Context, modifications []UserModification, config *WorkerPoolConfig) ([]WorkResult[UserModification], error)
```

#### `BulkDeleteUsers` / `BulkDeleteUsersContext`
```go
func (l *LDAP) BulkDeleteUsers(dns []string) ([]WorkResult[string], error)
func (l *LDAP) BulkDeleteUsersContext(ctx context.Context, dns []string, config *WorkerPoolConfig) ([]WorkResult[string], error)
```

### Password Expiry

#### `PasswordExpiryFor`
```go
func (l *LDAP) PasswordExpiryFor(ctx context.Context, user *User) (PasswordExpiry, error)
```
Reports when a user's password expires. Active Directory answers per user; other directories need `Config.PasswordPolicyDN` or a `pwdPolicySubentry` on the entry, and report unknown rather than guessing.

```go
type PasswordExpiry struct {
    Status PasswordExpiryStatus        // PasswordExpiryUnknown (zero value), PasswordNeverExpires, PasswordExpires, PasswordMustChange
    Reason PasswordExpiryUnknownReason // set when Status is PasswordExpiryUnknown
    At     time.Time                   // set when Status is PasswordExpires
}
```

`Reason` is one of:

- `PasswordExpiryNotReported`: the entry shows no `msDS-UserPasswordExpiryTimeComputed` (Active Directory) or no `pwdChangedTime` (OpenLDAP).
- `PasswordExpiryNoPolicy`: the entry provably holds no `pwdPolicySubentry` and `Config.PasswordPolicyDN` is empty. Set `Config.PasswordPolicyDN` to the default policy of the overlay (`olcPPolicyDefault`).
- `PasswordExpiryPolicyNotReadable`: the bound account may not read the policy entry (`noSuchObject` without a matched DN, `insufficientAccessRights`, or no entry returned), or `pwdMaxAge` shows no value and is not provably absent. Give the bound account read access to the policy entry with `pwdMaxAge`.
- `PasswordExpiryPolicySubentryNotReadable`: the user entry shows no `pwdPolicySubentry` and does not provably hold none, so another policy than the default one may govern the user. Give the bound account read access to `pwdPolicySubentry` on the user entries.

On OpenLDAP `PasswordNeverExpires` needs a `pwdMaxAge` of 0, one outside the 32-bit integer range (the overlay then applies no policy), or one that is provably absent: a base search with the filter `(!(pwdMaxAge=*))` matches the policy entry, which needs a bound account that may search the attribute. A policy entry that does not exist (`noSuchObject` with a matched DN) gives `PasswordNeverExpires` when the user's `pwdPolicySubentry` names it, since the overlay then applies no policy, and `ErrPasswordPolicyNotFound` when `Config.PasswordPolicyDN` does. The policy read ends when the context ends, and the error then matches the standard context error and the library's `ErrContextDeadlineExceeded` or `ErrContextCancelled`.

The client keeps a readable `pwdMaxAge` for its lifetime, and an unreadable or missing policy for one minute, so access granted or a policy created later is noticed after up to one minute. The proof that a user entry holds no `pwdPolicySubentry` is one request per call and is not kept. For many users call `PasswordExpiriesFor` instead of this function in a loop.

#### `PasswordExpiriesFor`
```go
func (l *LDAP) PasswordExpiriesFor(ctx context.Context, users []User) ([]PasswordExpiry, error)
```
Reports when the passwords of many users expire, in the order of `users`, with the results of `PasswordExpiryFor`. On OpenLDAP one paged search proves for all users below `Config.BaseDN` which entries hold no `pwdPolicySubentry`, and each policy is read once; a user outside `Config.BaseDN` needs a request of its own. A user whose expiry cannot be decided has `PasswordExpiryUnknown` with a `Reason` and is no error.

An error comes with a nil slice. That includes a search the server refuses, for example because of a size limit: the call does not fall back to a request per user. The caller can do that with `PasswordExpiryFor`.

#### `UsersWithExpiringPasswords`
```go
func (l *LDAP) UsersWithExpiringPasswords(ctx context.Context, within time.Duration) ([]ExpiringUser, error)
```
Returns every user whose password expires inside the given window.

When the bound account may not read the password policy or the `pwdPolicySubentry` of some enabled users, the call returns the list for all other users together with an `*UnresolvedExpiryError`, whose `Users` names the ones left out. It matches `ErrPasswordPolicyNotReadable`:

```go
expiring, err := client.UsersWithExpiringPasswords(ctx, 14*24*time.Hour)
var unresolved *ldap.UnresolvedExpiryError
if err != nil && !errors.As(err, &unresolved) {
    return err
}
// expiring is complete except for unresolved.Users
```

#### `ResetPasswordForSAMAccountName` / `ResetPasswordForSAMAccountNameContext`
```go
func (l *LDAP) ResetPasswordForSAMAccountName(sAMAccountName, newPassword string) error
func (l *LDAP) ResetPasswordForSAMAccountNameContext(ctx context.Context, sAMAccountName, newPassword string) error
```
Administrative reset: sets a new password without proving knowledge of the old one, so the caller needs reset rights. On Active Directory this is a `REPLACE` of `unicodePwd` and requires `ldaps://`; elsewhere it uses RFC 3062 Password Modify. Use `ChangePasswordForSAMAccountName` for self-service, which proves the current password instead.

### Iterators

#### `SearchIter`
```go
func (l *LDAP) SearchIter(ctx context.Context, searchRequest *ldap.SearchRequest) iter.Seq2[*ldap.Entry, error]
```
Streams a search one entry at a time instead of materialising the whole result. Break out of the range loop to stop early. The search ends when the context ends, also while the server has not answered yet, and the iterator then yields the context's error. An Active Directory attribute range (`member;range=0-1499`) is completed on the same connection before its entry is yielded, so the entry carries the whole value list under the plain attribute name. A failed follow-up is yielded as an `*AttributeRangeError`, which holds the entry's `DN`, the `Attribute` and the underlying `Err`, in place of that entry, and the iteration continues with the next entry: a group deleted between the search and its follow-up, or a busy or time-limited answer, costs only that entry, and the caller decides whether to stop. Every other error ends the iteration, also when a follow-up met it because the context has ended or the connection is lost. When the search runs into a time, size or administrative limit, the entries the server sent before that result are yielded first and the limit's error last; when the context has ended by then, the iterator yields the context's error alone. An attribute the request itself names with a range option is passed through unchanged. The follow-ups repeat the request's Extended-DN, Show-Deleted, Show-Recycled, Show-Deactivated-Link, SD-Flags and Domain-Scope controls, and search the plain DN when Extended-DN returns the entry's DN in extended form; a request with any other control except paging (ASQ, DirSync, sorting, VLV, notification, or an unknown one) gets no completion, and its entries come back as the server sent them. `EnforceSizeLimit` is honoured as `Conn.Search` honours it.

#### `SearchPagedIter`
```go
func (l *LDAP) SearchPagedIter(ctx context.Context, searchRequest *ldap.SearchRequest, pageSize uint32) iter.Seq2[*ldap.Entry, error]
```
As `SearchIter`, but pages server-side so a large subtree never has to fit in memory at once. Each page obeys the context and ranges are completed as in `SearchIter`, including how a failed follow-up is yielded. A page that ends at a limit yields its entries before the error and is the last one. Each page carries the request's controls followed by the iterator's paging control, which replaces a paging control of the caller's; the pages go out on a copy, so the caller's request is unchanged when the iterator returns. When the context ends, a range follow-up fails because the connection was lost, or the caller stops before the last page, the paged search is abandoned with a page request for zero entries and the cookie; the call waits for the answer to that request until the context ends, but at most 5 seconds. When the context has ended, `SearchIter`, `SearchPagedIter` and `GroupMembersIter` close their connection instead of returning it to the pool.

#### `GroupMembersIter`
```go
func (l *LDAP) GroupMembersIter(ctx context.Context, groupDN string) iter.Seq2[string, error]
```
Streams the DNs of a group's members. On Active Directory, a group with more members than the server's `MaxValRange` (1500 by default) is read range by range; the iterator requests the next range only when the previous one has been consumed.

See [ITERATOR_PATTERNS_GUIDE.md](ITERATOR_PATTERNS_GUIDE.md) for the full patterns.

### Group Membership

#### `AddUserToGroup` / `AddUserToGroupContext`
```go
func (l *LDAP) AddUserToGroup(userDN, groupDN string) error
func (l *LDAP) AddUserToGroupContext(ctx context.Context, userDN, groupDN string) error
```
Adds a user to a group.

#### `RemoveUserFromGroup` / `RemoveUserFromGroupContext`
```go
func (l *LDAP) RemoveUserFromGroup(userDN, groupDN string) error
func (l *LDAP) RemoveUserFromGroupContext(ctx context.Context, userDN, groupDN string) error
```
Removes a user from a group.

---

## Group Operations

### Search Operations

#### `FindGroupByDN` / `FindGroupByDNContext`
```go
func (l *LDAP) FindGroupByDN(dn string) (*Group, error)
func (l *LDAP) FindGroupByDNContext(ctx context.Context, dn string) (*Group, error)
```
Finds a group by its distinguished name.

#### `FindGroups` / `FindGroupsContext`
```go
func (l *LDAP) FindGroups() ([]Group, error)
func (l *LDAP) FindGroupsContext(ctx context.Context) ([]Group, error)
```
Retrieves all groups from the directory, page by page (see `Config.SearchPageSize`). A user's own memberships come back on the user entry as `User.Groups`.

---

## Computer Operations

### Search Operations

#### `FindComputerByDN` / `FindComputerByDNContext`
```go
func (l *LDAP) FindComputerByDN(dn string) (*Computer, error)
func (l *LDAP) FindComputerByDNContext(ctx context.Context, dn string) (*Computer, error)
```
Finds a computer by its distinguished name.

#### `FindComputerBySAMAccountName` / `FindComputerBySAMAccountNameContext`
```go
func (l *LDAP) FindComputerBySAMAccountName(sAMAccountName string) (*Computer, error)
func (l *LDAP) FindComputerBySAMAccountNameContext(ctx context.Context, sAMAccountName string) (*Computer, error)
```
Finds a computer by its SAM account name (typically ends with $).

#### `FindComputers` / `FindComputersContext`
```go
func (l *LDAP) FindComputers() ([]Computer, error)
func (l *LDAP) FindComputersContext(ctx context.Context) ([]Computer, error)
```
Retrieves all computers from the directory, page by page (see `Config.SearchPageSize`).

#### `EnableComputer` / `EnableComputerContext`
```go
func (l *LDAP) EnableComputer(dn string) error
func (l *LDAP) EnableComputerContext(ctx context.Context, dn string) error
```
Clears the `ACCOUNTDISABLE` bit on a computer account.

#### `DisableComputer` / `DisableComputerContext`
```go
func (l *LDAP) DisableComputer(dn string) error
func (l *LDAP) DisableComputerContext(ctx context.Context, dn string) error
```
Sets the `ACCOUNTDISABLE` bit on a computer account.

---

## Cache Management API

The cache management functions provide efficient key tracking and invalidation capabilities for cache optimization.

### Cache Key Management

#### `RegisterCacheKey`
```go
func (c *LRUCache) RegisterCacheKey(primaryKey string, cacheKey string)
```
Registers a cache key with its primary identifier for efficient invalidation without needing to fetch the cached object.

#### `InvalidateByPrimaryKey`
```go
func (c *LRUCache) InvalidateByPrimaryKey(primaryKey string) int
```
Invalidates all cache entries related to a primary key. Returns the number of cache keys deleted.

#### `SetWithPrimaryKey`
```go
func (c *LRUCache) SetWithPrimaryKey(cacheKey string, value any, ttl time.Duration, primaryKey string) error
```
Stores a value in cache and registers it with a primary key for efficient future invalidation.

#### `GetRelatedKeys`
```go
func (c *LRUCache) GetRelatedKeys(primaryKey string) []string
```
Returns all cache keys associated with a primary key.

| Method | Description | Context Support |
|--------|------------|-----------------|
| `RegisterCacheKey` | Register cache key with primary key | No |
| `InvalidateByPrimaryKey` | Invalidate by primary key | No |
| `SetWithPrimaryKey` | Set with primary key tracking | No |
| `GetRelatedKeys` | Get all related cache keys | No |

> These four are methods on `*LRUCache`. The client owns its cache privately, so
> they are reachable only on a cache you construct yourself with `NewLRUCache`.
> Through `*LDAP` the cache surface is `GetCacheStats()` and `ClearCache()`.

---

## Builders

### UserBuilder

```go
func NewUserBuilder() *UserBuilder
```

Methods:
- `WithCN(cn string) *UserBuilder`
- `WithSAMAccountName(samAccountName string) *UserBuilder`
- `WithMail(email string) *UserBuilder`
- `WithDescription(description string) *UserBuilder`
- `WithEnabled(enabled bool) *UserBuilder`
- `WithGroups(groupDNs []string) *UserBuilder`
- `WithFirstName(firstName string) *UserBuilder`
- `WithLastName(lastName string) *UserBuilder`
- `Build() (*FullUser, error)`
- `MustBuild() *FullUser`

### GroupBuilder

```go
func NewGroupBuilder() *GroupBuilder
```

Methods:
- `WithCN(cn string) *GroupBuilder`
- `WithDescription(description string) *GroupBuilder`
- `WithGroupType(groupType uint32) *GroupBuilder`
- `WithSAMAccountName(samAccountName string) *GroupBuilder`
- `WithMembers(memberDNs []string) *GroupBuilder`
- `Build() (*FullGroup, error)`
- `MustBuild() *FullGroup`

### ComputerBuilder

```go
func NewComputerBuilder() *ComputerBuilder
```

Methods:
- `WithCN(cn string) *ComputerBuilder`
- `WithSAMAccountName(samAccountName string) *ComputerBuilder`
- `WithDescription(description string) *ComputerBuilder`
- `WithEnabled(enabled bool) *ComputerBuilder`
- `WithDNSHostName(dnsHostName string) *ComputerBuilder`
- `WithOperatingSystem(os string) *ComputerBuilder`
- `Build() (*FullComputer, error)`
- `MustBuild() *FullComputer`

### ConfigBuilder

```go
func NewConfigBuilder() *ConfigBuilder
```

Methods:
- `WithServer(server string) *ConfigBuilder`
- `WithBaseDN(baseDN string) *ConfigBuilder`
- `WithActiveDirectory(isAD bool) *ConfigBuilder`
- `WithConnectionPool(poolConfig *PoolConfig) *ConfigBuilder`
- `WithCache(cacheConfig *CacheConfig) *ConfigBuilder`
- `WithPerformanceMonitoring(perfConfig *PerformanceConfig) *ConfigBuilder`
- `Build() (*Config, error)`
- `MustBuild() *Config`

### QueryBuilder

```go
func NewQueryBuilder() *QueryBuilder
```

Methods:
- `WithBaseDN(baseDN string) *QueryBuilder`
- `WithScope(scope int) *QueryBuilder`
- `WithAttributes(attributes ...string) *QueryBuilder`
- `WithSizeLimit(limit int) *QueryBuilder`
- `WithTimeLimit(limit int) *QueryBuilder`
- `FilterByObjectClass(objectClass string) *QueryBuilder`
- `FilterByAttribute(attribute, value string) *QueryBuilder`
- `BuildFilter() (string, error)`

---

## Infrastructure

### Connection Pool

#### `NewConnectionPool`
```go
func NewConnectionPool(config *PoolConfig, ldapConfig Config, user, password string, logger *slog.Logger) (*ConnectionPool, error)
```
Creates a connection pool for efficient connection management.

### Cache

#### `NewLRUCache`
```go
func NewLRUCache(config *CacheConfig, logger *slog.Logger) (*LRUCache, error)
```
Creates an LRU cache with TTL support.

Cache Methods:
- `Get(key string) (interface{}, bool)`
- `GetContext(ctx context.Context, key string) (interface{}, bool)`
- `Set(key string, value interface{}, ttl time.Duration) error`
- `SetContext(ctx context.Context, key string, value interface{}, ttl time.Duration) error`
- `SetNegative(key string, ttl time.Duration) error`
- `Delete(key string) bool`
- `Clear()`
- `GetWithRefresh(key string, refreshFunc func() (interface{}, error)) (interface{}, error)`
- `Stats() CacheStats`
- `Close() error`

### Performance Monitor

#### `NewPerformanceMonitor`
```go
func NewPerformanceMonitor(config *PerformanceConfig, logger *slog.Logger) *PerformanceMonitor
```

Monitor Methods:
- `RecordOperation(ctx context.Context, operation string, duration time.Duration, cacheHit bool, err error, resultCount int)`
- `StartOperation(ctx context.Context, operation string) func(cacheHit bool, err error, resultCount int)`
- `GetStats() PerformanceStats`
- `SetCache(cache Cache)`
- `SetConnectionPool(pool *ConnectionPool)`
- `Close() error`

### Validator

#### `NewValidator`
```go
func NewValidator(config *ValidationConfig) *Validator
```

Validation Methods:
- `ValidateDNSyntax(dn string) *ValidationResult`
- `ValidateFilter(filter string) *ValidationResult`
- `ValidateAttribute(name, value string) *ValidationResult`
- `ValidateCredentials(username, password string) *ValidationResult`

---

## Error Types

### LDAPError
```go
func NewLDAPError(op, server string, err error) *LDAPError
```

Methods:
- `Error() string`
- `Unwrap() error`
- `Is(target error) bool`
- `WithDN(dn string) *LDAPError`
- `WithCode(code int) *LDAPError`
- `WithContext(key string, value interface{}) *LDAPError`

### ValidationError
```go
func NewValidationError(field string, message string) *ValidationError
```

Methods:
- `Error() string`
- `Unwrap() error`
- `WithDetail(field string, value interface{}) *ValidationError`

### MultiError
```go
func NewMultiError(op string) *MultiError
```

Methods:
- `Error() string`
- `Unwrap() error`
- `Is(target error) bool`
- `Add(err error)`
- `HasErrors() bool`
- `ErrorOrNil() error`

### ConfigError
```go
func NewConfigError(field, message string) *ConfigError
```

Methods:
- `Error() string`

### OperationError
```go
func NewOperationError(operation, dn, server string, err error) *OperationError
```

Methods:
- `Error() string`
- `Unwrap() error`
- `IsRetryable() bool`

---

## Types and Interfaces

### Core Types

#### Config
```go
type Config struct {
    Server            string
    BaseDN            string
    IsActiveDirectory bool
    UsersOU           string
    GroupsOU          string
    ComputersOU       string
    SearchPageSize    uint32
    DialTimeout       time.Duration
}
```

`DialTimeout` ends the dial, with the TLS handshake for `ldaps://`; zero means 60 seconds. `WithTimeout`, `WithConnectionOptions` and a `net.Dialer` in `DialOptions` come before it. `ReadTimeout` and `WriteTimeout` have no effect and are deprecated: pass a context with a deadline to the `Context` variant of an operation.

`SearchPageSize` is the page size of the paged searches (RFC 2696) behind `FindUsers`, `FindGroups` and `FindComputers` and their `Context` variants. Zero means 1000, Active Directory's default `MaxPageSize`. These calls follow the server's cookie until the last page and return every entry, so a directory with more than 1000 users no longer fails with `sizeLimitExceeded`. An Active Directory attribute range (`member;range=…`, `memberOf;range=…`) of an entry is completed on the connection that returned the page, before the next page is requested. When the context ends between two pages, or a range follow-up fails, the paged search is abandoned with a page request for zero entries and the cookie.

Paging does not lift a limit on the whole search. OpenLDAP applies its size limits (`size.hard`, `size.prtotal`) to the total of a paged search for a bind other than the rootdn, so a list longer than that limit still ends in the server's `sizeLimitExceeded`. The call returns that error; it never returns the entries read so far as a shorter list. Raise the limit on the server.

#### User
```go
type User struct {
    Object
    SAMAccountName string
    Mail           string
    // Additional fields...
}
```

#### Group
```go
type Group struct {
    Object
    SAMAccountName string
    Description    string
    Members        []string
    // Additional fields...
}
```

`FindGroupByDN` and `FindGroups` return the complete `Members` and `MemberOf` lists also for Active
Directory groups that have more members, or belong to more groups, than `MaxValRange`: they follow the
server's ranged retrieval (`member;range=0-1499`, then `member;range=1500-*`, …) until the last range.
The same holds for `User.Groups` (`FindUserByDN`, `FindUserBySAMAccountName`, `FindUserByMail`,
`FindUsers`) and `Computer.Groups` (`FindComputerByDN`, `FindComputerBySAMAccountName`, `FindComputers`),
which come from the ranged `memberOf` attribute. A failed follow-up request is returned as an error, not
as a shorter list.

#### Computer
```go
type Computer struct {
    Object
    SAMAccountName string
    DNSHostName    string
    OperatingSystem string
    // Additional fields...
}
```

#### FullUser
```go
type FullUser struct {
    CN              string
    SAMAccountName  *string
    FirstName       string
    LastName        string
    Mail            *string
    Description     string
    UserAccountControl uint32
    // Additional fields...
}
```

#### FullGroup
```go
type FullGroup struct {
    CN              string
    SAMAccountName  string
    Description     string
    GroupType       uint32
    Members         []string
    // Additional fields...
}
```

#### FullComputer
```go
type FullComputer struct {
    CN              string
    SAMAccountName  string
    Description     string
    UserAccountControl uint32
    DNSHostName     string
    OperatingSystem string
    // Additional fields...
}
```

### Options Types

#### SearchOptions
```go
type SearchOptions struct {
    Attributes      []string
    SizeLimit       int
    TimeLimit       int
    TypesOnly       bool
    UseCache        bool
    CacheTTL        time.Duration
    PageSize        int
    IncludeDeleted  bool
}
```

#### BulkSearchOptions
```go
type BulkSearchOptions struct {
    SearchOptions
    BatchSize       int
    MaxConcurrency  int
    FailFast        bool
}
```

#### PoolConfig
```go
type PoolConfig struct {
    MaxConnections      int
    MinConnections      int
    MaxIdleTime         time.Duration
    HealthCheckInterval time.Duration
    ConnectionTimeout   time.Duration
    GetTimeout          time.Duration

    // Self-healing
    EnableSelfHealing      bool
    LeakDetectionThreshold time.Duration
    LeakEvictionThreshold  time.Duration
}
```

`ConnectionTimeout` (default 30 seconds) ends the setup of a pooled connection: the dial, the TLS handshake and the bind together. An operation timeout set with `WithTimeout(connectionTimeout, operationTimeout)` or `WithConnectionOptions` ends the setup of every connection, pooled or not, when it is shorter. It also ends each bind that verifies a password, and `New` as a whole, including the minimum connections of the pool and the direct connection `New` tries when the pool cannot be opened. A context with an earlier deadline ends them earlier. The error satisfies `errors.Is(err, context.DeadlineExceeded)`. Without an operation timeout and without a deadline on the context, an unpooled dial ends after `Config.DialTimeout` and a bind after 60 seconds. The operation timeout does not limit searches and writes; pass a context with a deadline to their `Context` variants. A write whose context ends returns the context's error, and the server may still apply it. With caching on, the client drops the entry from its cache when such a call returns, not when the server applies the write. A lookup in between stores the old entry again, and the client then returns it until its lifetime in the cache ends (`CacheConfig.TTL`, 5 minutes by default), or until a later write to the same entry through this client or `ClearCache` removes it. After such an error, call `ClearCache` before you read the entry to learn whether the write took effect, and again later if it still shows the old state.

#### CacheConfig
```go
type CacheConfig struct {
    MaxSize         int
    DefaultTTL      time.Duration
    NegativeTTL     time.Duration
    CleanupInterval time.Duration
    EnableNegativeCache bool
}
```

#### PerformanceConfig
```go
type PerformanceConfig struct {
    EnableMetrics   bool
    MetricsInterval time.Duration
    SlowQueryThreshold time.Duration
    EnableTracing   bool
}
```

#### ValidationConfig
```go
type ValidationConfig struct {
    StrictMode bool // Deprecated: not read

    MaxDNLength        int
    MaxFilterLength    int
    MaxAttributeLength int
    MaxValueLength     int

    AllowedAttributes    []string // empty allows all
    AllowedObjectClasses []string // Deprecated: not read

    CustomDNPattern        *regexp.Regexp
    CustomAttributePattern *regexp.Regexp

    BlockSuspiciousPatterns bool
    ValidateUTF8            bool
    NormalizeInput          bool
}
```

`StrictMode` and `AllowedObjectClasses` have no effect, and `NewValidator` logs a warning for each that is set. Use the other fields to refuse more input, and check object classes in your application.

No configuration sets a rate limiter for the client. To limit password checks, create one with `NewRateLimiter` and call it from your application, as the example in [SECURITY.md](../SECURITY.md#rate-limiting-and-dos-prevention) does.

### Interface Definitions

#### UserReader
```go
type UserReader interface {
    FindUserByDN(dn string) (*User, error)
    FindUserByDNContext(ctx context.Context, dn string) (*User, error)
    FindUserBySAMAccountName(name string) (*User, error)
    FindUserBySAMAccountNameContext(ctx context.Context, name string) (*User, error)
    FindUserByMail(mail string) (*User, error)
    FindUserByMailContext(ctx context.Context, mail string) (*User, error)
}
```

#### UserWriter
```go
type UserWriter interface {
    CreateUser(user FullUser, password string) (string, error)
    CreateUserContext(ctx context.Context, user FullUser, password string) (string, error)
    DeleteUser(dn string) error
    DeleteUserContext(ctx context.Context, dn string) error
    UpdateUserPassword(dn string, newPassword string) error
    UpdateUserPasswordContext(ctx context.Context, dn, newPassword string) error
}
```

#### UserManager
```go
type UserManager interface {
    UserReader
    UserWriter
    GetUserGroups(userDN string) ([]Group, error)
    GetUserGroupsContext(ctx context.Context, userDN string) ([]Group, error)
}
```

#### GroupReader
```go
type GroupReader interface {
    FindGroupByDN(dn string) (*Group, error)
    FindGroupByDNContext(ctx context.Context, dn string) (*Group, error)
    FindGroupByCN(cn string) (*Group, error)
    FindGroupByCNContext(ctx context.Context, cn string) (*Group, error)
}
```

#### GroupWriter
```go
type GroupWriter interface {
    CreateGroup(group FullGroup) (string, error)
    CreateGroupContext(ctx context.Context, group FullGroup) (string, error)
    DeleteGroup(dn string) error
    DeleteGroupContext(ctx context.Context, dn string) error
    AddUserToGroup(userDN, groupDN string) error
    AddUserToGroupContext(ctx context.Context, userDN, groupDN string) error
    RemoveUserFromGroup(userDN, groupDN string) error
    RemoveUserFromGroupContext(ctx context.Context, userDN, groupDN string) error
}
```

#### GroupManager
```go
type GroupManager interface {
    GroupReader
    GroupWriter
    GetGroupMembers(groupDN string) ([]User, error)
    GetGroupMembersContext(ctx context.Context, groupDN string) ([]User, error)
}
```

#### Cache
```go
type Cache interface {
    Get(key string) (interface{}, bool)
    Set(key string, value interface{}, ttl time.Duration) error
    Delete(key string) bool
    Clear()
    Stats() CacheStats
}
```

#### LDAPObject
```go
type LDAPObject interface {
    GetDN() string
    GetObjectClass() []string
    GetAttributes() map[string][]string
}
```

---

## Constants and Variables

### User Account Control Flags
```go
const (
    UACAccountDisable         = 0x00000002
    UACPasswordNotRequired    = 0x00000020
    UACPasswordCantChange     = 0x00000040
    UACNormalAccount          = 0x00000200
    UACDontExpirePassword     = 0x00010000
    UACSmartcardRequired      = 0x00040000
    UACPasswordExpired        = 0x00800000
)
```

### SAM Account Types
```go
const (
    SamAccountTypeDomainObject     = 0x00000000
    SamAccountTypeGroupObject      = 0x10000000
    SamAccountTypeNonSecurityGroup = 0x10000001
    SamAccountTypeAliasObject      = 0x20000000
    SamAccountTypeNonSecurityAlias = 0x20000001
    SamAccountTypeUserObject       = 0x30000000
    SamAccountTypeNormalUser       = 0x30000000
    SamAccountTypeMachineAccount   = 0x30000001
    SamAccountTypeTrustAccount     = 0x30000002
)
```

### Error Variables
```go
var (
    ErrUserNotFound     = errors.New("user not found")
    ErrGroupNotFound    = errors.New("group not found")
    ErrComputerNotFound = errors.New("computer not found")
    ErrDNDuplicated     = errors.New("DN is not unique")
    ErrInvalidDN        = errors.New("invalid DN syntax")
    ErrInvalidFilter    = errors.New("invalid LDAP filter")

    ErrInvalidAccountName = errors.New("invalid account name")
    ErrClientBindRejected = errors.New("bind of the client rejected")
)
```

---

## Usage Examples

### Basic Authentication
```go
config := ldap.Config{
    Server: "ldaps://ldap.example.com:636",
    BaseDN: "dc=example,dc=com",
}

client, err := ldap.New(config, "admin@example.com", "password")
if err != nil {
    log.Fatal(err)
}

user, err := client.CheckPasswordForSAMAccountName("jdoe", "userpass")
if err != nil {
    log.Printf("Authentication failed: %v", err)
} else {
    log.Printf("Welcome %s!", user.CN())
}
```

### Context with Timeout
```go
ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
defer cancel()

user, err := client.FindUserBySAMAccountNameContext(ctx, "jdoe")
if err != nil {
    log.Printf("User not found: %v", err)
}
```

### Using Builders
```go
user := ldap.NewUserBuilder().
    WithCN("John Doe").
    WithSAMAccountName("jdoe").
    WithMail("john.doe@example.com").
    WithFirstName("John").
    WithLastName("Doe").
    WithEnabled(true).
    Build()

dn, err := client.CreateUser(*user, "initialPassword123!")
if err != nil {
    log.Printf("Failed to create user: %v", err)
}
```

### Bulk Operations
```go
users := []string{"user1", "user2", "user3", "user4", "user5"}
opts := &ldap.BulkSearchOptions{
    BatchSize:      10,
    MaxConcurrency: 3,
}

results, err := client.BulkFindUsersBySAMAccountName(ctx, users, opts)
if err != nil {
    log.Printf("Bulk search failed: %v", err)
}

for sam, user := range results {
    log.Printf("Found: %s - %s", sam, user.Mail)
}
```

### Error Handling
```go
user, err := client.FindUserByDN(dn)
if err != nil {
    var ldapErr *ldap.LDAPError
    if errors.As(err, &ldapErr) {
        log.Printf("LDAP Error - Operation: %s, Server: %s, Code: %d",
            ldapErr.Operation, ldapErr.Server, ldapErr.Code)
    }

    if errors.Is(err, ldap.ErrUserNotFound) {
        // Handle user not found specifically
    }
}
```

---

*API Reference - Last Updated: 2026-09-17*
