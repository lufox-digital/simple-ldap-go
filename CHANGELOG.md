# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [v1.23.3] - 2026-12-29

### Fixed

- **`New` sent a refused login twice when a connection pool was configured** ([#343](https://github.com/lufox-digital/simple-ldap-go/issues/343)). When the directory refused the login of the pool, `New` tried it again over a direct connection. `WithCredentials` takes over the pool settings, so a wrong password of a user was sent twice as well. A directory that counts refused logins could lock the account after half of the attempts. `New` now returns the refusal of the first connection of the pool. After any other error, when the directory refuses only a later connection, and with `SkipConnectionCheck`, it still works without the pool.

### Documentation

- **The commands that verify a release name the repository and the release workflow.** Before, a file of another repository of the organisation could pass, and the command for releases from before 2026-12-04 did not work ([#345](https://github.com/lufox-digital/simple-ldap-go/pull/345)).

## [v1.23.2] - 2026-12-28

### Fixed

- **A health check refills the pool up to `MinConnections`.** A connection closed because the context of its caller had ended was not replaced until a later call opened one, or a health check closed another. A health check now opens the missing connections, one after the other, and leaves the rest to the next one after a failure. When the directory refuses such a login or that of a `Get`, the pool opens none on its own until `Get` has opened one, so an idle application whose password has changed does not go on with refused logins that can lock the account. An application without requests stays below `MinConnections` until then; `docs/ERROR_HANDLING.md` says what that means for a readiness probe ([#336](https://github.com/lufox-digital/simple-ldap-go/issues/336)).
- **A connection that the pool opens in the background gives its place to a waiting caller when the server is silent.** At `MaxConnections`, `Get` and `GetWithCredentials` could fail with `ErrPoolExhausted` after an outage, because a dial without an answer held the last place for up to `ConnectionTimeout`, or 10 seconds for the replacement of a leaked connection. Such a dial now ends 3 seconds after its start when a caller waits, or after twice the shortest time that a connection of the pool took to open, if that is longer. The caller then dials itself. A dial that another caller made itself still keeps its place until its context or `ConnectionTimeout` ends ([#336](https://github.com/lufox-digital/simple-ldap-go/issues/336)).

## [v1.23.1] - 2026-12-26

### Fixed

- **Closing a connection waits at most 100 ms for a write that the server does not read.** `ConnectionPool.Close` and the leak monitor waited until such a write ended, and `Get` and `Put` waited with `Close`. The limit holds for each connection, so a pool with several blocked ones takes longer. A close can still wait for the write in three cases: your application called `Close` on the lent connection itself, instead of `ReleaseConnection` or `Put`; the server ended its side of the connection during the write, so that go-ldap closes the connection first; or your application sends more than ten requests at once on that connection ([#330](https://github.com/lufox-digital/simple-ldap-go/issues/330), [#332](https://github.com/lufox-digital/simple-ldap-go/pull/332)).
- **`ConnectionPool.Close` ends the requests that the pool sends in the background.** With a server that did not answer, it waited up to 5 seconds for a running health check, and up to 10 seconds for the replacement of a leaked connection with `EnableSelfHealing`. The same holds for `LDAP.Close`, and for `New` when its connection check fails after the pool was opened ([#334](https://github.com/lufox-digital/simple-ldap-go/pull/334)).
- **`AccountLockStateFor` and the reads of a password policy end with their context also while the pool checks the returned connection.** They waited up to 5 seconds for that check. The policy reads are those of `PasswordExpiryFor`, `PasswordExpiriesFor` and `UsersWithExpiringPasswords`. A result that the directory sent in time is still returned. Without a deadline on the context, the limit of 5 seconds stays ([#335](https://github.com/lufox-digital/simple-ldap-go/pull/335)).
- **The cache tells DNs apart that differ only in an escaped separator.** In v1.23.0, `CN=a\,OU=b,DC=x` and `CN=a,OU=b,DC=x` shared one key in the index of the cache, so a write to one entry also dropped the cached copies of the other. The same holds for `InvalidateByPrimaryKey` and `GetRelatedKeys` on a cache of your own ([#335](https://github.com/lufox-digital/simple-ldap-go/pull/335)).
- **The documentation of the bulk calls says that results can come with an error.** The example for `BulkCreateUsers` in `docs/ERROR_HANDLING.md` returned on the error before it read the results, so after a timeout the users already created were lost to the caller. If you copied it, read the results first. The behaviour of the calls is unchanged ([#335](https://github.com/lufox-digital/simple-ldap-go/pull/335)).

## [v1.23.0] - 2026-12-24

### Added

- **`WithUserCredentials()` for applications that sign users in with `New`.** With this option a bind that the directory refuses is an authentication error, as with `LDAP.WithCredentials`. It holds for direct and pooled connections, also for those opened later. Do not set it for a service account that checks the passwords of others, and do not combine it with `Config.SkipConnectionCheck`, with which `New` checks no credentials ([#329](https://github.com/lufox-digital/simple-ldap-go/pull/329)).
- **`ErrClientBindRejected` tells a refused service account from a wrong password of a user.** It matches when the directory refuses the credentials given to `New`, in `New` or on a connection opened later. The go-ldap error stays in the chain ([#324](https://github.com/lufox-digital/simple-ldap-go/pull/324)).
- **`ErrInvalidAccountName` marks an account name that `ValidateUID` or `ValidateSAMAccountName` refuses.** Every function and builder that takes an account name returns it, `IsValidationError` is true for it, and the messages are unchanged. The name is checked before the directory is asked, so the error does not say whether an account exists ([#329](https://github.com/lufox-digital/simple-ldap-go/pull/329)).
- **`PasswordExpiriesFor` returns the password expiry of many users with one search for their policy names.** Use it instead of calling `PasswordExpiryFor` in a loop. When the directory refuses the search because of a size limit, call `PasswordExpiryFor` for each user. The new field `PasswordExpiry.Reason` says why an expiry is unknown, for example `PasswordExpiryPolicyNotReadable` when the bound account may not read the policy ([#320](https://github.com/lufox-digital/simple-ldap-go/pull/320)).
- **`AttributeRangeError` marks a single entry that `SearchIter` or `SearchPagedIter` leaves out.** It names the entry whose Active Directory attribute range could not be completed, and the iteration goes on after it. Every other error ends the iteration ([#318](https://github.com/lufox-digital/simple-ldap-go/pull/318)).
- **`RateLimiter.RecordAborted` takes back an attempt that ended without an answer from the directory.** An application that calls it for such attempts keeps an outage from locking its users out. It takes the time at which `CheckLimit` allowed the attempt, so it changes only the count that the attempt belongs to. Do not call it for a request that the client cancelled ([#324](https://github.com/lufox-digital/simple-ldap-go/pull/324), [#329](https://github.com/lufox-digital/simple-ldap-go/pull/329)).

### Changed

- **BEHAVIOUR: `Config.TLSConfig` takes effect.** Private CAs, client certificates and a minimum version in it now apply to every `ldaps://` connection. A leftover `InsecureSkipVerify` applies too and switches the certificate check off; `New` logs `tls_certificate_verification_disabled` then. A configuration from `WithTLS` or the dial options replaces the field as a whole. Check what the field holds before you upgrade ([#324](https://github.com/lufox-digital/simple-ldap-go/pull/324)).
- **BEHAVIOUR: a connection setup and a bind end.** The operation timeout of `WithTimeout` or `WithConnectionOptions`, which had no effect, now limits `New` as a whole, each later connection and each password check. Without it a bind ends after 60 seconds; a pooled connection has 30 seconds (`PoolConfig.ConnectionTimeout`) for dial and bind together. Raise the timeout when a bind waits for a person, such as a push confirmation ([#319](https://github.com/lufox-digital/simple-ldap-go/pull/319)).
- **BEHAVIOUR: `IsAuthenticationError` is true for a wrong password in every password check.** It was false, because the result code of the directory was not found in a wrapped error; `GetLDAPResultCode`, `IsNotFoundError`, `IsValidationError` and `IsConnectionError` find it now, too. It is false when the directory refuses the service account (`ErrClientBindRejected`). An application that signs users in with `New` passes `WithUserCredentials()`. A user's bind also counts when the directory refuses the account with code 48 or 53, as some do for a locked one ([#324](https://github.com/lufox-digital/simple-ldap-go/pull/324), [#329](https://github.com/lufox-digital/simple-ldap-go/pull/329)).
- **BEHAVIOUR: `LDAP.WithCredentials` always checks the credentials.** It binds as the user also when the client was created with `Config.SkipConnectionCheck`, so it needs the directory to answer. See Security ([#329](https://github.com/lufox-digital/simple-ldap-go/pull/329)).
- **BEHAVIOUR: `UsersWithExpiringPasswords` returns an error beside its list when it cannot decide for some users.** The `*UnresolvedExpiryError` names users whose password policy the bound account may not read; they were left out without a sign. The list is complete for all others, so do not discard it on this error ([#320](https://github.com/lufox-digital/simple-ldap-go/pull/320)).
- **BEHAVIOUR: `PasswordExpiryFor` reports "never expires" or a date only when it can read the policy that applies.** Otherwise the status is `PasswordExpiryUnknown` with a reason that names the missing right; before, an unreadable policy looked like "never expires". For a user without a visible `pwdPolicySubentry` it sends one request per call, so use `PasswordExpiriesFor` for many accounts, unless a size limit of the directory refuses its search ([#320](https://github.com/lufox-digital/simple-ldap-go/pull/320)).
- **BEHAVIOUR: a pool never holds more than `MaxConnections`.** Callers that opened connections at the same time could exceed it. Give a connection back with `ReleaseConnection` or `Put` instead of closing it: a closed one is not reused, and its place becomes free only when the pool is full. Raise the maximum if you relied on more connections ([#328](https://github.com/lufox-digital/simple-ldap-go/pull/328)).
- **BEHAVIOUR: `ConnectionPool.GetWithCredentials` refuses an empty DN or password before it takes a connection.** An empty DN returned a connection bound with the credentials of the pool. An empty password was refused before as well, with another error ([#328](https://github.com/lufox-digital/simple-ldap-go/pull/328)).
- **BEHAVIOUR: `NewConnectionPool` does not write its defaults into your `PoolConfig`.** Code that read them back from its own struct finds the values it set. One `PoolConfig` can now be shared by goroutines that create pools ([#329](https://github.com/lufox-digital/simple-ldap-go/pull/329)).
- **BEHAVIOUR: writes, `Search` and `FindByDN` end with their context.** They waited for the server until now. The server may still apply a write that ended this way. `GetConnectionContext` returns the bare `context.DeadlineExceeded` or `context.Canceled`; the errors of ended writes and password checks match these and `ErrContextDeadlineExceeded` or `ErrContextCancelled` ([#322](https://github.com/lufox-digital/simple-ldap-go/pull/322)).
- **BEHAVIOUR: `SearchIter` and `SearchPagedIter` yield the entries found before a time, size or administrative limit.** The error of the limit follows as the last item; before, only the error came ([#318](https://github.com/lufox-digital/simple-ldap-go/pull/318)).
- **BEHAVIOUR: the bulk calls return an error when an item has no result.** This holds for `BulkCreateUsersContext`, `BulkModifyUsersContext` and `BulkDeleteUsersContext` when the context, the timeout or `FailFast` ends them. The results so far are still returned ([#322](https://github.com/lufox-digital/simple-ldap-go/pull/322)).
- **BEHAVIOUR: `AccountLockStateFor` reports an OpenLDAP entry that an access rule hides as unknown.** The status is `AccountLockUnknown` with `AccountLockEntryNotReadable` and no error, where `ErrUserNotFound` came before. Active Directory is unchanged ([#321](https://github.com/lufox-digital/simple-ldap-go/pull/321)).
- **BEHAVIOUR: `Config.DialTimeout` ends the dial and the TLS handshake.** It had no effect. A dialer from `WithTimeout`, `WithConnectionOptions` or `DialOptions` comes before it ([#322](https://github.com/lufox-digital/simple-ldap-go/pull/322)).

### Deprecated

- **`ValidationConfig.StrictMode` and `ValidationConfig.AllowedObjectClasses` have no effect and never had one.** `NewValidator` logs a warning for each that is set. Use the other fields to refuse more input, and check object classes in your application ([#329](https://github.com/lufox-digital/simple-ldap-go/pull/329)).
- **`Config.ReadTimeout` and `Config.WriteTimeout` have no effect and never had one.** Pass a context with a deadline to the `Context` variant of an operation ([#322](https://github.com/lufox-digital/simple-ldap-go/pull/322)).

### Fixed

- **BEHAVIOUR: attribute names from the directory are matched without regard to case.** A server that returned a name in another case than requested made the attribute look missing: a user without groups, or a disabled account shown as enabled. This now holds for `User`, `Group` and `Computer` objects, `GroupMembersIter` and the calls that enable or disable an account ([#326](https://github.com/lufox-digital/simple-ldap-go/pull/326)).
- **`ConnectionPool.Get` opens a connection at once while the pool is below its maximum.** It waited for `GetTimeout` (10 seconds by default) first. At the maximum, connections that are given back go to the callers in the order in which they came; when one is closed and replaced, the order can change ([#328](https://github.com/lufox-digital/simple-ldap-go/pull/328)).
- **Password checks and account changes no longer block each other in a small pool.** A password check, and enabling or disabling an account, held two connections at a time, so with `MaxConnections: 1` a check with the right password failed. They hold one now ([#328](https://github.com/lufox-digital/simple-ldap-go/pull/328)).
- **The pool keeps its replacements and closes only connections that are leaked.** Replacements of the health check were never handed out, and the leak monitor could close a connection that was in use. `EnableSelfHealing` without `LeakDetectionThreshold` panicked; the documented defaults now apply ([#322](https://github.com/lufox-digital/simple-ldap-go/pull/322), [#329](https://github.com/lufox-digital/simple-ldap-go/pull/329)).
- **Closing a pool closes the lent connections as well.** With three or more, some stayed open ([#329](https://github.com/lufox-digital/simple-ldap-go/pull/329)).
- **The cache no longer grows with every object that is read.** The records that find the entries of a DN stayed after an entry was evicted or had expired ([#329](https://github.com/lufox-digital/simple-ldap-go/pull/329)).
- **A write drops the cached user or group also when the server does not answer in time.** Password writes, membership changes and the generic `Modify` and `Delete` left the old object in the cache ([#322](https://github.com/lufox-digital/simple-ldap-go/pull/322)).
- **A `New` that fails stops the goroutines and closes the connections it had started** ([#319](https://github.com/lufox-digital/simple-ldap-go/pull/319), [#322](https://github.com/lufox-digital/simple-ldap-go/pull/322)).
- **`AccountLockStateFor` follows the OpenLDAP server in two more cases.** A policy with an integer outside the 32-bit range is not applied, and a lock that ends while the attributes are read is not reported ([#321](https://github.com/lufox-digital/simple-ldap-go/pull/321)).
- **Stopping a paged search early waits for the server no longer than your context.** The limit of 5 seconds stays ([#318](https://github.com/lufox-digital/simple-ldap-go/pull/318)).

### Security

- **`LDAP.WithCredentials` accepted every password on a client with `Config.SkipConnectionCheck`.** The user's client was returned without a bind, with and without a pool. Affected are v1.18.0 to v1.22.2, and only applications that set the field and treat the result as a sign-in; operations of the returned client still failed. If you use `New` itself for a sign-in, leave the field unset ([#329](https://github.com/lufox-digital/simple-ldap-go/pull/329)).
- **v1.2.0 to v1.17.0 skipped the check of the credentials by the name of the server.** For a `Config.Server` that contains, for example, `localhost`, `example.` or `server.com`, `New` and `WithCredentials` accepted every password; v1.18.0 fixed this, so upgrade if you use one of these versions ([#246](https://github.com/lufox-digital/simple-ldap-go/issues/246)).
- **`ConnectionPool.Get` could return a connection that was bound as another user.** After `GetWithCredentials` had bound a pooled connection as a user and it was given back, `Get` could hand it out, and the caller worked with the rights of that user. Affected are v1.4.0 to v1.22.2, and only applications that create a `ConnectionPool` themselves and call both functions on it; clients from `New` are not affected. `Get` now returns only connections with the credentials of the pool ([#328](https://github.com/lufox-digital/simple-ldap-go/pull/328)).
- **`ConnectionPool.GetWithCredentials` with an empty DN returned a connection with the credentials of the pool.** That looked like a successful sign-in of the user. Affected are v1.4.0 to v1.22.2, and only applications that call the function on a pool of their own and can pass an empty DN; clients from `New` are not affected. The call is refused now ([#328](https://github.com/lufox-digital/simple-ldap-go/pull/328)).
- **`Config.TLSConfig` was ignored.** Affected are v1.2.0 to v1.22.2, for clients that set the field; `WithTLS` and `WithDialOptions` worked. The certificate check against the CAs of the system stayed on, but a minimum version, a restriction to your own CAs, a verification function and client certificates in the field did not apply. `CreateSecureTLSConfig` also dropped `TLSConfig.RootCAs` and uses it now ([#324](https://github.com/lufox-digital/simple-ldap-go/pull/324)).

## [v1.22.2] - 2026-12-22

### Fixed

- **`ValidateDN` and `Validator.ValidateDN` accept a DN whose RDN value ends in an escaped comma.** Both rejected every DN containing `,,` as having an empty component, and `ValidateDN` rejected every DN ending in `,`. A comma after an odd number of backslashes belongs to the value (RFC 4514, section 2.4), so `cn=Doe\,,ou=People,dc=example,dc=org` and `cn=Doe\,` are valid; `AccountLockStateFor`, `UnlockUser` and `UnlockUserIncludingAdministrativeLock` returned `ErrInvalidDN` for such an account. The checks now skip escaped commas and accept every DN they accepted before. `Validator.ValidateDNSyntax` no longer counts an escaped comma as a separator in `component_count`: `CN=O'Neill\, John,DC=example,DC=com` has 3 components, not 4 ([#314](https://github.com/lufox-digital/simple-ldap-go/pull/314)).

## [v1.22.1] - 2026-12-21

### Fixed

- **`AccountLockStateFor` and `UnlockUser` match attribute names case-insensitively.** LDAP attribute descriptions are case-insensitive (RFC 4512, section 2.5), but the lock-state and unlock code read the returned attributes with go-ldap's case-sensitive `Entry.GetAttributeValue`. A server that returned a name in another case than the library requested it, such as `MSDS-USER-ACCOUNT-CONTROL-COMPUTED: 16`, made `AccountLockStateFor` report an unknown state with `AccountLockAttributeNotReadable` for a locked account. The same applied to `lockoutTime`, `pwdAccountLockedTime`, `pwdAccountTmpLockoutEnd`, `pwdPolicySubentry`, the policy attributes `pwdAttribute`, `pwdLockout` and `pwdLockoutDuration`, and `subschemaSubentry` and `attributeTypes` in the check whether the server defines an attribute; `UnlockUser` on OpenLDAP could treat a locked account as not locked or report `ErrUnlockNotSupported`. These reads now use `GetEqualFoldAttributeValue(s)` ([#311](https://github.com/lufox-digital/simple-ldap-go/pull/311)).

## [v1.22.0] - 2026-12-21

### Added

- **`AccountLockStateFor` reports whether an account is locked, by which lock, and why the library cannot decide when it cannot.** It reads the lock live from Active Directory (`msDS-User-Account-Control-Computed`) or from the OpenLDAP password policy overlay and returns an `AccountLockState`: `Status` (locked, not locked, unknown), `Kind` (`AccountLockTemporary`, `AccountLockDuration`, `AccountLockUntilUnlocked`, `AccountLockAdministrative`, `AccountLockActiveDirectory`), `Reason` for an unknown state (`AccountLockEntryNotReadable`, `AccountLockAttributeNotReadable`, `AccountLockAttributeNotDefined`, `AccountLockSchemaNotReadable`, `AccountLockNoPolicy`, `AccountLockPolicyNotReadable`, `AccountLockValueNotReadable`), `LockedAt` and `Until`, and `TemporaryUntil`, `AdministrativeLockRecorded` and `LockoutNotEnforced` for a caller that words the state in detail. A lock in effect is reported as locked even when another lock attribute cannot be read. A policy entry the bound account may not see (OpenLDAP answers `noSuchObject` without a matched DN) gives an unknown state with `AccountLockPolicyNotReadable`. A `pwdPolicySubentry` naming a policy that does not exist gives `AccountNotLocked`, because slapd then applies no policy and accepts the bind; a missing `Config.PasswordPolicyDN` gives `ErrPasswordPolicyNotFound`. An empty or malformed DN gives `ErrInvalidDN`. `pwdStartTime`, `pwdEndTime` and `pwdMaxIdle` are not evaluated ([#300](https://github.com/lufox-digital/simple-ldap-go/pull/300)).

## [v1.21.0] - 2026-12-18

### Changed

- **BEHAVIOUR: `UnlockUser` works on OpenLDAP with the password policy overlay and leaves an administrative lock in place.** Outside Active Directory, `UnlockUser` and `UnlockUserForSAMAccountName` (and their `Context` variants) returned `ErrUnlockRequiresActiveDirectory` without contacting the server. They now read `pwdAccountLockedTime` and delete the value they read, which also makes the overlay delete `pwdFailureTime`. A lock an administrator set on purpose (a value the overlay reads as time 0, such as `000001010000Z` or `19700101000000Z`, or a value that is no GeneralizedTime) is not removed: the call returns the new `ErrAccountAdministrativelyLocked`, and the new `UnlockUserIncludingAdministrativeLock` removes it. The bound account needs read and write access to `pwdAccountLockedTime`. A server whose subschema does not define the attribute, a subschema the bound account may not read, or a bound account that may not search the attribute gives `ErrUnlockNotSupported`; `ErrUnlockRequiresActiveDirectory` is now a deprecated name for it. An empty or malformed DN gives `ErrInvalidDN` on these servers. ([#299](https://github.com/lufox-digital/simple-ldap-go/pull/299)).
- **BEHAVIOUR: `SearchIter` and `SearchPagedIter` complete Active Directory attribute ranges.** An attribute that Active Directory returned in ranges (`member;range=0-1499`) is completed on the same connection before its entry is yielded, so the entry carries the whole value list under the plain attribute name instead of the first part under the ranged name. Completing costs one more request per further range. The follow-ups repeat Extended-DN, Show-Deleted, Show-Recycled, Show-Deactivated-Link, SD-Flags and Domain-Scope from the caller's search; when Extended-DN returns the entry's DN in extended form (`<GUID=...>;<SID=...>;CN=...`), the follow-ups search the plain DN and the entry keeps the DN as returned. A search that carries any other control except paging (ASQ, DirSync, sorting, VLV, notification, or one the library does not know) is not completed: such a control can change what a base search on the entry returns, so its entries come back as the server sent them, as before. A follow-up that fails is yielded as an error that names the entry, in place of that entry; the iteration goes on with the next entry, and ends after the error when the context has ended or the connection is lost. Migration: a caller that reads the ranges itself opts out per attribute by requesting it with a range option, such as `member;range=0-*`; such an attribute is passed through unchanged. A types-only search is not completed ([#298](https://github.com/lufox-digital/simple-ldap-go/pull/298)).

### Fixed

- **`SearchIter`, `SearchPagedIter` and `GroupMembersIter` end when their context ends.** They sent their searches with `Conn.Search`, which ignores the context once the request is on the wire, so a server that never answered held the call. They now use the same bounded search as the finders (see the next entry) and yield the context's error. When `SearchPagedIter` stops before the last page, because the context ended, a follow-up failed on an ended context or a lost connection, or the caller left the loop, it abandons the paged search on the server with the last cookie. `SearchPagedIter` also kept only its paging control and wrote it into the caller's request, so a control such as Show-Deleted or Extended-DN did not reach the server, and a request used again after an early stop asked for zero entries. It now sends the caller's controls followed by its own paging control (replacing a paging control of the caller's) on a copy, and leaves the caller's request unchanged. A bounded search on a connection that starts closing just as the request would be sent now reports the network error `ldap: connection closed`, as `Conn.Search` did, instead of an empty result; this applies to the iterators and to the finders that use the bounded search. When their context has ended, the three iterators close their connection instead of handing it back to the pool, so the pool's health check does not wait up to five seconds on a server that stopped answering. An answer with controls, such as the empty last page of a paged search, stays a result. Known limit: an empty answer without controls whose connection the server closes right after it reports the same network error, since go-ldap yields nothing for such a SearchResultDone ([#298](https://github.com/lufox-digital/simple-ldap-go/pull/298)).

- **BEHAVIOUR: a search now ends when its context ends, not when the server answers.** `Conn.Search` waits on the response channel until the answer arrives or the connection breaks, and the library never called `Conn.SetTimeout`, so once a request was on the wire the caller's deadline was ignored: `FindGroupByDNContext` with a context that expired after 200 ms against a server that accepts the search and never answers was still blocked five seconds later. `searchWithContext` runs the request through `Conn.SearchAsync`, which selects on the context while it waits, and ends the call near its deadline. The DN finders (`FindUserByDNContext`, `FindGroupByDNContext`, `FindComputerByDNContext`) and the Active Directory lookup in `FindUserBySAMAccountNameContext` wrap the error as `ErrContextDeadlineExceeded` through `WrapLDAPError`; the other finders return `context.DeadlineExceeded` (or `context.Canceled`) unwrapped. Callers should check for both. It is used by the DN searches (`FindUserByDN`, `FindGroupByDN`), `FindComputerByDN`, `FindUserBySAMAccountName`, `FindComputerBySAMAccountName`, `FindUserByMail` and the list searches (`FindGroups`, `FindUsers`, `FindComputers`). The Active Directory range follow-ups use the same bounded search. The paged-search abandon request stays bounded by `abandonTimeout` (5 s), not by the caller's deadline: `searchBounded` now shares `searchWithContext`, so it keeps referrals and reports a closing connection, and a cancellation while a page is in flight sends an abandon only when the page arrives within `searchResponseGrace` (50 ms). If the page misses that grace period the call returns the context error and the server's paged cursor is left open ([#286](https://github.com/lufox-digital/simple-ldap-go/issues/286)).

## [v1.20.0] - 2026-12-12

### Added

- **`Config.SearchPageSize` sets the page size of the list searches.** The new field applies to `FindUsers`, `FindGroups` and `FindComputers` and their `Context` variants. Zero means 1000, Active Directory's default `MaxPageSize`. No existing signature changes ([#294](https://github.com/lufox-digital/simple-ldap-go/pull/294)).

### Fixed

- **The list searches failed with `sizeLimitExceeded` on directories with more than 1000 entries.** `FindUsers`, `FindGroups` and `FindComputers` (and their `Context` variants) used an unpaged search, which Active Directory ends after `MaxPageSize` entries (1000 by default) with `sizeLimitExceeded`. They now use the paged results control (RFC 2696) and follow the server's cookie to the last page, so the whole list is returned. An Active Directory attribute range (`member;range=…`, `memberOf;range=…`) of an entry is completed on the connection that returned its page, before the next page is requested ([#294](https://github.com/lufox-digital/simple-ldap-go/pull/294)).
- **A paged search that ends early is abandoned on the server.** When the context ends between two pages, or a range follow-up fails, the library sends the same request with a page size of zero and the last cookie, so the server can release the search. The call waits at most 5 seconds for the answer to that request ([#294](https://github.com/lufox-digital/simple-ldap-go/pull/294)).

### Notes

- Paging does not lift a limit on the whole search. OpenLDAP applies its size limits (`size.hard`, `size.prtotal`) to the total of a paged search for a bind other than the rootdn, so a list longer than that limit still ends in `sizeLimitExceeded`. The call returns that error, never the entries read so far as a shorter list. Raise the limit on the server.

### Dependencies

- `golang.org/x/text` v0.45.0 ([#295](https://github.com/lufox-digital/simple-ldap-go/pull/295)).

## [v1.19.0] - 2026-12-12

### Changed

- **BEHAVIOUR: a failed or inconsistent Active Directory range retrieval is an error, not a short list.** The ranged retrieval added in this release (see Fixed) returns an error when a follow-up range request fails or when the server answers it inconsistently: malformed range bounds, a first range that does not start at 0, a follow-up that does not start where it was requested, a value count that does not match the bounds, or an answer that carries no form of the attribute at all. Before, the caller got the values read so far as if they were complete. List calls (`FindUsers`, `FindGroups`, `FindComputers` and their `Context` variants) fail as a whole when the follow-up for one entry fails; they do not skip that entry, because a skipped user would be missing from the result without notice ([#285](https://github.com/lufox-digital/simple-ldap-go/pull/285), [#288](https://github.com/lufox-digital/simple-ldap-go/pull/288), [#290](https://github.com/lufox-digital/simple-ldap-go/pull/290)).

  **What to check before upgrading:** code that treated a returned member or group list as complete keeps doing so; code that ignored errors from these calls should expect an error where it previously received a shortened list. No public signature changes.

### Fixed

- **Members of Active Directory groups above `MaxValRange` were empty.** Above the server's `MaxValRange` (1500 by default) Active Directory omits `member` and returns `member;range=0-1499`; the library read only the exact attribute name, so `Group.Members` was empty for such groups. `FindGroupByDN`, `FindGroups` and `GroupMembersIter` now request the remaining ranges, all on the connection that returned the first one, and return the complete list. Groups that carry the plain attribute (OpenLDAP, smaller AD groups) need no additional request ([#284](https://github.com/lufox-digital/simple-ldap-go/issues/284), [#285](https://github.com/lufox-digital/simple-ldap-go/pull/285)).
- **`memberOf` was empty for Active Directory objects in more than `MaxValRange` groups.** `User.Groups`, `Computer.Groups` and `Group.MemberOf` are now complete on all nine read paths that map `memberOf` (the `Find…ByDN`, `Find…BySAMAccountName`, `FindUserByMail` and list methods, with their `Context` variants) ([#288](https://github.com/lufox-digital/simple-ldap-go/pull/288)).
- **The password-expiry policy look-up closed its pooled connection instead of returning it.** A closed pooled connection keeps its slot, so with `MaxConnections: 1` the next uncached policy look-up waited until its context expired. It now releases the connection to the pool ([#290](https://github.com/lufox-digital/simple-ldap-go/pull/290)).
- **Releasing a connection while the pool closed could panic.** `ConnectionPool.Put` checked the closed flag, ran the health check and then sent on the pool's channel, which `Close` could have closed in between ("send on closed channel"). `closeConnection` also changed the pool's connection list without its lock. Both are now ordered against `Close` ([#291](https://github.com/lufox-digital/simple-ldap-go/pull/291)).
- **A `Get` waiting for a connection when the pool closed dialled a new one.** `Get` added that connection to the closed pool, where nothing closes it, and returned it; `GetWithCredentials` looped until `GetTimeout` and then dialled as well. Both now return `ErrPoolClosed` as soon as the pool closes, and no connection is created for a closed pool ([#292](https://github.com/lufox-digital/simple-ldap-go/pull/292)).

### Dependencies

- `github.com/go-ldap/ldap/v3` v3.4.15, `golang.org/x/text` v0.44.0, toolchain directive go1.27.5; the `go` directive stays at 1.26.0.

### Repository

- The repository moved to [lufox-digital/simple-ldap-go](https://github.com/lufox-digital/simple-ldap-go). The module path is unchanged: `github.com/netresearch/simple-ldap-go`.

## [v1.18.1] - 2026-09-21

### Fixed

- **`ConnectionPool.Put` read a connection after handing it back.** It sent the connection on the pool's channel and then read `lastUsed` and `usageCount` for its debug log; once the send completes, a concurrent `Get` can own the connection and write both fields, so the read raced both writes. It surfaced as soon as a caller used the pool from several goroutines — [netresearch/ldap-manager](https://github.com/netresearch/ldap-manager)'s cache warm-up runs three searches at once, and its `-race` E2E suite failed intermittently from the moment it started setting `Config.Pool`. `Put` now takes both values before the send. The existing concurrency test could not have caught it: it returned connections with `conn.Close()`, which bypasses `Put`, and its build tag kept it out of both CI tiers; an integration test now returns them through `Put` ([#254](https://github.com/netresearch/simple-ldap-go/pull/254)).

## [v1.18.0] - 2026-09-18

### Deprecated

- **`Config.Port` is not read, and says so now.** Nothing in the library has ever consulted it: the port comes from the `Server` URL, and the only port handling in the package parses it back out of that URL. A `Config` with `Server: "ldap://host:389"` and `Port: 636` connects on 389, and one with `Server: "ldap://host"` and `Port: 636` connects on 389 too, because that is go-ldap's default for the scheme ([#251](https://github.com/netresearch/simple-ldap-go/issues/251)).

  The field carries a `Deprecated:` marker and `Server` gains the documentation it never had. Nothing changes at runtime; this is the field admitting what it does. Put the port in `Server`. Removal needs its own decision and is tracked in the issue.

  `docs/RESILIENCE.md` showed `Server: "ldap://ldap.example.com"` beside `Port: 389` at three sites — the exact shape that looks configured and is not. They carry the port in the URL now.


### Changed

- **BEHAVIOUR: the hostname no longer decides whether a client is real.** `New` matched `Config.Server` against a substring list — `localhost`, `example.`, `test.com`, `enterprise.com`, `server.com`, `.server` and nine more — and for a match it skipped the cache, the connection pool, the performance monitor and the connection check, and returned a client without ever dialling. `GetPerformanceStats` returned fabricated figures for those names (`IdleConnections: 5`, `TotalConnections: 5`, `PoolHits: 1`, `PoolMisses: 1`), `GetConnection` returned a stub error instead of connecting, and `FindUsers` returned **150 invented users**. All of it is gone ([#246](https://github.com/netresearch/simple-ldap-go/issues/246)).

  `ldap://localhost:389` is the address of every locally running OpenLDAP, every port-forwarded directory and every docker-compose service reached from the host. A client pointed at one got no cache, no pool, no metrics, no verification that the server was reachable, and a user list that was not from the directory — with no log record saying so.

  **What to check before upgrading:** if you construct a client against a name containing any of those substrings, `New` now dials it and returns an error when it cannot connect, where it previously returned a working-looking client. That is the intended behaviour, and the failure is the one that was being hidden. If you need a client without that round trip — in tests, or for lazy initialization — set the new `Config.SkipConnectionCheck`. It gates the dial and nothing else: the cache, the pool and the monitor follow their own flags, and pool warm-up follows `Pool.MinConnections`.

  Two consequences worth naming. `FindUsers` against such a name now performs a real search, so code that was reading the 150 invented users gets the directory's answer or an error. And the cache, pool and metrics now actually initialize for those names — the guide's own `ldaps://ldap.example.com:636` example configures a cache that is finally built, which it never was.

- **BEHAVIOUR: the optimization flags are honoured, so a client that asks for nothing gets nothing.** `New` set `Config.EnableOptimizations = true` at its top, before validation and before any option ran. The cache and the performance monitor are built when their own flag *or* `EnableOptimizations` is set, so both were on for every client whatever the caller wrote — `EnableCache: false` could not turn caching off, and neither could `EnableOptimizations: false`. Every client against a real server allocated a 1000-entry, 64 MB cache and started three background loops ([#243](https://github.com/netresearch/simple-ldap-go/issues/243)).

  The line arrived in `e7becee` (2025-09-27), the same commit that added the four flags "for fine-grained control over performance features" — it contradicted its own purpose, and `DefaultCacheConfig()` has said `Enabled: false // Disabled by default for backwards compatibility` throughout.

  **What to check before upgrading:** if you construct a client without setting `EnableCache`, `EnableMetrics` or `EnableOptimizations`, you have been running with a cache and metrics you did not ask for, and after this change you will not be. Nothing fails and nothing warns at compile time — the directory simply sees more traffic. Set the flag you want. For one release, `New` logs `optimizations_disabled` at INFO when none of the three is set, naming the flags.

  `EnableBulkOps` is unaffected: it was always read on its own and always opt-in.

- `New` no longer writes into the configuration structs it is handed. It enabled monitoring on the caller's `PerformanceConfig`, and `NewConnectionPool` fills its defaults into whatever `PoolConfig` it receives, so a caller who set only `MaxConnections` found the remaining fields filled in behind their back. Both are copied now, as `Config.Cache` is.

### Fixed

- **`GetPoolStats` reported no connections for every real server.** `PerformanceMetrics` declares ten flat pool fields — `PoolHits`, `PoolMisses`, `TotalConnections`, `ConnectionsCreated`, `ConnectionsClosed`, `ActiveConnections`, `IdleConnections`, `HealthChecksPassed`, `HealthChecksFailed` and `ConnectionPoolRatio` — and none of them was ever assigned outside the example-server mock branch. `PerformanceMonitor.GetStats` filled the nested `PoolStats` from the pool and left the ten at zero, and they are serialized, so any JSON a caller exposed read as "zero connections" rather than "not reported". A readiness probe built on `GetPoolStats().TotalConnections > 0` — [netresearch/ldap-manager](https://github.com/netresearch/ldap-manager)'s is — could therefore never become ready, and answered 503 permanently ([#247](https://github.com/netresearch/simple-ldap-go/issues/247)).

  All ten now carry the pool's own snapshot. `ConnectionPoolRatio` is active connections over `PoolConfig.MaxConnections`, in `[0,1]`, and `0` when no ceiling is known. `ConnectionPoolStats.MaxConnections` and `MinConnections` are filled from the pool's configuration instead of the zero they carried with a "would need config" comment; its `TotalRequests`, `AvgWaitTime`, `MaxWaitTime`, `FailedConnections` and `TimeoutsCount` stay zero, because the pool keeps no such counters.

  `GetPoolStats` also reads the pool directly when no performance monitor exists. `Config.Pool` is honoured on its own and does not imply `EnableMetrics`, so a pool-without-metrics client — an ordinary configuration, and the more likely one after the flag change above — used to get zeros from the empty-stats branch.

  `ConnectionPoolRatio` saturates at `1`: the pool's capacity check reads `len(p.connections)` under a read lock it releases before appending, so two callers racing at capacity-1 can both pass it and the active count can briefly exceed `MaxConnections`. The raw counts are reported as they are; only the ratio is clamped, so it cannot leave the range its documentation promises.

  A pool that is not configured still reports zeros, and `PoolStats` stays `nil` there, so "no pool" remains distinguishable from "a pool with nothing in it".

  **For readiness probes:** `TotalConnections > 0` holds only while the pool keeps connections. The idle-cleanup loop stops closing at `MinConnections`, so with `MinConnections: 0` an idle pool drains to zero and the predicate goes false again on a perfectly healthy client. `DefaultPoolConfig()` sets `MinConnections: 2`; a caller who overrides it to `0` should test `PoolStats != nil` instead.

- **`New` never released the connection it opens to test the server.** The initialization check called `GetConnection()` and discarded the result. With a pool that connection stayed checked out for the life of the client: one slot of `MaxConnections` was permanently gone and `ActiveConnections` never fell back to zero. Without a pool the socket was left open. It is released now — which is also what makes `ConnectionPoolRatio` read as `0` on an idle client rather than as one connection's worth of utilisation.


- **`New` ignored `Config.Cache`.** The cache was built from `DefaultCacheConfig()` and the supplied configuration was read in exactly one place, `users.go`, for `TTL` alone — so `MaxSize`, `MaxMemoryMB`, `NegativeCacheTTL`, `RefreshInterval`, `RefreshOnAccess`, `CompressionEnabled` and `CompressionThreshold` had no effect whatever the caller set, with no error and no log line saying so. A client asking for `MaxSize: 100000` ran at the default 1000. It also took `NewCachedClient`'s `maxSize` argument with it — that constructor wraps `maxSize` and `ttl` in a `CacheConfig` and passes it through `WithCache`, and only the `ttl` half survived, because `getCacheTTL` in `users.go` reads it back. `NewHighPerformanceClient` lost its cache sizing the same way ([#240](https://github.com/netresearch/simple-ldap-go/issues/240)).

  Callers who have been setting these fields will see the cache they configured: memory use follows `MaxSize` and `MaxMemoryMB` rather than the 1000-entry, 64 MB default.

---

## [v1.17.0] - 2026-09-17

### Added

- `UnlockUser`, `UnlockUserContext`, `UnlockUserForSAMAccountName`, and `UnlockUserForSAMAccountNameContext`: Active Directory account unlock support by setting the user's `lockoutTime` attribute to `0`. The operation is explicit and separate from password reset, so existing password-reset callers do not acquire an additional `lockoutTime` write-permission requirement.
- `go-compat` CI job and `make test-compat`: the library is now built, vetted and unit-tested under every supported Go release (1.26 and 1.27) with `GOTOOLCHAIN=local`, so the `go 1.26.0` minimum in `go.mod` is enforced rather than merely declared. The shared `go-check` workflow derives its Go version from the `toolchain` line alone, so Go 1.26 had no gate.
- `scripts/check-docs-api.py` and the `docs-api` CI job: every `l.`/`client.`/`ldapClient.` call in `docs/*.md` and `README.md` is checked against `go doc` for both a real method name and an argument count the signature accepts. The guides are prose, not compiled, so nothing noticed when they drifted; two calls with the wrong arity survived the previous pass, which only checked that the method existed.
- `scripts/check-docs-api.py` now also checks package-qualified calls and configuration literals: an exported name after the `ldap.` prefix must exist, and every `Field:` key inside a literal of a struct type this package exports must be a field that type has. The call checks could not see a struct literal at all, which is how `PoolConfig` came to be documented with `MinIdleConnections` and `MaxLifetime` — neither of which exists in any branch — while the `docs-api` job stayed green. Checked references go from 286 to 787.
- `scripts/check-docs-api.py` also checks result-object members: every `user.`/`group.`/`computer.` reference in the guides must name a real member of `User`/`Group`/`Computer`, called if it is a method and not called if it is a field. That closed 37 further defects — 11 members that do not exist (`user.IsLocked()`, `user.Email` where the field is `Mail *string`), 26 method values used as if they were strings (`"user:" + user.DN`), and one field invoked as a method.

### Fixed

- **Codecov reported 19.36% and had stopped recomputing.** Go coverage profiles name files by import path, so every entry arrived as `github.com/netresearch/simple-ldap-go/users.go`. No `fixes:` stripped that prefix, so the `ignore:` list never fired — 2140 lines of `examples/` sat in the project total at 0% — and Codecov could not map a report entry to a file in the repository. Totals were byte-identical (`lines=10452 hits=2024`) on commits 32 apart, and files covered only by unit tests (`validation.go`, `concurrency.go`, `cache_generic.go`) showed 0% while the numbers tracked the integration upload alone. The prefix is now stripped, and the per-flag `paths` filters — which listed `**/*.go` and could not match a prefixed entry either — are removed. The `patch` status stays informational so the fix does not arm an uncalibrated 100% gate on a library near 78%.
- **`Close` is now idempotent.** `LRUCache.Close` and `PerformanceMonitor.Close` closed a channel behind nothing but a nil check, so a second call panicked with `close of closed channel` and took the process down. `defer client.Close()` beside an explicit shutdown `Close()` is an ordinary pattern, and `LDAP.Close` fans out to both, so any client built with caching or performance monitoring enabled was exposed. Both now guard with `sync.Once`, whose `Do` returns only after the teardown has finished, so a concurrent second caller waits rather than returning mid-shutdown. (`ConnectionPool.Close` has had a `closed` flag all along; a plain flag fixes the panic but not the early return, which is why it was not copied.)

### Changed

- Documentation corrected against the package as it is. The connection pool (`PoolConfig`, `PoolStats`, and the absence of `Resize`, `WarmUp`, `MonitorHealth` and `ResetUnhealthy`), `ConfigBuilder`'s eight real methods, the error sentinels, the circuit breaker, bulk results, `PerformanceMetrics`, and what the library actually logs — the JSON examples showed `"username": "jdoe"` in clear where the calls emit `username_masked`, `dn_masked` and `client_ip_masked`, and the guide promised a no-op logger where a nil `Logger` falls back to `slog.Default()`. `README.md` no longer tells contributors that the test suite needs a live LDAP server and four environment variables, two of which appear in no Go file.
- `docs/DOCUMENTATION_INDEX.md` is the documentation index; `docs/README.md` is a short entry point into it. The two had each named the other its successor. The index held all 34 broken relative links in the repository — it was written for the repository root and moved into `docs/` without adjusting the paths — along with rows for a method family (`*Optimized`) that exists nowhere and thirteen source links whose line anchors had all moved.
- Dependencies: all indirect modules updated across the graph. The direct requirements (`go-ldap/ldap/v3` v3.4.14, `golang.org/x/text` v0.42.0, `stretchr/testify` v1.12.1, `testcontainers-go` v0.44.0) were already at their latest releases and are unchanged.
- `Makefile`: the unused `GO_VERSION` variable is replaced by `GO_VERSIONS`, which `test-compat` consumes.

### Removed

- Nine documents that had one commit each from September 2025 and were never revised: `KNOWLEDGE_BASE.md` (25 of its 125 checkable claims false, two of four Go samples not compiling), `docs/CONNECTION_POOLING.md` (nine identifiers that exist in no branch), `docs/TEST_OPTIMIZATION_GUIDE.md` (documenting four files that had been deleted), `docs/CONTEXT_SUPPORT.md` (teaching `err == context.DeadlineExceeded`, which never matches because the library wraps context errors into its own sentinels), and five reports about finished one-time activities. Nothing was moved out of them: every section had a maintained owner elsewhere.
- `.trivyignore`: both premises behind it are gone — no workflow in this repository or in the shared `netresearch/.github` set runs Trivy, and the `github.com/docker/docker` module the two suppressed CVEs belong to is no longer in the module graph (testcontainers-go now depends on `moby/moby/api` and `moby/moby/client`).

---

## [v1.16.0] - 2026-08-26

### Fixed

- **`CheckPasswordForDN` no longer leaks DN existence through timing.** The DN path returned early on a failed lookup with no bind attempt, so an attacker could distinguish existing from non-existing DNs by latency — the constant-time dummy bind that `CheckPasswordForSAMAccountName` has had all along was missing here, and the #217 service rebind had widened the gap by one round-trip on the existent path only. The not-found case now performs the same escaped dummy bind plus the service rebind, and the probe is recorded in the rate limiter's failure metric, as on the sAMAccountName path ([#219](https://github.com/netresearch/simple-ldap-go/issues/219)).

### Dependencies

- All Go dependencies updated across the module graph (indirect-only version moves) ([#218](https://github.com/netresearch/simple-ldap-go/pull/218)).

---

## [v1.15.0] - 2026-08-26

### Added

- `ValidateUID(uid string) error` and `MaxUIDLength` (255): the relaxed identifier validation for non-Active-Directory servers — non-empty, at most 255 bytes, valid UTF-8, no control (Cc) or format (Cf) characters, no leading or trailing whitespace of any kind ([#211](https://github.com/netresearch/simple-ldap-go/pull/211)).

### Fixed

- **OpenLDAP users with uids longer than 20 characters are no longer rejected.** `CheckPasswordForSAMAccountName`, `ChangePasswordForSAMAccountName`, `ResetPasswordForSAMAccountName`, `FindUserBySAMAccountName` and `CreateUser` validated every identifier with Active Directory's sAMAccountName rules (20-character limit, no leading digit, character blacklist) before any query ran, so such users could not be resolved and could never change or reset their password ([netresearch/ldap-selfservice-password-changer#666](https://github.com/netresearch/ldap-selfservice-password-changer/issues/666)). Validation is now chosen per `IsActiveDirectory`: the strict rules stay for AD, `ValidateUID` applies otherwise. Filter values were already escaped at query time, so the relaxation does not affect filter construction. `FindComputerBySAMAccountName` (machine-account lookup) remains strict by design; the `UserBuilder.WithSAMAccountName` builder was later relaxed to the same `ValidateUID` rules ([#214](https://github.com/netresearch/simple-ldap-go/issues/214), [#217](https://github.com/netresearch/simple-ldap-go/pull/217)) ([#211](https://github.com/netresearch/simple-ldap-go/pull/211)).
- **The timing-mitigation dummy bind now escapes the identifier before building its DN.** `CheckPasswordForSAMAccountName`'s not-found path interpolates the identifier into a bind DN; with the relaxed uid validation admitting DN metacharacters (`,` `=` `+` `\` `"`), the value is now passed through `ldap.EscapeDN` so it cannot alter the DN structure. Defense in depth — the fixed `CN=nonexistent-` prefix already prevented binding to a real entry ([#211](https://github.com/netresearch/simple-ldap-go/pull/211)).
- **Pooled connections are no longer left bound as the verified user.** `CheckPasswordForSAMAccountName` and `CheckPasswordForDN` verify a password by binding a borrowed connection as the end user; when pooling is enabled the connection was returned to the pool still bound as that user, so the next borrower ran under the user's identity. The service-account bind is now restored before release (`rebindPooledConnToService`) ([#213](https://github.com/netresearch/simple-ldap-go/issues/213), [#217](https://github.com/netresearch/simple-ldap-go/pull/217)).
- **`maskSensitiveData` no longer leaks or garbles identifiers.** It dropped the carve-out that returned inputs containing `test.com`/`example.com`/`CN=test,`/`TestOperation` in cleartext (reachable now that `@`/`.` are valid in non-AD uids), and it masks by rune rather than byte so multibyte identifiers are not split into invalid UTF-8 ([#215](https://github.com/netresearch/simple-ldap-go/issues/215), [#217](https://github.com/netresearch/simple-ldap-go/pull/217)).
- **Rate-limit and cache keys are normalized.** The authentication rate limiter and user cache keyed on the raw identifier, but uid/sAMAccountName/DN matching is case-insensitive, so case (and, for DNs, whitespace) variants of one account received independent lockout counters — letting an attacker reset the per-account counter by rotating case. Keys are now folded (`normalizeIdentifierKey`; DNs canonicalized via `ldap.ParseDN`) ([#216](https://github.com/netresearch/simple-ldap-go/issues/216), [#217](https://github.com/netresearch/simple-ldap-go/pull/217)).

### Changed

- On non-Active-Directory servers the five identifier-accepting entry points now return `invalid uid: …` where they previously returned `invalid sAMAccountName: …`, reflecting the relaxed validation. Callers that string-match the old message on non-AD directories must adjust ([#211](https://github.com/netresearch/simple-ldap-go/pull/211)).
- **BREAKING**: the `go` directive moved from 1.25.0 to 1.26.0 — consumers must build with Go 1.26 or later (Go release policy: two most recent releases, now 1.26 + 1.27). The toolchain directive moved to go1.27.0. The fourteen `errors.As` call sites now use the type-safe `errors.AsType[T]` from Go 1.26, and `go fix` modernizers were applied across the codebase.

---

## [v1.14.0] - 2026-07-28

### Added

- `NewObject(cn, dn string) Object` ([#191](https://github.com/netresearch/simple-ldap-go/issues/191)). `Object.cn` and `Object.dn` were written only by `objectFromEntry`, so a consumer could not build a `User`, `Group` or `Computer` fixture with a DN through the public API — both downstream repos did it with reflection plus an `unsafe` write, which gosec flags as G103. A constructor rather than setters keeps the fields read-only after construction: an Object still cannot be edited to disagree with what the directory returned.

### Fixed

- **Cache size accounting no longer wraps.** Entry counts and byte sizes are computed as `int` and stored as `int32`; the conversion was unchecked, so a value past `MaxInt32` became negative and corrupted the memory accounting that drives eviction. Conversions now saturate at the `int32` bounds instead ([#190](https://github.com/netresearch/simple-ldap-go/pull/190)). Reaching that size takes a cache far larger than any realistic directory, so this is a latent defect rather than one anyone is likely to have hit.

### CI

- gosec became a blocking check in the shared workflow. The four `context.WithCancel` findings in `concurrency.go` are false positives — `WorkerPool`, `Pipeline`, `FanOut` and `BatchProcessor` each store the cancel function and invoke it from `Close()`, where a `defer cancel()` in the constructor would cancel immediately — and are annotated with that reason rather than suppressed blindly ([#190](https://github.com/netresearch/simple-ldap-go/pull/190)).
- The Go toolchain directive moved to 1.26.5, clearing four standard-library advisories reported by govulncheck ([#190](https://github.com/netresearch/simple-ldap-go/pull/190), [#192](https://github.com/netresearch/simple-ldap-go/pull/192)). The `go` directive stays at 1.25.0, so consumers are not forced onto a newer language version.

---

## [v1.13.0] - 2026-07-23

### Added

- **Password-expiry reporting for Active Directory and OpenLDAP** ([#186](https://github.com/netresearch/simple-ldap-go/pull/186)). `PasswordExpiryFor(ctx, user)` returns a directory-independent answer to when a password expires, and `UsersWithExpiringPasswords(ctx, within)` returns the enabled users whose password expires inside a window, oldest deadline first. The result distinguishes four states — `expires` (with the moment), `never-expires`, `must-change`, `unknown` — rather than a bare timestamp, because they are not interchangeable: a caller that treats `unknown` as expiring would act on every account the directory happens to be quiet about.
  - Active Directory resolves from the constructed `msDS-UserPasswordExpiryTimeComputed`, which folds in the domain policy and any Password Settings Object server-side, so no privileged read of the Password Settings Container is needed. New `User` fields `PasswordExpiresAt`, `PwdChangedAt`, `PasswordPolicyDN` expose the underlying attributes.
  - OpenLDAP resolves from the ppolicy operational `pwdChangedTime` plus the governing policy's `pwdMaxAge`, taken from the entry's `pwdPolicySubentry` or the new `Config.PasswordPolicyDN`. `pwdMaxAge` is memoised per policy DN, so a directory scan costs one policy read per distinct policy rather than one per user.
  - OpenLDAP has no `userAccountControl`, so every OpenLDAP user reads as enabled; a caller that must exclude deactivated OpenLDAP accounts has to do so by its own criterion.

### Fixed

- `FindUserByDNContext` requested a shorter attribute list than the other user searches, so it silently returned a `User` with `pwdLastSet`, `accountExpires`, `lockoutTime` and `whenCreated` zeroed — the same type meaning different things depending on which finder produced it. It now uses the shared `userFields` like every other user search.

### CI

- The codecov unit flag is declared as `unittests` to match what `go-check.yml` uploads under ([#187](https://github.com/netresearch/simple-ldap-go/pull/187)); the previous `unit` name left real unit coverage attributed to an undeclared flag while a stale one carried forward.

---

## [v1.12.2] - 2026-07-23

### Fixed

- **Self-service password change now binds as the user on non-AD directories.** v1.12.1 stopped `ChangePasswordForSAMAccountName` writing `unicodePwd` to OpenLDAP, but it still issued the RFC 3062 Password Modify on the *pooled* connection — bound as the caller's service account. RFC 3062 authorises a self-service change from the bind identity, so a directory refuses to verify `oldPasswd` for a caller that cannot write the target entry; slapd answers `LDAP Result Code 53 "Unwilling To Perform": unwilling to verify old password`. Any deployment binding a read-only service account (the normal arrangement) therefore still could not change a password. The non-AD path now opens a dedicated connection bound as the user with their current password, which is the flow RFC 3062 describes and which makes the bind itself the proof of the old password. The administrative reset path is unchanged: it legitimately uses the service-account connection with no old password.
- A wrong current password now fails at the bind rather than at the modify, so the returned error names an authentication failure instead of a server-side refusal.

### Changed

- `createDirectConnection` delegates to a new internal `dialAndBind`, so a connection can be opened under a specific identity. The user-bound connection is deliberately unpooled — binding a pooled connection as an end user would leak that identity to the next caller that borrowed it.

### Added

- The integration harness now provisions a read-only service account (`ReadOnlyDN`/`ReadOnlyPassword`) with a directory-wide read grant. Tests asserting a write must not bind as `cn=admin`: the superuser can write every entry and so masks any defect that depends on the caller's privileges. The v1.12.1 self-service test did exactly that — it passed while real deployments failed. The rewritten test binds as the read-only account and fails against v1.12.1.

---

## [v1.12.1] - 2026-07-23

### Fixed

- **Password writes no longer assume Active Directory.** `ChangePasswordForSAMAccountName` and `ResetPasswordForSAMAccountName` (and their `*Context` variants) wrote the Microsoft-specific `unicodePwd` attribute unconditionally, with no branch on `Config.IsActiveDirectory`. OpenLDAP and other non-AD directories have no such attribute and rejected every write with `LDAP Result Code 17 "Undefined Attribute Type"`, so no password could be changed or reset on them at all — the failure was total, on the first attempt, with no configuration that avoided it. Both paths now branch: Active Directory keeps the `unicodePwd` write (DELETE+ADD for a self-service change, REPLACE for an administrative reset), and every other directory uses the RFC 3062 Password Modify extended operation, which also lets the server apply its configured hashing scheme instead of storing whatever the client sends. The AD-only UTF-16LE encoding is no longer applied on the non-AD path, where it would corrupt the password.
- `CreateUser` already gated AD-only attributes on `IsActiveDirectory` for exactly this failure mode; the password paths had never received the same treatment.

### Added

- Integration coverage for password writes against a real OpenLDAP container (`auth_openldap_integration_test.go`). It binds with the new password after each write rather than only asserting the call returned no error — the previous mock-only coverage could not distinguish "the server accepted the request" from "the password actually changed", which is why the `unicodePwd` defect went unnoticed.
- Warning log `password_write_over_cleartext_connection` when a non-AD password write goes over an unencrypted `ldap://` connection. The RFC 3062 request carries the new password in the clear, and since these writes previously always failed, this is the first release in which such a deployment can work at all. Active Directory is still refused outright (`ErrActiveDirectoryMustBeLDAPS`); non-AD only warns, because plain `ldap://` behind an already-encrypted transport is a legitimate setup and failing would break working deployments.

---

## [v1.12.0] - 2026-04-22

### Added

- **`(*LDAP).DisableUser(dn)` / `EnableUser(dn)` and their `*Context` variants.**
  Flip the `ACCOUNTDISABLE` bit (0x2) on AD `userAccountControl`, preserving every other flag via a read-modify-write. Idempotent — a second disable on an already-disabled account is a no-op, not an error.
- **`(*LDAP).DisableComputer(dn)` / `EnableComputer(dn)` and their `*Context` variants.** Same mechanism as user, same idempotency. Preserves `WORKSTATION_TRUST_ACCOUNT` and any other UAC flags on the entry.
- **`ACCOUNTDISABLE` exported constant** (`uint32 = 0x2`) for callers who want to compose their own UAC writes.
- **`User.AdminCount bool`** — mapped from the `adminCount` AD attribute; `true` when AD has flagged the user as privileged via `adminSDHolder` (members of Domain Admins / Enterprise Admins / Administrators / Account Operators / Backup Operators, etc.). `false` on OpenLDAP entries which never set this attribute. The field is sticky: AD does not clear it when a user leaves a protected group, so `AdminCount=true` means "is OR was privileged", not a perfect real-time check. Documented inline on the struct field.
- `adminCount` added to the internal `userFields` attribute list fetched by every user search.

### Notes

- Disable/Enable require Active Directory. OpenLDAP `inetOrgPerson` has no portable disable attribute; calls return a clear error ("userAccountControl attribute missing on … (not an Active Directory entry?)") instead of a silent no-op.
- Disable/Enable are NOT atomic across concurrent callers — the read-modify-write window is visible to parallel UAC writes on the same DN. The ACCOUNTDISABLE-bit case converges to whichever write commits last; callers needing strict ordering should serialise their admin operations.

---

## [v1.11.0] - 2026-04-22

### Added

Extend every entity struct with the attributes admin UIs typically surface, plus AD-specific audit timestamps. New fields default to zero values when the directory doesn't return them, so existing consumers are unaffected.

- **`User`** gets 11 new fields + three parser helpers ([#160](https://github.com/netresearch/simple-ldap-go/pull/160)):
  - Identity: `GivenName`, `Surname`, `DisplayName`, `Title`, `Department`, `Company`
  - Contact: `ManagerDN`, `TelephoneNumber`, `Mobile`, `Office`
  - Security posture: `AccountExpires` (0 unset / -1 never / Unix seconds), `PwdLastSet`, `MustChangePassword` (true when AD's `pwdLastSet` is 0), `LockoutTime`
  - Audit: `WhenCreated`, `WhenChanged`
  - Helpers: `parseAccountExpires`, `parseGeneralizedTime`, `parseFileTimeSeconds`
- **`Group`** gets `GroupType` (uint32 bitmask), `ManagedByDN`, `WhenCreated`, `WhenChanged`, plus classification helpers `IsSecurity()`, `IsDistribution()`, `Scope()` (`"builtin"` / `"global"` / `"domain-local"` / `"universal"` / `"app-basic"` / `"app-query"` / `""` when unknown) ([#161](https://github.com/netresearch/simple-ldap-go/pull/161)).
- **`Computer`** gets `ManagedByDN`, `WhenCreated`, `WhenChanged` ([#162](https://github.com/netresearch/simple-ldap-go/pull/162)).

### Changed

- Each entity now has a single `userFields` / `groupFields` / `computerFields` attribute list shared by every internal search call, and a `userFromEntry` / `groupFromEntry` / `computerFromEntry` mapping helper. Inline attribute lists and inline struct constructions are gone.

### Fixed

- `CreateUser` maps `sAMAccountName` → `uid` on non-AD directories so OpenLDAP-backed flows no longer fail ([#155](https://github.com/netresearch/simple-ldap-go/pull/155)).
- `CreateUser` honours `WithLogger` for init log lines and is safe to call against OpenLDAP.
- Bulk user operations close the worker pool before ranging over results, removing a race that could surface as a data race or hang ([#146](https://github.com/netresearch/simple-ldap-go/pull/146)).
- Integration test suite brought back to green and re-enabled on CI ([#151](https://github.com/netresearch/simple-ldap-go/pull/151)).

### Tests

- `users_from_entry_test.go`, `groups_from_entry_test.go`, `computers_from_entry_test.go` — focused coverage for the new mapping helpers (AD full-entry, OpenLDAP fallback, malformed UAC / groupType).
- `utils_extra_test.go` — covers `parseAccountExpires`, `parseFileTimeSeconds`, `parseGeneralizedTime`.
- Overall coverage raised from 58.6 % to 77.3 % ([#142](https://github.com/netresearch/simple-ldap-go/pull/142)).

### CI

- Sync with `netresearch/.github` templates/go-lib (#141, #143, #145, #150, #152, #158).
- Migrate reusable workflow references + absorb optimized-tests into `go-check` / `tests.yml` (#131).
- Dependabot ecosystem cleanup: drop npm, docker, devcontainers (#159).

---

## [v1.10.0] - 2026-04-16

### Fixed

- Pass `sAMAccountName` to `NewSecureCredentialSimple` in `ChangePasswordForSAMAccountNameContext` — was passing empty string, causing all password changes to fail ([#129](https://github.com/netresearch/simple-ldap-go/pull/129))
- Add `ValidateSAMAccountName` to all sAMAccountName entrypoints consistently (`CheckPassword`, `ChangePassword`, `ResetPassword`, `FindUser`, `FindComputer`) — prevents LDAP injection and catches malformed input early

### Changed

- Isolate testcontainers dependency from consumers ([#110](https://github.com/netresearch/simple-ldap-go/pull/110))

### Dependencies

- Update `go-ldap/ldap/v3` to v3.4.13 ([#107](https://github.com/netresearch/simple-ldap-go/pull/107))
- Update `golang.org/x/text` to v0.36.0 ([#127](https://github.com/netresearch/simple-ldap-go/pull/127))
- Update `testcontainers-go` to v0.42.0 ([#128](https://github.com/netresearch/simple-ldap-go/pull/128))
- Tidy `go.mod`, remove stale indirect dependencies

### CI

- Add `create-release.yml` workflow using org reusable `golib-create-release.yml`

---

## [v1.9.0] - 2026-03-06

### Fixed

- Guard against `time.NewTicker(0)` panic when `PerformanceConfig` has zero intervals
- Pass DN as identifier in `CheckPasswordForDNContext` instead of empty string
- `EnableOptimizations` now correctly enables cache/metrics via `cacheEnabled()` helper
- Return connections to pool instead of destroying them
- Prevent LDAP filter and attribute injection in `QueryBuilder`
- Fix error handling and unwrap chains in security module
- Resolve security issues in credentials and rate limiter

### Added

- Comprehensive unit tests achieving full statement coverage across all packages ([#95](https://github.com/netresearch/simple-ldap-go/pull/95))
- Integration tests with OpenLDAP testcontainers
- Codecov integration with unit/integration flags
- Full CI pipeline: unit tests, integration tests, CodeQL, gosec, govulncheck, trivy, gitleaks, license compliance, actionlint ([#88](https://github.com/netresearch/simple-ldap-go/pull/88))
- Added CONTRIBUTING.md with contribution guidelines
- Added CHANGELOG.md

---

## [v1.8.0] - 2025-12-28

### Added

- `LastLogon` field to User struct exposing the `lastLogonTimestamp` LDAP attribute
- Helper function to convert Windows FILETIME to Unix timestamp (shared with Computer struct)

---

## [v1.7.0] - 2025-12-28

### Added

- **Group struct enhancements**:
  - `Description` field for group description/notes
  - `MemberOf` field for parent group memberships (nested groups)
- **Computer struct enhancements**:
  - `Description` field for computer description/notes
  - `DNSHostName` field for fully qualified DNS hostname
  - `ServicePack` field for OS service pack information
  - `LastLogon` field (Unix timestamp from lastLogonTimestamp)
- `parseLastLogonTimestamp()` helper for converting AD FILETIME to Unix timestamp

---

## [v1.6.0] - 2025-10-06

### Added

- `ResetPasswordForSAMAccountName` for admin password reset operations ([#52](https://github.com/netresearch/simple-ldap-go/pull/52))

---

## [v1.5.5] - 2025-10-03

### Fixed

- Connection leaks in pool management
- Added self-healing pool functionality ([#51](https://github.com/netresearch/simple-ldap-go/pull/51))

---

## [v1.5.4] - 2025-10-02

### Fixed

- Complete pool connection lifecycle fix for authentication methods ([#50](https://github.com/netresearch/simple-ldap-go/pull/50))

---

## Earlier Releases

For releases prior to v1.5.4, see the [GitHub Releases](https://github.com/netresearch/simple-ldap-go/releases) page.
