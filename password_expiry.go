package ldap

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/go-ldap/ldap/v3"
)

// ErrPasswordPolicyNotFound is returned when the ppolicy entry a user (or the
// client configuration) points at cannot be read.
var ErrPasswordPolicyNotFound = errors.New("password policy not found")

// ErrPasswordPolicyNotReadable is matched by the error with which
// UsersWithExpiringPasswords reports users whose password policy, or the name
// of it in their entry, the bound account may not read (see
// UnresolvedExpiryError).
var ErrPasswordPolicyNotReadable = errors.New("password policy not readable with the bound account")

// PasswordExpiryStatus classifies what a directory reports about a password's
// remaining lifetime.
type PasswordExpiryStatus int

const (
	// PasswordExpiryUnknown means the directory did not supply enough
	// information to decide. On Active Directory this is unusual; on
	// OpenLDAP it is the normal answer when no password policy applies or
	// none could be resolved.
	PasswordExpiryUnknown PasswordExpiryStatus = iota

	// PasswordNeverExpires means expiry is disabled for this account —
	// the DONT_EXPIRE_PASSWORD flag on Active Directory, or a policy with
	// pwdMaxAge of 0 under ppolicy.
	PasswordNeverExpires

	// PasswordExpires means the password has a concrete expiry moment,
	// carried in PasswordExpiry.At. The moment may already be in the past.
	PasswordExpires

	// PasswordMustChange means the account must change its password at the
	// next sign-in regardless of any deadline. Active Directory encodes this
	// as pwdLastSet=0.
	PasswordMustChange
)

// String renders the status for logs and error messages.
func (s PasswordExpiryStatus) String() string {
	switch s {
	case PasswordNeverExpires:
		return "never-expires"
	case PasswordExpires:
		return "expires"
	case PasswordMustChange:
		return "must-change"
	case PasswordExpiryUnknown:
		return "unknown"
	default:
		return "invalid"
	}
}

// PasswordExpiryUnknownReason says why the status is PasswordExpiryUnknown.
type PasswordExpiryUnknownReason int

const (
	// PasswordExpiryReasonNone is the reason of every result that is not
	// PasswordExpiryUnknown.
	PasswordExpiryReasonNone PasswordExpiryUnknownReason = iota

	// PasswordExpiryNotReported: the user entry shows nothing about the
	// password's age, neither msDS-UserPasswordExpiryTimeComputed on Active
	// Directory nor pwdChangedTime on OpenLDAP. The attribute is not set, or
	// the bound account may not read it.
	PasswordExpiryNotReported

	// PasswordExpiryNoPolicy: the user entry provably holds no
	// pwdPolicySubentry and Config.PasswordPolicyDN is empty, so the policy
	// that decides is not known. Set Config.PasswordPolicyDN to the default
	// policy of the overlay (olcPPolicyDefault).
	PasswordExpiryNoPolicy

	// PasswordExpiryPolicyNotReadable: the bound account may not read the
	// policy entry, or its pwdMaxAge shows no value and is not provably
	// absent. Give the bound account read access to the policy entry with
	// pwdMaxAge.
	PasswordExpiryPolicyNotReadable

	// PasswordExpiryPolicySubentryNotReadable: the user entry shows no
	// pwdPolicySubentry and does not provably hold none, so another policy
	// than the default one may govern the user. Give the bound account read
	// access to pwdPolicySubentry on the user entries.
	PasswordExpiryPolicySubentryNotReadable
)

// String renders the reason for logs and error messages.
func (r PasswordExpiryUnknownReason) String() string {
	switch r {
	case PasswordExpiryReasonNone:
		return "none"
	case PasswordExpiryNotReported:
		return "not-reported"
	case PasswordExpiryNoPolicy:
		return "no-policy"
	case PasswordExpiryPolicyNotReadable:
		return "policy-not-readable"
	case PasswordExpiryPolicySubentryNotReadable:
		return "policy-subentry-not-readable"
	default:
		return "invalid"
	}
}

// PasswordExpiry describes when a user's password expires.
type PasswordExpiry struct {
	// Status classifies the result. Read it before using At.
	Status PasswordExpiryStatus

	// Reason says why when Status is PasswordExpiryUnknown; it is
	// PasswordExpiryReasonNone otherwise.
	Reason PasswordExpiryUnknownReason

	// At is the moment the password expires. It is only meaningful when
	// Status is PasswordExpires; it is the zero time otherwise.
	At time.Time
}

// Expired reports whether the deadline has already passed at the given time.
// A must-change account counts as expired: it cannot be used to sign in until
// the password is replaced.
func (e PasswordExpiry) Expired(now time.Time) bool {
	switch e.Status {
	case PasswordMustChange:
		return true
	case PasswordExpires:
		return !e.At.After(now)
	case PasswordExpiryUnknown, PasswordNeverExpires:
		return false
	default:
		return false
	}
}

// ExpiringUser pairs a user with their resolved password expiry.
type ExpiringUser struct {
	User   *User
	Expiry PasswordExpiry
}

// UnresolvedExpiryError is the error UsersWithExpiringPasswords returns next
// to its list when the bound account may not read the password policy of some
// users, or which policy governs them. It matches ErrPasswordPolicyNotReadable.
type UnresolvedExpiryError struct {
	// Users are the enabled users whose expiry is not known, each with
	// PasswordExpiryUnknown and the reason PasswordExpiryPolicyNotReadable or
	// PasswordExpiryPolicySubentryNotReadable.
	Users []ExpiringUser
}

// Error implements the error interface.
func (e *UnresolvedExpiryError) Error() string {
	return fmt.Sprintf("password expiry of %d user(s) is unknown: %v", len(e.Users), ErrPasswordPolicyNotReadable)
}

// Unwrap makes errors.Is match ErrPasswordPolicyNotReadable.
func (e *UnresolvedExpiryError) Unwrap() error { return ErrPasswordPolicyNotReadable }

// policyRecheckAfter is how long the client keeps an answer that a change of
// access rights or of the directory can overturn, such as an unreadable or a
// missing policy, so that asking for many users does not repeat the request.
const policyRecheckAfter = time.Minute

// policyCache memoises pwdMaxAge per policy DN so that scanning a directory
// costs one lookup per distinct policy rather than one per user. A policy that
// cannot be read or does not exist is remembered for policyRecheckAfter.
type policyCache struct {
	now    func() time.Time
	mu     sync.Mutex
	maxAge map[string]time.Duration
	failed map[string]policyFailure
	names  policyNames
}

// policyFailure is the error of a policy read, kept until the given time.
type policyFailure struct {
	err   error
	until time.Time
}

func newPolicyCache() *policyCache {
	return &policyCache{now: time.Now, maxAge: make(map[string]time.Duration), failed: make(map[string]policyFailure)}
}

// PasswordExpiryFor reports when the given user's password expires.
//
// Active Directory answers from the entry alone: the constructed attribute
// msDS-UserPasswordExpiryTimeComputed already folds in the domain policy and
// any Password Settings Object, so no privileged read of the Password
// Settings Container is required.
//
// OpenLDAP needs the ppolicy overlay: expiry is pwdChangedTime plus the
// pwdMaxAge of the governing policy. The policy is taken from the entry's
// pwdPolicySubentry, falling back to Config.PasswordPolicyDN when the entry
// provably holds none. Without either, the result is PasswordExpiryUnknown
// rather than a guess. A pwdPolicySubentry that is not visible and not
// provably absent gives the reason PasswordExpiryPolicySubentryNotReadable.
// That proof needs a request for a user without a visible pwdPolicySubentry;
// after a few users within a minute the client lists the answers for all
// users below Config.BaseDN with two paged searches instead.
//
// A pwdMaxAge of 0 and a provably absent one give PasswordNeverExpires.
// Absent is proven by a base search with the filter (!(pwdMaxAge=*)), which
// matches only when the bound account may search the attribute. A policy the
// bound account may not read gives PasswordExpiryUnknown with the reason
// PasswordExpiryPolicyNotReadable: a pwdMaxAge without a value that is not
// proven absent, insufficientAccessRights, a base search without an entry,
// and noSuchObject without a matched DN, which is OpenLDAP's answer for an
// entry it does not disclose. A noSuchObject that names a matched DN proves
// that the policy entry does not exist. For a policy named by the entry's
// pwdPolicySubentry that gives PasswordNeverExpires, since the overlay then
// applies no policy; for Config.PasswordPolicyDN it gives
// ErrPasswordPolicyNotFound.
//
// A pwdMaxAge that can be read is kept for the life of the client. An
// unreadable or missing policy and the answers about pwdPolicySubentry are
// kept for one minute, so access granted later is seen after that.
//
// The policy read ends when ctx ends, and the error then matches the standard
// context error and ErrContextDeadlineExceeded or ErrContextCancelled.
func (l *LDAP) PasswordExpiryFor(ctx context.Context, user *User) (PasswordExpiry, error) {
	if user == nil {
		return PasswordExpiry{}, fmt.Errorf("password expiry: %w", ErrUserNotFound)
	}

	if l.config.IsActiveDirectory {
		return activeDirectoryExpiry(user), nil
	}

	return l.ppolicyExpiry(ctx, user)
}

// activeDirectoryExpiry derives the result from attributes already on the
// entry.
func activeDirectoryExpiry(user *User) PasswordExpiry {
	if user.MustChangePassword {
		return PasswordExpiry{Status: PasswordMustChange}
	}

	switch user.PasswordExpiresAt {
	case 0:
		return PasswordExpiry{Status: PasswordExpiryUnknown, Reason: PasswordExpiryNotReported}
	case -1:
		return PasswordExpiry{Status: PasswordNeverExpires}
	default:
		return PasswordExpiry{
			Status: PasswordExpires,
			At:     time.Unix(user.PasswordExpiresAt, 0).UTC(),
		}
	}
}

// ppolicyExpiry resolves expiry from pwdChangedTime and the governing policy.
func (l *LDAP) ppolicyExpiry(ctx context.Context, user *User) (PasswordExpiry, error) {
	return l.expiryUnderPolicy(ctx, user, l.namesNoPolicy)
}

// expiryUnderPolicy is ppolicyExpiry with namesNoPolicy given by the caller,
// which is asked for a user without a visible pwdPolicySubentry.
func (l *LDAP) expiryUnderPolicy(ctx context.Context, user *User, namesNoPolicy func(context.Context, *User) (bool, error)) (PasswordExpiry, error) {
	if user.PwdChangedAt == 0 {
		// No ppolicy state on the entry: either the overlay is absent or the
		// password predates it. Reporting "unknown" is the honest answer —
		// treating it as expiring would mail every account in the directory.
		return PasswordExpiry{Status: PasswordExpiryUnknown, Reason: PasswordExpiryNotReported}, nil
	}

	policyDN := user.PasswordPolicyDN
	if policyDN == "" {
		absent, err := namesNoPolicy(ctx, user)
		if err != nil {
			return PasswordExpiry{}, fmt.Errorf("password policy of %q: %w", user.DN(), err)
		}
		if !absent {
			return PasswordExpiry{Status: PasswordExpiryUnknown, Reason: PasswordExpiryPolicySubentryNotReadable}, nil
		}
		policyDN = l.config.PasswordPolicyDN
	}
	if policyDN == "" {
		return PasswordExpiry{Status: PasswordExpiryUnknown, Reason: PasswordExpiryNoPolicy}, nil
	}

	maxAge, err := l.passwordMaxAge(ctx, policyDN)
	if errors.Is(err, ErrPasswordPolicyNotReadable) {
		return PasswordExpiry{Status: PasswordExpiryUnknown, Reason: PasswordExpiryPolicyNotReadable}, nil
	}
	if user.PasswordPolicyDN != "" && errors.Is(err, ErrPasswordPolicyNotFound) {
		// The overlay then applies no policy, not its default one.
		return PasswordExpiry{Status: PasswordNeverExpires}, nil
	}
	if err != nil {
		return PasswordExpiry{}, err
	}
	if maxAge <= 0 {
		// pwdMaxAge absent or 0 means passwords under this policy do not age out.
		return PasswordExpiry{Status: PasswordNeverExpires}, nil
	}

	return PasswordExpiry{
		Status: PasswordExpires,
		At:     time.Unix(user.PwdChangedAt, 0).UTC().Add(maxAge),
	}, nil
}

// passwordMaxAge reads pwdMaxAge from a ppolicy entry, caching the result. It
// returns 0 for a policy that provably holds none, and an error matching
// ErrPasswordPolicyNotReadable for one the bound account may not read or
// ErrPasswordPolicyNotFound for one that does not exist; these two errors are
// cached for policyRecheckAfter.
func (l *LDAP) passwordMaxAge(ctx context.Context, policyDN string) (time.Duration, error) {
	if cached, ok := l.policies.get(policyDN); ok {
		return cached, nil
	}
	if err := l.policies.failure(policyDN); err != nil {
		return 0, err
	}

	var maxAge time.Duration
	err := l.withExpirySearch(ctx, func(_ *ldap.Conn, search searchFunc) (err error) {
		maxAge, err = readPwdMaxAge(search, l.config.Server, policyDN)

		return err
	})
	if err != nil {
		err = fmt.Errorf("read password policy %q: %w", policyDN, err)
		if errors.Is(err, ErrPasswordPolicyNotReadable) || errors.Is(err, ErrPasswordPolicyNotFound) {
			l.policies.putFailure(policyDN, err)
		}

		return 0, err
	}
	l.policies.put(policyDN, maxAge)

	return maxAge, nil
}

// withExpirySearch runs read with a connection and a search on it that ends
// when ctx ends, and gives the connection back. The error of an ended context
// matches both the standard error and the library's own.
func (l *LDAP) withExpirySearch(ctx context.Context, read func(conn *ldap.Conn, search searchFunc) error) error {
	conn, err := l.GetConnectionContext(ctx)
	if err != nil {
		return matchBothContextErrors(err)
	}
	defer func() {
		if ctx.Err() != nil {
			// A search the server has not answered may still be on the
			// wire, and Put's health check would wait up to five seconds on
			// the same server; a closed connection fails that check and is
			// dropped (see unlockPpolicy).
			_ = conn.Close()
		}
		l.logConnectionReleaseError("PasswordExpiryFor", l.ReleaseConnection(conn))
	}()

	return matchBothContextErrors(read(conn, boundedSearch(ctx, conn)))
}

// matchBothContextErrors makes the error of an ended context match the
// standard error and the library's own. The bounded search returns the first,
// and WrapLDAPError keeps only the second.
func matchBothContextErrors(err error) error {
	for _, names := range [][2]error{
		{context.DeadlineExceeded, ErrContextDeadlineExceeded},
		{context.Canceled, ErrContextCancelled},
	} {
		switch standard, own := errors.Is(err, names[0]), errors.Is(err, names[1]); {
		case standard && !own:
			return fmt.Errorf("%w: %w", names[1], err)
		case own && !standard:
			return fmt.Errorf("%w: %w", err, names[0])
		}
	}

	return err
}

// readPwdMaxAge reads pwdMaxAge of the policy entry with search. Its error
// matches ErrPasswordPolicyNotFound when the entry does not exist, and
// ErrPasswordPolicyNotReadable when the bound account may not read the entry
// or cannot tell whether it holds pwdMaxAge.
func readPwdMaxAge(search searchFunc, server, policyDN string) (time.Duration, error) {
	req := ldap.NewSearchRequest(
		policyDN,
		ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 0, false,
		anyObject,
		[]string{"pwdMaxAge"},
		nil,
	)

	res, err := search(req)
	if err != nil {
		return 0, maxAgeReadError(err)
	}
	if len(res.Entries) == 0 {
		// The entry exists, but the bound account has search and no read
		// access to it.
		return 0, ErrPasswordPolicyNotReadable
	}

	if raw := res.Entries[0].GetEqualFoldAttributeValue("pwdMaxAge"); raw != "" {
		return parsePwdMaxAge(raw), nil
	}

	probe := &attributeProbe{search: search, server: server}
	absent, err := probe.matchesAbsent(policyDN, "pwdMaxAge")
	if err != nil {
		return 0, err
	}
	if !absent {
		return 0, ErrPasswordPolicyNotReadable
	}

	return 0, nil
}

// maxAgeReadError classifies a failed read of the policy entry: a
// noSuchObject with a matched DN proves that the entry does not exist, while
// one without a matched DN and insufficientAccessRights mean that the bound
// account may not read it. Any other error is returned as it is.
func maxAgeReadError(err error) error {
	var ldapErr *ldap.Error
	if !errors.As(err, &ldapErr) {
		return err
	}
	switch {
	case ldapErr.ResultCode == ldap.LDAPResultNoSuchObject && ldapErr.MatchedDN != "":
		return ErrPasswordPolicyNotFound
	case ldapErr.ResultCode == ldap.LDAPResultNoSuchObject, ldapErr.ResultCode == ldap.LDAPResultInsufficientAccessRights:
		return ErrPasswordPolicyNotReadable
	}

	return err
}

// parsePwdMaxAge converts the ppolicy pwdMaxAge attribute, expressed in
// seconds, into a duration. An absent, malformed or zero value yields 0,
// which callers read as "passwords do not expire". So does a value outside the
// 32-bit range of a C int: slapd stores it, but its ppolicy overlay then
// applies no policy to the account.
func parsePwdMaxAge(value string) time.Duration {
	if value == "" {
		return 0
	}

	seconds, err := strconv.ParseInt(value, 10, 32)
	if err != nil || seconds <= 0 {
		return 0
	}

	return time.Duration(seconds) * time.Second
}

// get is nil-safe: a client assembled directly (as several tests do) has no
// cache, and a lookup should simply miss rather than panic.
func (c *policyCache) get(dn string) (time.Duration, bool) {
	if c == nil {
		return 0, false
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	d, ok := c.maxAge[dn]

	return d, ok
}

func (c *policyCache) put(dn string, d time.Duration) {
	if c == nil {
		return
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	c.maxAge[dn] = d
}

// failure returns the remembered error of the policy dn, or nil.
func (c *policyCache) failure(dn string) error {
	if c == nil {
		return nil
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	f, ok := c.failed[dn]
	if !ok || !c.now().Before(f.until) {
		return nil
	}

	return f.err
}

func (c *policyCache) putFailure(dn string, err error) {
	if c == nil {
		return
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	c.failed[dn] = policyFailure{err: err, until: c.now().Add(policyRecheckAfter)}
}

// UsersWithExpiringPasswords returns the enabled users whose password expires
// within the given window, oldest deadline first.
//
// Accounts that cannot receive a warning, or for which one would be wrong, are
// left out: disabled accounts, passwords that never expire, and entries the
// directory reports nothing about. Accounts that must change at next sign-in
// are included with status PasswordMustChange, since they are the ones already
// locked out.
//
// The disabled filter relies on User.Enabled, which is derived from
// userAccountControl. OpenLDAP has no such attribute, so every OpenLDAP user
// reads as enabled: a caller that must exclude deactivated OpenLDAP accounts
// has to do so by its own criterion (an ou, a group, a ppolicy lock) before
// notifying.
//
// Already-expired accounts are included: a caller warning about expiry
// generally also wants to know who is past the deadline. Filter on
// Expiry.Expired if that is not wanted.
//
// Enabled users whose password policy, or whose pwdPolicySubentry, the bound
// account may not read are not in the list, since a warning for them could be wrong. They are reported
// instead: the error is then an *UnresolvedExpiryError that names them and
// matches ErrPasswordPolicyNotReadable, and the returned list is complete for
// all other users. The list is nil with every other error.
func (l *LDAP) UsersWithExpiringPasswords(ctx context.Context, within time.Duration) ([]ExpiringUser, error) {
	users, err := l.FindUsersContext(ctx)
	if err != nil {
		return nil, matchBothContextErrors(err)
	}

	deadline := time.Now().UTC().Add(within)

	// One search answers for all users which of them name no policy.
	var unnamed map[string]bool
	namesNoPolicy := func(ctx context.Context, u *User) (_ bool, err error) {
		if unnamed == nil {
			if unnamed, err = l.unnamedUsers(ctx); err != nil {
				return false, err
			}
		}

		return unnamed[normalizeDNKey(u.DN())], nil
	}

	return collectExpiring(users, deadline, func(u *User) (PasswordExpiry, error) {
		if l.config.IsActiveDirectory {
			return activeDirectoryExpiry(u), nil
		}

		return l.expiryUnderPolicy(ctx, u, namesNoPolicy)
	})
}

// collectExpiring is the loop half of UsersWithExpiringPasswords, split from
// the enumeration so the disabled-skip and error-propagation paths are
// testable with a fake resolver instead of a faulting directory. resolve is
// called only for enabled users, in order. Users whose policy cannot be read
// are returned in an *UnresolvedExpiryError next to the list.
func collectExpiring(
	users []User,
	deadline time.Time,
	resolve func(*User) (PasswordExpiry, error),
) ([]ExpiringUser, error) {
	expiring := make([]ExpiringUser, 0, len(users))
	var unresolved []ExpiringUser

	for i := range users {
		user := &users[i]
		if !user.Enabled {
			continue
		}

		expiry, err := resolve(user)
		if err != nil {
			return nil, err
		}
		if expiry.Reason == PasswordExpiryPolicyNotReadable || expiry.Reason == PasswordExpiryPolicySubentryNotReadable {
			unresolved = append(unresolved, ExpiringUser{User: user, Expiry: expiry})
			continue
		}

		if entry, ok := classifyExpiring(user, expiry, deadline); ok {
			expiring = append(expiring, entry)
		}
	}

	sortExpiringUsers(expiring)

	if len(unresolved) > 0 {
		return expiring, &UnresolvedExpiryError{Users: unresolved}
	}

	return expiring, nil
}

// classifyExpiring decides whether a resolved expiry belongs in the
// within-window result, and returns the entry to add when it does. It is the
// pure half of UsersWithExpiringPasswords, split out so every inclusion rule
// is testable without a directory.
//
// A must-change account is always included: it is already blocked, so the
// deadline is irrelevant. An expiring account is included only when its
// deadline falls on or before the window's edge. Unknown and never-expires are
// never included — acting on them is what would mail an entire directory.
func classifyExpiring(user *User, expiry PasswordExpiry, deadline time.Time) (ExpiringUser, bool) {
	switch expiry.Status {
	case PasswordMustChange:
		return ExpiringUser{User: user, Expiry: expiry}, true
	case PasswordExpires:
		if !expiry.At.After(deadline) {
			return ExpiringUser{User: user, Expiry: expiry}, true
		}

		return ExpiringUser{}, false
	case PasswordExpiryUnknown, PasswordNeverExpires:
		return ExpiringUser{}, false
	default:
		return ExpiringUser{}, false
	}
}

// sortExpiringUsers orders by deadline, must-change first since those accounts
// are already blocked.
func sortExpiringUsers(users []ExpiringUser) {
	slices.SortFunc(users, func(a, b ExpiringUser) int {
		if a.Expiry.Status != b.Expiry.Status {
			if a.Expiry.Status == PasswordMustChange {
				return -1
			}
			if b.Expiry.Status == PasswordMustChange {
				return 1
			}
		}

		return a.Expiry.At.Compare(b.Expiry.At)
	})
}
