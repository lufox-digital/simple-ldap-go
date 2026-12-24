package ldap

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
)

// AccountLockStatus says whether the directory currently refuses an account's
// sign-in because of failed sign-in attempts or an administrator's lock.
type AccountLockStatus int

const (
	// AccountLockUnknown means the library could not decide. Reason says
	// why.
	AccountLockUnknown AccountLockStatus = iota

	// AccountNotLocked means the directory holds no lock that is in effect.
	AccountNotLocked

	// AccountLocked means the directory refuses the account's sign-in until
	// the lock ends or an administrator unlocks it. Kind says which lock.
	AccountLocked
)

// String renders the status for logs and error messages.
func (s AccountLockStatus) String() string {
	switch s {
	case AccountLockUnknown:
		return "unknown"
	case AccountNotLocked:
		return "not-locked"
	case AccountLocked:
		return "locked"
	default:
		return "invalid"
	}
}

// AccountLockKind names the lock that makes an account AccountLocked.
type AccountLockKind int

const (
	// AccountLockKindNone is the kind of every state that is not
	// AccountLocked.
	AccountLockKindNone AccountLockKind = iota

	// AccountLockTemporary is the temporary lockout of the OpenLDAP
	// password policy's pwdMinDelay (pwdAccountTmpLockoutEnd). It ends by
	// itself at Until; no client can lift it, and UnlockUser leaves it.
	AccountLockTemporary

	// AccountLockDuration is a pwdAccountLockedTime that the policy's
	// pwdLockoutDuration ends by itself at Until. UnlockUser lifts it.
	AccountLockDuration

	// AccountLockUntilUnlocked is a pwdAccountLockedTime under a policy
	// whose pwdLockoutDuration is 0: it lasts until it is removed.
	// UnlockUser lifts it.
	AccountLockUntilUnlocked

	// AccountLockAdministrative is a pwdAccountLockedTime the overlay reads
	// as time 0, such as 000001010000Z: a lock an administrator set on
	// purpose, which never ends. UnlockUser refuses it with
	// ErrAccountAdministrativelyLocked;
	// UnlockUserIncludingAdministrativeLock lifts it.
	AccountLockAdministrative

	// AccountLockActiveDirectory is the lockout of Active Directory
	// (UF_LOCKOUT). It ends after the domain's lockout duration, which the
	// library does not read, so Until is the zero time. UnlockUser lifts
	// it.
	AccountLockActiveDirectory
)

// String renders the kind for logs and error messages.
func (k AccountLockKind) String() string {
	switch k {
	case AccountLockKindNone:
		return "none"
	case AccountLockTemporary:
		return "temporary"
	case AccountLockDuration:
		return "duration"
	case AccountLockUntilUnlocked:
		return "until-unlocked"
	case AccountLockAdministrative:
		return "administrative"
	case AccountLockActiveDirectory:
		return "active-directory"
	default:
		return "invalid"
	}
}

// AccountLockUnknownReason says why the state is AccountLockUnknown.
type AccountLockUnknownReason int

const (
	// AccountLockReasonNone is the reason of every state that is not
	// AccountLockUnknown.
	AccountLockReasonNone AccountLockUnknownReason = iota

	// AccountLockEntryNotReadable: the bound account may not read the entry:
	// its base search returns no entry, or the server answers
	// insufficientAccessRights, as OpenLDAP does for an account with
	// disclose but no read access, or it answers noSuchObject without a
	// matched DN, as OpenLDAP does for an entry it does not disclose. The
	// last answer does not prove that the entry exists: OpenLDAP gives it
	// too for a missing entry when it discloses no ancestor of it.
	AccountLockEntryNotReadable

	// AccountLockAttributeNotReadable: an attribute that decides the lock
	// shows no value, and the bound account may not search it, so it may
	// hold one. On OpenLDAP these are pwdAccountLockedTime,
	// pwdAccountTmpLockoutEnd and pwdPolicySubentry; on Active Directory
	// msDS-User-Account-Control-Computed.
	AccountLockAttributeNotReadable

	// AccountLockAttributeNotDefined: the subschema does not define
	// pwdAccountLockedTime, so the directory has no lockout this library
	// knows (no ppolicy overlay).
	AccountLockAttributeNotDefined

	// AccountLockSchemaNotReadable: the root DSE names no subschema, or the
	// server refused the read of the root DSE or the subschema with
	// noSuchObject or insufficientAccessRights, or the subschema shows no
	// attribute types. Without it the library cannot prove that an
	// attribute it does not see is absent.
	AccountLockSchemaNotReadable

	// AccountLockNoPolicy: the entry names no pwdPolicySubentry and
	// Config.PasswordPolicyDN is empty, so the policy that decides is not
	// known.
	AccountLockNoPolicy

	// AccountLockPolicyNotReadable: the policy entry may not be read with
	// the bound account. OpenLDAP answers an entry the bound account has no
	// disclose access to with noSuchObject without a matched DN. It also
	// covers insufficientAccessRights, a policy entry without a visible
	// pwdAttribute, and a pwdLockout or pwdLockoutDuration that is not
	// visible and not provably absent.
	AccountLockPolicyNotReadable

	// AccountLockValueNotReadable: a value that decides the lock cannot be
	// read: a pwdAccountLockedTime that is no GeneralizedTime, a
	// pwdLockoutDuration that is no integer, or a
	// msDS-User-Account-Control-Computed that is no integer.
	AccountLockValueNotReadable
)

// String renders the reason for logs and error messages.
func (r AccountLockUnknownReason) String() string {
	switch r {
	case AccountLockReasonNone:
		return "none"
	case AccountLockEntryNotReadable:
		return "entry-not-readable"
	case AccountLockAttributeNotReadable:
		return "attribute-not-readable"
	case AccountLockAttributeNotDefined:
		return "attribute-not-defined"
	case AccountLockSchemaNotReadable:
		return "schema-not-readable"
	case AccountLockNoPolicy:
		return "no-policy"
	case AccountLockPolicyNotReadable:
		return "policy-not-readable"
	case AccountLockValueNotReadable:
		return "value-not-readable"
	default:
		return "invalid"
	}
}

// AccountLockState is the lockout state of one account.
type AccountLockState struct {
	// Status classifies the result. Read it before the other fields.
	Status AccountLockStatus

	// Kind names the lock when Status is AccountLocked, and is
	// AccountLockKindNone otherwise. When several locks are in effect it
	// names the strongest the bound account can read, in this order:
	// administrative, until unlocked, duration, temporary.
	Kind AccountLockKind

	// Reason says why when Status is AccountLockUnknown, and is
	// AccountLockReasonNone otherwise.
	Reason AccountLockUnknownReason

	// LockedAt is when the directory locked the account. On OpenLDAP it is
	// the time in pwdAccountLockedTime whenever that holds a time other
	// than time 0, whatever Status is: also for a lock that has ended, has
	// not yet begun, or that a policy without pwdLockout ignores. It is the
	// zero time when no such time is recorded, for an administrative lock,
	// and on Active Directory when the account is not locked.
	LockedAt time.Time

	// Until is when the lock ends by itself. On OpenLDAP it is LockedAt
	// plus pwdLockoutDuration when the policy locks and that is not 0, also
	// for a lock that has ended or not yet begun; for AccountLockTemporary
	// it is pwdAccountTmpLockoutEnd, and when that extends an
	// AccountLockDuration it is the later of the two. It is the zero time
	// for a lock that lasts until it is removed, when the library cannot
	// tell (always on Active Directory, and for a pwdAccountTmpLockoutEnd
	// that is no time), and when no lock is recorded. For
	// AccountLockDuration it is a lower bound when pwdAccountTmpLockoutEnd
	// cannot be read, since a temporary lockout may outlast it.
	Until time.Time

	// TemporaryUntil is pwdAccountTmpLockoutEnd while that temporary lockout
	// is in effect, also when Kind names a stronger lock beside it: removing
	// that lock with UnlockUser leaves the account locked until then. It is
	// the zero time otherwise, and for a pwdAccountTmpLockoutEnd that is no
	// time, which locks without a known end; slapd refuses such a value on
	// write (invalidAttributeSyntax, also as rootdn with the Relax control),
	// so it cannot occur on slapd.
	TemporaryUntil time.Time

	// AdministrativeLockRecorded is set when pwdAccountLockedTime holds a
	// value the overlay reads as time 0 (see UnlockUser), whatever Status
	// is: also when the policy cannot be read or does not enforce lockout.
	AdministrativeLockRecorded bool

	// LockoutNotEnforced is set with AccountNotLocked when a lock attribute
	// holds a value that the overlay ignores: the governing policy does not
	// have pwdLockout TRUE, or the overlay applies no policy, because the
	// entry's pwdPolicySubentry names a policy entry that does not exist or
	// an integer attribute of the policy holds a value outside the range of
	// a C int.
	// When neither lock attribute holds a value the policy is not read and
	// this stays false.
	LockoutNotEnforced bool
}

// Active Directory: msDS-User-Account-Control-Computed is a constructed
// attribute that carries the lockout bit with the domain's lockout duration
// already applied; lockoutTime alone stays set after the lock has ended.
const (
	adComputedAccountControl = "msDS-User-Account-Control-Computed"
	adLockoutFlag            = 0x10 // UF_LOCKOUT
)

// ppolicyIntegers are the attributes of a policy that ppolicy_get reads into a
// C int. When one of them holds a value outside that range, which slapd
// stores, the overlay applies no policy at all.
var ppolicyIntegers = []string{
	"pwdMinAge", "pwdMaxAge", "pwdMaxIdle", "pwdInHistory", "pwdCheckQuality",
	"pwdMinLength", "pwdMaxLength", "pwdMaxFailure", "pwdMaxRecordedFailure",
	"pwdGraceExpiry", "pwdGraceAuthNLimit", "pwdExpireWarning",
	"pwdFailureCountInterval", "pwdLockoutDuration", "pwdMinDelay", "pwdMaxDelay",
}

// OpenLDAP ppolicy attributes read for the lock state.
const (
	ppolicyTmpLockoutEnd = "pwdAccountTmpLockoutEnd"
	ppolicySubentry      = "pwdPolicySubentry"
)

// AccountLockStateFor reports whether the account dn is locked, which lock
// it is, and, when the library cannot decide, why. It reads the directory on
// every call and never answers from the cache.
//
// On Active Directory the answer is the UF_LOCKOUT bit of the constructed
// attribute msDS-User-Account-Control-Computed, which applies the domain's
// lockout duration; the kind is AccountLockActiveDirectory and Until is
// always the zero time.
//
// On OpenLDAP the answer follows account_locked of the ppolicy overlay in
// OpenLDAP 2.6.15: pwdAccountLockedTime with the pwdLockout and
// pwdLockoutDuration of the governing policy, and the temporary lockout in
// pwdAccountTmpLockoutEnd. The policy is taken from the entry's
// pwdPolicySubentry, falling back to Config.PasswordPolicyDN. A policy
// without pwdLockout TRUE ignores both attributes. pwdStartTime, pwdEndTime
// and pwdMaxIdle also refuse a sign-in, but are no lockout and are not
// evaluated.
//
// A lock in effect is reported as AccountLocked as soon as the attribute
// that holds it and the policy are read, even when another lock attribute
// cannot be read. AccountNotLocked needs every lock attribute without a
// value to be provably absent: a base search with the filter
// (!(attribute=*)) matches, which needs a bound account that may search it.
// An empty pwdAccountLockedTime counts as absent only when, in addition, the
// subschema defines it; pwdAccountTmpLockoutEnd also counts as absent when
// the subschema can be read and does not define it, as on OpenLDAP 2.4. Only
// an absent pwdPolicySubentry falls back to Config.PasswordPolicyDN; an
// absent pwdLockout means FALSE and an absent pwdLockoutDuration 0. A
// pwdAccountTmpLockoutEnd that is no GeneralizedTime locks, as in the
// overlay; slapd refuses to store such a value. A pwdAccountLockedTime the overlay reads as time 0 is
// AccountLockAdministrative (see UnlockUser), and LockedAt is the time the
// overlay reads, which differs from the calendar before 1970 and after
// February 2100. Lock windows are compared with the client's clock, while
// slapd uses its own: near a lock's start or end the result depends on the
// two clocks agreeing. The time is taken after the last read.
//
// Every case the library cannot decide gives AccountLockUnknown with a
// Reason, not an error: an entry or attribute the bound account may not
// read, a subschema the server refuses, a policy that cannot be resolved or
// read, and a value that cannot be read. OpenLDAP answers an entry the bound
// account has no disclose access to with noSuchObject and no matched DN,
// which gives AccountLockEntryNotReadable for the entry of dn and
// AccountLockPolicyNotReadable for the policy; a noSuchObject that names a
// matched DN proves that the entry does not exist (see below). A failed read
// of the root DSE, the subschema or the policy with any other result (a busy
// server, a lost connection) is returned, as is the error of a context that
// ends during a read. A dn that does not exist gives an error that matches
// ErrUserNotFound (on Active Directory every noSuchObject for dn does), and
// an empty or malformed dn (as ValidateDN judges it) gives ErrInvalidDN
// before any request. A pwdPolicySubentry that names a
// policy entry that does not exist is no error: the overlay then applies no
// policy and accepts the bind, so the state is AccountNotLocked with
// LockoutNotEnforced. The same holds for a policy with an integer attribute
// outside the range of a C int, as far as the bound account can read it: such
// an attribute that is hidden is not detected. Only a missing
// Config.PasswordPolicyDN gives ErrPasswordPolicyNotFound.
func (l *LDAP) AccountLockStateFor(ctx context.Context, dn string) (AccountLockState, error) {
	if _, err := ValidateDN(dn); err != nil {
		return AccountLockState{}, fmt.Errorf("%w: %w", ErrInvalidDN, err)
	}

	c, err := l.GetConnectionContext(ctx)
	if err != nil {
		return AccountLockState{}, connectionError("lock state", "user", err)
	}
	defer func() {
		if ctx.Err() != nil {
			// A search the server has not answered may still be on the
			// wire, and Put's health check would wait up to five seconds on
			// the same server; a closed connection fails that check and is
			// dropped (see unlockPpolicy).
			_ = closeBounded(c)
		}
		l.logConnectionReleaseError("AccountLockStateFor", l.ReleaseConnection(c))
	}()
	search := boundedSearch(ctx, c)

	if l.config.IsActiveDirectory {
		entry, err := l.readLockEntry(search, dn, anyObject, adComputedAccountControl, "lockoutTime")
		if err != nil {
			return AccountLockState{}, err
		}
		return activeDirectoryLockState(entry), nil
	}

	return l.ppolicyAccountLockState(search, dn)
}

// unknownLock is the state AccountLockUnknown with reason.
func unknownLock(reason AccountLockUnknownReason) AccountLockState {
	return AccountLockState{Status: AccountLockUnknown, Reason: reason}
}

// lockAttribute is a lock attribute of the entry: its value, or, when it
// shows none, whether that is proven and why not.
type lockAttribute struct {
	value  string
	reason AccountLockUnknownReason // AccountLockReasonNone: value set or provably absent
}

// ppolicyAccountLockState is the OpenLDAP branch of AccountLockStateFor. It
// decides with the time after the last read, so that a lock that ends while
// the server answers is not reported as in effect.
func (l *LDAP) ppolicyAccountLockState(search searchFunc, dn string) (AccountLockState, error) {
	entry, err := l.readLockEntry(search, dn, anyObject, ppolicyLockedTime, ppolicyTmpLockoutEnd, ppolicySubentry)
	if err != nil {
		return AccountLockState{}, err
	}
	if entry == nil {
		return unknownLock(AccountLockEntryNotReadable), nil
	}

	probe := &attributeProbe{search: search, server: l.config.Server}
	locked, err := lockedTimeAttribute(probe, dn, entry)
	if err != nil {
		return AccountLockState{}, err
	}
	tmp, err := tmpLockoutAttribute(probe, dn, entry)
	if err != nil {
		return AccountLockState{}, err
	}
	if locked.value == "" && tmp.value == "" {
		return noLockRecorded(locked, tmp), nil
	}

	policy, reason, err := l.governingLockoutPolicy(search, probe, dn, entry)
	if err != nil {
		return AccountLockState{}, err
	}
	if policy == nil {
		return unknownPolicyLock(reason, locked), nil
	}
	return ppolicyLockState(locked, tmp, policy, time.Now()), nil
}

// noLockRecorded is the state when neither lock attribute shows a value: the
// first reason one of them is not provably absent, or AccountNotLocked.
func noLockRecorded(locked, tmp lockAttribute) AccountLockState {
	for _, a := range []lockAttribute{locked, tmp} {
		if a.reason != AccountLockReasonNone {
			return unknownLock(a.reason)
		}
	}
	return AccountLockState{Status: AccountNotLocked}
}

// unknownPolicyLock is the state when the policy cannot be resolved or read:
// AccountLockUnknown with reason, and what pwdAccountLockedTime records.
func unknownPolicyLock(reason AccountLockUnknownReason, locked lockAttribute) AccountLockState {
	state := unknownLock(reason)
	if at, permanent, ok := parsePpolicyTime(locked.value); ok {
		state.AdministrativeLockRecorded = permanent
		if !permanent {
			state.LockedAt = at
		}
	}
	return state
}

// lockedTimeAttribute reads pwdAccountLockedTime from entry. An empty value
// is absent when the probe matches and the subschema defines the attribute.
// When the probe does not match, a readable subschema that does not define
// the attribute names the reason AccountLockAttributeNotDefined: OpenLDAP
// evaluates a filter on an undefined attribute as Undefined, so the probe
// does not match on a server without the ppolicy schema.
func lockedTimeAttribute(probe *attributeProbe, dn string, entry *ldap.Entry) (lockAttribute, error) {
	if value := entry.GetEqualFoldAttributeValue(ppolicyLockedTime); value != "" {
		return lockAttribute{value: value}, nil
	}
	absent, reason, err := probe.absentAndDefined(dn, ppolicyLockedTime)
	if err != nil || absent {
		return lockAttribute{}, err
	}
	if reason == AccountLockAttributeNotReadable {
		defined, readable, err := probe.lookupType(ppolicyLockedTime)
		if err != nil {
			return lockAttribute{}, err
		}
		if readable && !defined {
			reason = AccountLockAttributeNotDefined
		}
	}
	return lockAttribute{reason: reason}, nil
}

// tmpLockoutAttribute reads pwdAccountTmpLockoutEnd from entry. An empty
// value is absent when the probe matches, or when the subschema can be read
// and does not define the attribute: OpenLDAP 2.4 has no temporary lockout,
// and an attribute the server does not define holds nothing.
func tmpLockoutAttribute(probe *attributeProbe, dn string, entry *ldap.Entry) (lockAttribute, error) {
	if value := entry.GetEqualFoldAttributeValue(ppolicyTmpLockoutEnd); value != "" {
		return lockAttribute{value: value}, nil
	}
	matched, err := probe.matchesAbsent(dn, ppolicyTmpLockoutEnd)
	if err != nil || matched {
		return lockAttribute{}, err
	}
	defined, readable, err := probe.lookupType(ppolicyTmpLockoutEnd)
	switch {
	case err != nil:
		return lockAttribute{}, err
	case !readable:
		return lockAttribute{reason: AccountLockSchemaNotReadable}, nil
	case defined:
		return lockAttribute{reason: AccountLockAttributeNotReadable}, nil
	}
	return lockAttribute{}, nil
}

// governingLockoutPolicy reads the policy of the entry's pwdPolicySubentry,
// or of Config.PasswordPolicyDN when the probe proves the entry names none.
// It returns a nil policy with the reason when the policy cannot be resolved
// or read. A pwdPolicySubentry naming an entry that does not exist gives a
// policy without lockout: ppolicy_get then applies no policy, not the
// default one, and the overlay accepts the bind.
func (l *LDAP) governingLockoutPolicy(search searchFunc, probe *attributeProbe, dn string, entry *ldap.Entry) (*lockoutPolicy, AccountLockUnknownReason, error) {
	if policyDN := entry.GetEqualFoldAttributeValue(ppolicySubentry); policyDN != "" {
		policy, reason, err := readLockoutPolicy(search, probe, policyDN)
		if errors.Is(err, ErrPasswordPolicyNotFound) {
			return &lockoutPolicy{}, AccountLockReasonNone, nil
		}
		return policy, reason, err
	}
	absent, err := probe.matchesAbsent(dn, ppolicySubentry)
	if err != nil {
		return nil, AccountLockReasonNone, err
	}
	if !absent {
		return nil, AccountLockAttributeNotReadable, nil
	}
	if l.config.PasswordPolicyDN == "" {
		return nil, AccountLockNoPolicy, nil
	}
	return readLockoutPolicy(search, probe, l.config.PasswordPolicyDN)
}

// readLockEntry reads the entry dn with a base search. It returns nil when
// the bound account may not read it: the entry does not match filter, or the
// server answers insufficientAccessRights (an OpenLDAP account with disclose
// but no read access) or, other than on Active Directory, noSuchObject
// without a matched DN (no disclose access). It returns an error matching
// ErrUserNotFound when dn does not exist.
func (l *LDAP) readLockEntry(search searchFunc, dn, filter string, attributes ...string) (*ldap.Entry, error) {
	res, err := search(ldap.NewSearchRequest(
		dn, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 0, false,
		filter, attributes, nil,
	))
	if err != nil {
		switch {
		case provesMissing(err), l.config.IsActiveDirectory && ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject):
			return nil, fmt.Errorf("lock state of %q: %w", dn, ErrUserNotFound)
		case refusesRead(err):
			return nil, nil
		}
		return nil, WrapLDAPError("AccountLockStateFor", l.config.Server, err)
	}
	if len(res.Entries) == 0 {
		return nil, nil
	}
	return res.Entries[0], nil
}

// provesMissing reports whether err, the answer to a base search, proves that
// the entry does not exist: a noSuchObject that names a matched DN, the
// entry's nearest existing ancestor. OpenLDAP leaves the matched DN empty for
// an entry the bound account has no disclose access to.
func provesMissing(err error) bool {
	var ldapErr *ldap.Error
	return errors.As(err, &ldapErr) && ldapErr.ResultCode == ldap.LDAPResultNoSuchObject && ldapErr.MatchedDN != ""
}

// refusesRead reports whether err, the answer to a base search that
// provesMissing does not match, says that the bound account may not read the
// entry.
func refusesRead(err error) bool {
	return ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) || ldap.IsErrorWithCode(err, ldap.LDAPResultInsufficientAccessRights)
}

// activeDirectoryLockState reads the UF_LOCKOUT bit. An entry the bound
// account may not read, or one without the constructed attribute, is
// unknown.
func activeDirectoryLockState(entry *ldap.Entry) AccountLockState {
	if entry == nil {
		return unknownLock(AccountLockEntryNotReadable)
	}
	raw := entry.GetEqualFoldAttributeValue(adComputedAccountControl)
	if raw == "" {
		return unknownLock(AccountLockAttributeNotReadable)
	}
	flags, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return unknownLock(AccountLockValueNotReadable)
	}
	if flags&adLockoutFlag == 0 {
		return AccountLockState{Status: AccountNotLocked}
	}

	state := AccountLockState{Status: AccountLocked, Kind: AccountLockActiveDirectory}
	if lockedAt := parseFileTimeSeconds(entry.GetEqualFoldAttributeValue("lockoutTime")); lockedAt > 0 {
		state.LockedAt = time.Unix(lockedAt, 0).UTC()
	}
	return state
}

// lockoutPolicy is the part of a ppolicy entry that decides a lock.
type lockoutPolicy struct {
	lockout  bool          // pwdLockout
	duration time.Duration // pwdLockoutDuration; 0 locks until the lock is removed
}

// readLockoutPolicy reads pwdLockout and pwdLockoutDuration. It returns a nil
// policy with AccountLockPolicyNotReadable when the bound account may not
// read the policy: the server answers insufficientAccessRights, or
// noSuchObject without a matched DN, or the entry shows no pwdAttribute,
// which every pwdPolicy entry holds. OpenLDAP answers noSuchObject without a
// matched DN for an entry the bound account has no disclose access to; a
// noSuchObject that names a matched DN, the entry's nearest existing
// ancestor, proves that policyDN does not exist and gives an error matching
// ErrPasswordPolicyNotFound. An empty pwdLockout or pwdLockoutDuration takes its
// default (FALSE, 0) only when the probe proves the policy does not hold it.
// A pwdLockoutDuration that is no integer gives AccountLockValueNotReadable.
// A policy that shows an integer attribute outside the range of a C int gives
// a policy without lockout, as ppolicy_get applies none.
func readLockoutPolicy(search searchFunc, probe *attributeProbe, policyDN string) (*lockoutPolicy, AccountLockUnknownReason, error) {
	res, err := search(ldap.NewSearchRequest(
		policyDN, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 0, false,
		anyObject, append([]string{"pwdAttribute", "pwdLockout"}, ppolicyIntegers...), nil,
	))
	if err != nil {
		reason, err := policyReadError(policyDN, err)
		return nil, reason, err
	}
	if len(res.Entries) == 0 || res.Entries[0].GetEqualFoldAttributeValue("pwdAttribute") == "" {
		return nil, AccountLockPolicyNotReadable, nil
	}

	entry := res.Entries[0]
	if integerOutsideInt(entry) {
		return &lockoutPolicy{}, AccountLockReasonNone, nil
	}
	if reason, err := lockoutSettingsReadable(probe, policyDN, entry); err != nil || reason != AccountLockReasonNone {
		return nil, reason, err
	}
	policy := &lockoutPolicy{lockout: strings.EqualFold(entry.GetEqualFoldAttributeValue("pwdLockout"), "TRUE")}
	if raw := entry.GetEqualFoldAttributeValue("pwdLockoutDuration"); raw != "" {
		seconds, err := strconv.ParseInt(raw, 10, 32)
		if err != nil {
			return nil, AccountLockValueNotReadable, nil
		}
		policy.duration = time.Duration(seconds) * time.Second
	}
	return policy, AccountLockReasonNone, nil
}

// integerOutsideInt reports whether an integer attribute of the policy entry
// shows a value outside the range of a C int.
func integerOutsideInt(entry *ldap.Entry) bool {
	for _, name := range ppolicyIntegers {
		if _, err := strconv.ParseInt(entry.GetEqualFoldAttributeValue(name), 10, 32); errors.Is(err, strconv.ErrRange) {
			return true
		}
	}
	return false
}

// policyReadError classifies a failed read of the policy entry: a
// noSuchObject with a matched DN proves policyDN does not exist and gives an
// error matching ErrPasswordPolicyNotFound; a noSuchObject without one and
// insufficientAccessRights give AccountLockPolicyNotReadable; any other
// failure is returned.
func policyReadError(policyDN string, err error) (AccountLockUnknownReason, error) {
	switch {
	case provesMissing(err):
		return AccountLockReasonNone, fmt.Errorf("read password policy %q: %w", policyDN, ErrPasswordPolicyNotFound)
	case refusesRead(err):
		return AccountLockPolicyNotReadable, nil
	}
	return AccountLockReasonNone, fmt.Errorf("read password policy %q: %w", policyDN, err)
}

// lockoutSettingsReadable returns AccountLockPolicyNotReadable when the
// policy entry shows no pwdLockout or pwdLockoutDuration and the probe does
// not prove it absent, and AccountLockReasonNone otherwise.
func lockoutSettingsReadable(probe *attributeProbe, policyDN string, entry *ldap.Entry) (AccountLockUnknownReason, error) {
	for _, name := range []string{"pwdLockout", "pwdLockoutDuration"} {
		if entry.GetEqualFoldAttributeValue(name) != "" {
			continue
		}
		absent, err := probe.matchesAbsent(policyDN, name)
		if err != nil {
			return AccountLockReasonNone, err
		}
		if !absent {
			return AccountLockPolicyNotReadable, nil
		}
	}
	return AccountLockReasonNone, nil
}

// ppolicyLockState decides the lock as the overlay's account_locked does at
// now, from pwdAccountLockedTime, pwdAccountTmpLockoutEnd and the policy.
func ppolicyLockState(locked, tmp lockAttribute, policy *lockoutPolicy, now time.Time) AccountLockState {
	var state AccountLockState
	lockedAt, permanent, lockedOK := parsePpolicyTime(locked.value)
	if lockedOK && !permanent {
		state.LockedAt = lockedAt
	}
	state.AdministrativeLockRecorded = lockedOK && permanent
	if !policy.lockout {
		// The overlay ignores both attributes when the policy does not lock.
		state.Status = AccountNotLocked
		state.LockoutNotEnforced = true
		return state
	}

	unknown := applyStampLock(&state, locked, policy, now)
	tmpLocked, tmpEnd := temporaryLockout(tmp.value, now)
	if tmpLocked {
		state.TemporaryUntil = tmpEnd
	}
	if tmp.value == "" && unknown == AccountLockReasonNone {
		unknown = tmp.reason
	}

	switch {
	case state.Kind == AccountLockDuration:
		if tmpLocked && tmpEnd.After(state.Until) {
			state.Until = tmpEnd
		}
	case state.Kind != AccountLockKindNone:
		// A lock without end: Until stays the zero time.
	case tmpLocked:
		state.Kind = AccountLockTemporary
		state.Until = tmpEnd
	case unknown != AccountLockReasonNone:
		state.Status = AccountLockUnknown
		state.Reason = unknown
		return state
	default:
		state.Status = AccountNotLocked
		return state
	}
	state.Status = AccountLocked
	return state
}

// applyStampLock sets Kind and Until of state from pwdAccountLockedTime under
// a policy that locks. It returns why the stamp leaves the state unknown:
// the attribute's reason when it shows no value, AccountLockValueNotReadable
// when the value is no time, and AccountLockReasonNone otherwise.
func applyStampLock(state *AccountLockState, locked lockAttribute, policy *lockoutPolicy, now time.Time) AccountLockUnknownReason {
	lockedAt, permanent, lockedOK := parsePpolicyTime(locked.value)
	switch {
	case locked.value == "":
		return locked.reason
	case !lockedOK:
		return AccountLockValueNotReadable
	case permanent:
		state.Kind = AccountLockAdministrative
	case policy.duration == 0:
		if !now.Before(lockedAt) {
			state.Kind = AccountLockUntilUnlocked
		}
	default:
		// A stamp in the future is not yet in effect; the overlay compares
		// with now < then + pwdLockoutDuration, a negative duration too.
		state.Until = lockedAt.Add(policy.duration)
		if !now.Before(lockedAt) && now.Before(state.Until) {
			state.Kind = AccountLockDuration
		}
	}
	return locked.reason
}

// temporaryLockout reports whether pwdAccountTmpLockoutEnd locks at now and
// its end. parse_time gives -1 for a value that is no time, and the overlay
// reads that as locked with no known end; time 0 is in the past.
func temporaryLockout(value string, now time.Time) (bool, time.Time) {
	if value == "" {
		return false, time.Time{}
	}
	end, _, ok := parsePpolicyTime(value)
	if !ok {
		return true, time.Time{}
	}
	return now.Before(end), end
}
