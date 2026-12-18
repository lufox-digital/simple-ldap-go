package ldap

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
)

// AccountLockStatus says whether the directory currently refuses an account's
// sign-in because of failed sign-in attempts.
type AccountLockStatus int

const (
	// AccountLockUnknown means the library could not decide: the bound
	// account may not read the lock attributes or the password policy, no
	// policy could be resolved, or the directory has no lockout this
	// library knows.
	AccountLockUnknown AccountLockStatus = iota

	// AccountNotLocked means the directory holds no lock that is in effect.
	AccountNotLocked

	// AccountLocked means the directory refuses the account's sign-in until
	// the lock ends or an administrator unlocks it.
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

// AccountLockState is the lockout state of one account.
type AccountLockState struct {
	// Status classifies the result. Read it before the times.
	Status AccountLockStatus

	// LockedAt is when the directory locked the account. It is the zero
	// time when the directory did not record it, and when Status is not
	// AccountLocked.
	LockedAt time.Time

	// Until is when the lock ends by itself. It is the zero time when the
	// lock lasts until an administrator unlocks the account, when the
	// library cannot tell (always on Active Directory, whose lockout
	// duration is a domain policy), and when Status is not AccountLocked.
	Until time.Time
}

// Active Directory: msDS-User-Account-Control-Computed is a constructed
// attribute that carries the lockout bit with the domain's lockout duration
// already applied; lockoutTime alone stays set after the lock has ended.
const (
	adComputedAccountControl = "msDS-User-Account-Control-Computed"
	adLockoutFlag            = 0x10 // UF_LOCKOUT
)

// OpenLDAP ppolicy attributes read for the lock state.
const (
	ppolicyTmpLockoutEnd = "pwdAccountTmpLockoutEnd"
	ppolicySubentry      = "pwdPolicySubentry"
)

// AccountLockStateFor reports whether the account dn is locked because of
// failed sign-in attempts. It reads the directory on every call and never
// answers from the cache.
//
// On Active Directory the answer is the UF_LOCKOUT bit of the constructed
// attribute msDS-User-Account-Control-Computed, which applies the domain's
// lockout duration; Until is always the zero time there.
//
// On OpenLDAP the answer follows the ppolicy overlay: pwdAccountLockedTime
// with the pwdLockout and pwdLockoutDuration of the governing policy, and a
// temporary lockout in pwdAccountTmpLockoutEnd. The policy is taken from the
// entry's pwdPolicySubentry, falling back to Config.PasswordPolicyDN; without
// either, a recorded lock gives AccountLockUnknown. pwdStartTime, pwdEndTime
// and pwdMaxIdle also refuse a sign-in, but are no lockout and are not
// evaluated.
//
// An attribute missing from the entry or the policy counts as absent only
// when a base search with the filter (!(attribute=*)) matches, which needs a
// bound account that may search it; otherwise the result is
// AccountLockUnknown, never AccountNotLocked. Only an absent
// pwdPolicySubentry falls back to Config.PasswordPolicyDN; an absent
// pwdLockout means FALSE and an absent pwdLockoutDuration 0.
// An empty pwdAccountLockedTime counts as absent only when, in addition, the
// subschema defines it. pwdAccountTmpLockoutEnd also counts as absent when
// the subschema can be read and does not define it, as on OpenLDAP 2.4. A
// root DSE that names no subschema, and a read of the root DSE or the
// subschema that the server answers with noSuchObject or
// insufficientAccessRights, give AccountLockUnknown; any other failed read
// (a busy server, a lost connection, an ended context) is returned. A
// pwdAccountLockedTime the overlay reads as time 0 is a lock without end (see
// UnlockUser), and LockedAt is the time the overlay reads, which differs from
// the calendar before 1970 and after February 2100. An entry the bound
// account may not read gives AccountLockUnknown too. A dn that does not exist
// gives an error that matches ErrUserNotFound; a policy entry that does not exist
// gives one that matches ErrPasswordPolicyNotFound.
func (l *LDAP) AccountLockStateFor(ctx context.Context, dn string) (AccountLockState, error) {
	c, err := l.GetConnectionContext(ctx)
	if err != nil {
		return AccountLockState{}, connectionError("lock state", "user", err)
	}
	defer func() {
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

// ppolicyAccountLockState is the OpenLDAP branch of AccountLockStateFor.
func (l *LDAP) ppolicyAccountLockState(search searchFunc, dn string) (AccountLockState, error) {
	entry, err := l.readLockEntry(search, dn, anyObject, ppolicyLockedTime, ppolicyTmpLockoutEnd, ppolicySubentry)
	if err != nil {
		return AccountLockState{}, err
	}
	if entry == nil {
		// The entry exists but did not match (objectClass=*): the bound
		// account may not read it.
		return AccountLockState{Status: AccountLockUnknown}, nil
	}

	probe := &attributeProbe{search: search, server: l.config.Server}
	lockedTime := entry.GetAttributeValue(ppolicyLockedTime)
	tmpLockoutEnd := entry.GetAttributeValue(ppolicyTmpLockoutEnd)
	if absent, err := lockAttributesAbsent(probe, dn, lockedTime, tmpLockoutEnd); err != nil || !absent {
		return AccountLockState{Status: AccountLockUnknown}, err
	}
	if lockedTime == "" && tmpLockoutEnd == "" {
		return AccountLockState{Status: AccountNotLocked}, nil
	}

	policyDN, err := l.lockPolicyDN(probe, dn, entry)
	if err != nil {
		return AccountLockState{}, err
	}
	if policyDN == "" {
		return ppolicyLockState(lockedTime, tmpLockoutEnd, nil, time.Now()), nil
	}

	policy, err := readLockoutPolicy(search, probe, policyDN)
	if err != nil {
		return AccountLockState{}, err
	}
	return ppolicyLockState(lockedTime, tmpLockoutEnd, policy, time.Now()), nil
}

// lockAttributesAbsent reports whether each lock attribute the entry shows
// without a value provably holds none. An empty pwdAccountLockedTime is
// absent when its probe matches and the subschema defines it, so that a server
// that lets the filter on an undefined attribute match is not read as "not
// locked". An empty pwdAccountTmpLockoutEnd is absent when its probe matches,
// or when the subschema can be read and does not define it: OpenLDAP 2.4 has
// no temporary lockout, and an attribute the server does not define holds
// nothing.
func lockAttributesAbsent(probe *attributeProbe, dn, lockedTime, tmpLockoutEnd string) (bool, error) {
	if lockedTime == "" {
		matched, err := probe.matchesAbsent(dn, ppolicyLockedTime)
		if err != nil || !matched {
			return false, err
		}
		if defined, _, err := probe.lookupType(ppolicyLockedTime); err != nil || !defined {
			return false, err
		}
	}
	if tmpLockoutEnd == "" {
		matched, err := probe.matchesAbsent(dn, ppolicyTmpLockoutEnd)
		if err != nil || matched {
			return matched, err
		}
		defined, known, err := probe.lookupType(ppolicyTmpLockoutEnd)
		return known && !defined, err
	}
	return true, nil
}

// lockPolicyDN returns the entry's pwdPolicySubentry, or
// Config.PasswordPolicyDN when the probe proves the entry has none. It
// returns "" when neither applies.
func (l *LDAP) lockPolicyDN(probe *attributeProbe, dn string, entry *ldap.Entry) (string, error) {
	if policyDN := entry.GetAttributeValue(ppolicySubentry); policyDN != "" {
		return policyDN, nil
	}
	absent, err := probe.matchesAbsent(dn, ppolicySubentry)
	if err != nil || !absent {
		return "", err
	}
	return l.config.PasswordPolicyDN, nil
}

// readLockEntry reads the entry dn with a base search. It returns nil when
// the entry does not match filter, and an error matching ErrUserNotFound when
// dn does not exist.
func (l *LDAP) readLockEntry(search searchFunc, dn, filter string, attributes ...string) (*ldap.Entry, error) {
	res, err := search(ldap.NewSearchRequest(
		dn, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 0, false,
		filter, attributes, nil,
	))
	if err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
			return nil, fmt.Errorf("lock state of %q: %w", dn, ErrUserNotFound)
		}
		return nil, WrapLDAPError("AccountLockStateFor", l.config.Server, err)
	}
	if len(res.Entries) == 0 {
		return nil, nil
	}
	return res.Entries[0], nil
}

// activeDirectoryLockState reads the UF_LOCKOUT bit. An entry without the
// constructed attribute (a bound account that may not read it) is unknown.
func activeDirectoryLockState(entry *ldap.Entry) AccountLockState {
	if entry == nil {
		return AccountLockState{Status: AccountLockUnknown}
	}
	flags, err := strconv.ParseInt(entry.GetAttributeValue(adComputedAccountControl), 10, 64)
	if err != nil {
		return AccountLockState{Status: AccountLockUnknown}
	}
	if flags&adLockoutFlag == 0 {
		return AccountLockState{Status: AccountNotLocked}
	}

	state := AccountLockState{Status: AccountLocked}
	if lockedAt := parseFileTimeSeconds(entry.GetAttributeValue("lockoutTime")); lockedAt > 0 {
		state.LockedAt = time.Unix(lockedAt, 0).UTC()
	}
	return state
}

// lockoutPolicy is the part of a ppolicy entry that decides a lock.
type lockoutPolicy struct {
	lockout  bool          // pwdLockout
	duration time.Duration // pwdLockoutDuration; 0 locks until an administrator unlocks
}

// readLockoutPolicy reads pwdLockout and pwdLockoutDuration. It returns nil
// when the bound account may not read the policy: pwdAttribute is required in
// every pwdPolicy entry, so an entry without it was not readable. An empty
// pwdLockout or pwdLockoutDuration takes its default (FALSE, 0) only when the
// probe proves the policy does not hold it; otherwise the result is nil too.
func readLockoutPolicy(search searchFunc, probe *attributeProbe, policyDN string) (*lockoutPolicy, error) {
	res, err := search(ldap.NewSearchRequest(
		policyDN, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 0, false,
		anyObject, []string{"pwdAttribute", "pwdLockout", "pwdLockoutDuration"}, nil,
	))
	if err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
			return nil, fmt.Errorf("read password policy %q: %w", policyDN, ErrPasswordPolicyNotFound)
		}
		return nil, fmt.Errorf("read password policy %q: %w", policyDN, err)
	}
	if len(res.Entries) == 0 || res.Entries[0].GetAttributeValue("pwdAttribute") == "" {
		return nil, nil
	}

	entry := res.Entries[0]
	for _, name := range []string{"pwdLockout", "pwdLockoutDuration"} {
		if entry.GetAttributeValue(name) != "" {
			continue
		}
		if absent, err := probe.matchesAbsent(policyDN, name); err != nil || !absent {
			return nil, err
		}
	}
	policy := &lockoutPolicy{lockout: strings.EqualFold(entry.GetAttributeValue("pwdLockout"), "TRUE")}
	if seconds, err := strconv.ParseInt(entry.GetAttributeValue("pwdLockoutDuration"), 10, 64); err == nil && seconds > 0 {
		policy.duration = time.Duration(seconds) * time.Second
	}
	return policy, nil
}

// ppolicyLockState decides the lock as the overlay's account_locked does at
// now, from pwdAccountLockedTime, pwdAccountTmpLockoutEnd and the policy. A
// nil policy (none resolved or readable) gives AccountLockUnknown with
// LockedAt set when the stamp holds a time.
func ppolicyLockState(lockedTime, tmpLockoutEnd string, policy *lockoutPolicy, now time.Time) AccountLockState {
	lockedAt, permanent, lockedOK := parsePpolicyTime(lockedTime)
	tmpEnd, _, tmpOK := parsePpolicyTime(tmpLockoutEnd)

	if policy == nil || (lockedTime != "" && !lockedOK) || (tmpLockoutEnd != "" && !tmpOK) {
		state := AccountLockState{Status: AccountLockUnknown}
		if lockedOK && !permanent {
			state.LockedAt = lockedAt
		}
		return state
	}
	if !policy.lockout {
		// The overlay ignores both attributes when the policy does not lock.
		return AccountLockState{Status: AccountNotLocked}
	}

	state := AccountLockState{Status: AccountNotLocked}
	switch {
	case lockedTime == "":
	case permanent:
		return AccountLockState{Status: AccountLocked}
	case now.Before(lockedAt):
		// A stamp in the future is not yet in effect.
	case policy.duration == 0:
		return AccountLockState{Status: AccountLocked, LockedAt: lockedAt}
	case now.Before(lockedAt.Add(policy.duration)):
		state = AccountLockState{Status: AccountLocked, LockedAt: lockedAt, Until: lockedAt.Add(policy.duration)}
	}

	if tmpLockoutEnd != "" && now.Before(tmpEnd) {
		state.Status = AccountLocked
		if tmpEnd.After(state.Until) {
			state.Until = tmpEnd
		}
	}
	return state
}
