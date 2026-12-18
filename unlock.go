package ldap

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/go-ldap/ldap/v3"
)

// ErrUnlockNotSupported is returned when the directory has no account lockout
// that this library can lift: a server other than Active Directory that does
// not know the pwdAccountLockedTime attribute of the OpenLDAP password policy
// overlay (slapo-ppolicy).
var ErrUnlockNotSupported = errors.New(
	"account unlock is not supported by this directory: " +
		"it is neither Active Directory nor OpenLDAP with the ppolicy overlay",
)

// ErrUnlockRequiresActiveDirectory is the same error as ErrUnlockNotSupported.
//
// Deprecated: unlock also works on OpenLDAP with the ppolicy overlay now. Use
// ErrUnlockNotSupported; errors.Is matches both names.
var ErrUnlockRequiresActiveDirectory = ErrUnlockNotSupported

// ppolicyLockedTime is the attribute in which the OpenLDAP ppolicy overlay
// records that an account is locked.
const ppolicyLockedTime = "pwdAccountLockedTime"

// ErrAccountAdministrativelyLocked is returned by UnlockUser when the account
// holds the lock an administrator sets on purpose on OpenLDAP, which never
// expires: a pwdAccountLockedTime the ppolicy overlay reads as time 0, that is
// 0000-01-01T00:00:00Z (the documented 000001010000Z), 1970-01-01T00:00:00Z or
// a time 2^32 seconds from it as the overlay counts (such as
// 21060206062816Z), in any GeneralizedTime notation. A value that is no
// GeneralizedTime gives it too. UnlockUser leaves such a lock in place;
// UnlockUserIncludingAdministrativeLock removes it.
var ErrAccountAdministrativelyLocked = errors.New(
	"account is locked by an administrator (pwdAccountLockedTime reads as time 0, such as 000001010000Z); " +
		"UnlockUser leaves this lock, UnlockUserIncludingAdministrativeLock removes it",
)

// UnlockUser clears the account lockout of the user identified by
// distinguished name.
//
// On Active Directory it sets the lockoutTime attribute to 0. The bound
// account needs the right to write lockoutTime on the user object.
//
// On other servers it reads pwdAccountLockedTime, the attribute in which the
// OpenLDAP ppolicy overlay records a lock, and deletes the value it read. The
// overlay then also deletes the account's pwdFailureTime values, so the
// failure count starts again. The bound account needs read and write access
// to pwdAccountLockedTime; the Relax control is not needed. A lock an
// administrator set on purpose (a value the overlay reads as time 0, such as
// 000001010000Z) is left in place and gives ErrAccountAdministrativelyLocked;
// UnlockUserIncludingAdministrativeLock removes it too. When the value changes
// between the read and the delete, the delete fails with LDAP result code 16
// (noSuchAttribute) and nothing is removed; the attribute is then read again,
// and the call returns nil when no value is left and that error when another
// value is there. The delete ends when ctx ends;
// when ctx ends while the server has not answered, the call returns ctx's
// error and the server may still apply the delete. Whenever ctx has ended,
// the connection is closed rather than returned to the pool. An empty or malformed DN (see
// ValidateDN) gives ErrInvalidDN before any request. A temporary lockout of the policy's pwdMinDelay
// (pwdAccountTmpLockoutEnd) cannot be lifted by a client and ends by itself.
//
// Unlocking an account that is not locked succeeds and changes nothing; that
// needs a base search with the filter (!(pwdAccountLockedTime=*)) to match
// the entry, which needs a bound account that may search the attribute, and
// a subschema, read from the root DSE, that defines pwdAccountLockedTime.
// Otherwise the result is ErrUnlockNotSupported, also when the root DSE names
// no subschema or the server answers its read with noSuchObject or
// insufficientAccessRights. Any other failed read of the root DSE or the
// subschema (a busy server, a lost connection, an ended context) is returned
// as that error.
func (l *LDAP) UnlockUser(dn string) error {
	return l.UnlockUserContext(context.Background(), dn)
}

// unlockAttributes returns the attribute update required to unlock
// an Active Directory user account.
func unlockAttributes() map[string][]string {
	return map[string][]string{
		"lockoutTime": {"0"},
	}
}

// UnlockUserContext is the context-aware variant of UnlockUser.
func (l *LDAP) UnlockUserContext(ctx context.Context, dn string) error {
	if l.config.IsActiveDirectory {
		return l.ModifyUserContext(ctx, dn, unlockAttributes())
	}

	return l.unlockPpolicy(ctx, "UnlockUser", dn, false)
}

// UnlockUserIncludingAdministrativeLock is UnlockUser that also removes the
// lock an administrator set on purpose on OpenLDAP (pwdAccountLockedTime
// 000001010000Z). On Active Directory it is the same as UnlockUser.
func (l *LDAP) UnlockUserIncludingAdministrativeLock(dn string) error {
	return l.UnlockUserIncludingAdministrativeLockContext(context.Background(), dn)
}

// UnlockUserIncludingAdministrativeLockContext is the context-aware variant
// of UnlockUserIncludingAdministrativeLock.
func (l *LDAP) UnlockUserIncludingAdministrativeLockContext(ctx context.Context, dn string) error {
	if l.config.IsActiveDirectory {
		return l.ModifyUserContext(ctx, dn, unlockAttributes())
	}

	return l.unlockPpolicy(ctx, "UnlockUserIncludingAdministrativeLock", dn, true)
}

// unlockPpolicy deletes the value of pwdAccountLockedTime it read. A Delete,
// not a Replace without values: the overlay removes pwdFailureTime only when
// the modification is a Delete of pwdAccountLockedTime (ITS#8762), and
// pwdFailureTime is a no-user-modification attribute that a client cannot
// delete itself. Deleting the value read, not the attribute, makes the delete
// fail instead of removing a lock that was set after the read.
//
// operation names the public method in the log, the errors and the
// performance monitor. A base search that returns no entry, because the entry
// is missing or hidden from the bound account, gives ErrUserNotFound. Every
// outcome is logged with dn (see logUnlockOutcome).
//
// When the server refuses the Delete with noSuchAttribute, the value read is
// gone: the overlay or another administrator removed or replaced it. The
// attribute is read again; no value left is success, another value is the
// refusal.
func (l *LDAP) unlockPpolicy(ctx context.Context, operation, dn string, includeAdministrative bool) (err error) {
	var outcome unlockOutcome
	defer func() { l.logUnlockOutcome(operation, dn, outcome, err) }()
	if l.perfMonitor != nil {
		start := time.Now()
		defer func() {
			resultCount := 0
			if err == nil {
				resultCount = 1
			}
			l.perfMonitor.RecordOperation(ctx, operation, time.Since(start), false, err, resultCount)
		}()
	}

	if _, err := ValidateDN(dn); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidDN, err)
	}

	c, err := l.GetConnectionContext(ctx)
	if err != nil {
		return connectionError("unlock", "user", err)
	}
	defer func() {
		if ctx.Err() != nil {
			// A request the server has not answered may still be on the
			// wire, the Delete with a goroutine waiting for its answer, and
			// Put's health check would wait up to its own five seconds on
			// the same server. Closing the connection ends all of it; the
			// pool has no call to drop a connection, but Put drops one
			// whose health check fails, and a closed connection fails it.
			_ = c.Close()
		}
		l.logConnectionReleaseError(operation, l.ReleaseConnection(c))
	}()
	search := boundedSearch(ctx, c)

	res, err := search(ldap.NewSearchRequest(
		dn, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 0, false,
		anyObject, []string{ppolicyLockedTime}, nil,
	))
	if err != nil {
		return WrapLDAPError(operation, l.config.Server, err)
	}
	if len(res.Entries) == 0 {
		return fmt.Errorf("%w: %s", ErrUserNotFound, dn)
	}
	lockedTime := res.Entries[0].GetAttributeValue(ppolicyLockedTime)

	if lockedTime == "" {
		return l.confirmNotLocked(search, dn)
	}
	lockErr := administrativeLockError(dn, lockedTime)
	if lockErr != nil && !includeAdministrative {
		return lockErr
	}

	req := ldap.NewModifyRequest(dn, nil)
	req.Delete(ppolicyLockedTime, []string{lockedTime})
	if err := modifyWithContext(ctx, c, req); err != nil {
		switch {
		case ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchAttribute) && lockRemoved(search, dn):
			outcome.removedMeanwhile = true
		case ctx.Err() != nil && errors.Is(err, ctx.Err()):
			outcome.unknown = true
			return WrapLDAPError(operation, l.config.Server, err)
		default:
			return WrapLDAPError(operation, l.config.Server, err)
		}
	} else {
		outcome.removed = true
		outcome.administrative = lockErr != nil
	}

	if l.cacheEnabled() {
		l.cache.InvalidateByPrimaryKey(dn)
	}

	return nil
}

// lockRemoved reports whether dn, read again, holds no pwdAccountLockedTime.
// It is false when the read fails or returns no entry.
func lockRemoved(search searchFunc, dn string) bool {
	res, err := search(ldap.NewSearchRequest(
		dn, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 0, false,
		anyObject, []string{ppolicyLockedTime}, nil,
	))
	return err == nil && len(res.Entries) > 0 && res.Entries[0].GetAttributeValue(ppolicyLockedTime) == ""
}

// unlockOutcome is what unlockPpolicy did when it returns nil, and whether
// an error leaves the result open.
type unlockOutcome struct {
	removed          bool // the Delete removed the value read
	administrative   bool // that value was an administrative lock
	removedMeanwhile bool // the value was gone before the Delete
	unknown          bool // ctx ended after the Delete was sent
}

// logUnlockOutcome logs the end of an OpenLDAP unlock with dn: the unlock, an
// account that was not locked, a failure or refusal at Warn, and a Delete
// whose answer did not arrive before the context ended as
// user_unlock_outcome_unknown at Warn, since the server may still apply it.
func (l *LDAP) logUnlockOutcome(operation, dn string, outcome unlockOutcome, err error) {
	switch {
	case outcome.unknown:
		l.logger.Warn("user_unlock_outcome_unknown",
			slog.String("operation", operation),
			slog.String("dn", dn),
			slog.String("error", err.Error()))
	case err != nil:
		l.logger.Warn("user_unlock_failed",
			slog.String("operation", operation),
			slog.String("dn", dn),
			slog.String("error", err.Error()))
	case outcome.removed:
		l.logger.Info("user_unlocked",
			slog.String("operation", operation),
			slog.String("dn", dn),
			slog.Bool("administrative_lock_removed", outcome.administrative))
	default:
		l.logger.Info("user_not_locked",
			slog.String("operation", operation),
			slog.String("dn", dn),
			slog.Bool("removed_meanwhile", outcome.removedMeanwhile))
	}
}

// confirmNotLocked returns nil when dn provably holds no
// pwdAccountLockedTime: the probe (!(pwdAccountLockedTime=*)) matches, and the
// subschema defines the attribute, so a server that lets a filter on an
// undefined attribute match is not read as "not locked". Otherwise it returns
// ErrUnlockNotSupported, bare as before, so callers that compare with == keep
// working.
func (l *LDAP) confirmNotLocked(search searchFunc, dn string) error {
	probe := &attributeProbe{search: search, server: l.config.Server}
	matched, err := probe.matchesAbsent(dn, ppolicyLockedTime)
	if err != nil {
		return err
	}
	if !matched {
		return ErrUnlockNotSupported
	}
	defined, err := probe.defines(ppolicyLockedTime)
	if err != nil {
		return err
	}
	if !defined {
		return ErrUnlockNotSupported
	}
	return nil
}

// administrativeLockError returns ErrAccountAdministrativelyLocked, wrapped,
// for a pwdAccountLockedTime value that the overlay reads as a lock until an
// administrator removes it, and for a value that is no GeneralizedTime, which
// this library cannot classify.
func administrativeLockError(dn, lockedTime string) error {
	_, permanent, ok := parsePpolicyTime(lockedTime)
	switch {
	case !ok:
		return fmt.Errorf("unlock %q: pwdAccountLockedTime %q is no time this library can read, so it may be an administrative lock: %w",
			dn, lockedTime, ErrAccountAdministrativelyLocked)
	case permanent:
		return fmt.Errorf("unlock %q: %w", dn, ErrAccountAdministrativelyLocked)
	}
	return nil
}

// UnlockUserForSAMAccountName clears the account lockout of the user
// identified by sAMAccountName (on OpenLDAP: uid).
//
// It resolves the account to its distinguished name and then performs
// the same operation as UnlockUser.
func (l *LDAP) UnlockUserForSAMAccountName(sAMAccountName string) error {
	return l.UnlockUserForSAMAccountNameContext(context.Background(), sAMAccountName)
}

// UnlockUserForSAMAccountNameContext is the context-aware variant of
// UnlockUserForSAMAccountName.
func (l *LDAP) UnlockUserForSAMAccountNameContext(ctx context.Context, sAMAccountName string) error {
	if err := l.validateAccountIdentifier(sAMAccountName); err != nil {
		return err
	}

	user, err := l.FindUserBySAMAccountNameContext(ctx, sAMAccountName)
	if err != nil {
		return fmt.Errorf("failed to find user %s for account unlock: %w", sAMAccountName, err)
	}

	return l.UnlockUserContext(ctx, user.DN())
}
