package ldap

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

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
// holds the lock an administrator sets on purpose on OpenLDAP: the ppolicy
// value 000001010000Z, which never expires. UnlockUser leaves it in place;
// UnlockUserIncludingAdministrativeLock removes it.
var ErrAccountAdministrativelyLocked = errors.New(
	"account is locked by an administrator (pwdAccountLockedTime 000001010000Z); " +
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
// administrator set on purpose (the value 000001010000Z) is left in place and
// gives ErrAccountAdministrativelyLocked; UnlockUserIncludingAdministrativeLock
// removes it too. When the value changes between the read and the delete,
// the delete fails with LDAP result code 16 (noSuchAttribute) and nothing is
// removed. A temporary lockout of the policy's pwdMinDelay
// (pwdAccountTmpLockoutEnd) cannot be lifted by a client and ends by itself.
//
// Unlocking an account that is not locked succeeds and changes nothing; that
// needs a server that defines pwdAccountLockedTime and a bound account that
// may search it, which a base search with the filter
// (!(pwdAccountLockedTime=*)) proves. Otherwise the result is
// ErrUnlockNotSupported.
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

	return l.unlockPpolicy(ctx, dn, false)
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

	return l.unlockPpolicy(ctx, dn, true)
}

// unlockPpolicy deletes the value of pwdAccountLockedTime it read. A Delete,
// not a Replace without values: the overlay removes pwdFailureTime only when
// the modification is a Delete of pwdAccountLockedTime (ITS#8762), and
// pwdFailureTime is a no-user-modification attribute that a client cannot
// delete itself. Deleting the value read, not the attribute, makes the delete
// fail instead of removing a lock that was set after the read.
func (l *LDAP) unlockPpolicy(ctx context.Context, dn string, includeAdministrative bool) error {
	c, err := l.GetConnectionContext(ctx)
	if err != nil {
		return connectionError("unlock", "user", err)
	}
	defer func() {
		l.logConnectionReleaseError("UnlockUser", l.ReleaseConnection(c))
	}()
	search := boundedSearch(ctx, c)

	res, err := search(ldap.NewSearchRequest(
		dn, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 0, false,
		anyObject, []string{ppolicyLockedTime}, nil,
	))
	if err != nil {
		return WrapLDAPError("UnlockUser", l.config.Server, err)
	}
	var lockedTime string
	if len(res.Entries) > 0 {
		lockedTime = res.Entries[0].GetAttributeValue(ppolicyLockedTime)
	}

	switch {
	case lockedTime == ppolicyPermanentLock && !includeAdministrative:
		return fmt.Errorf("unlock %q: %w", dn, ErrAccountAdministrativelyLocked)
	case lockedTime == "":
		probe := &attributeProbe{search: search, server: l.config.Server}
		absent, err := probe.absent(dn, ppolicyLockedTime, false)
		if err != nil {
			return err
		}
		if !absent {
			// Returned bare, as before, so callers that compare
			// with == keep working.
			return ErrUnlockNotSupported
		}
		// The account holds no lock: there is nothing to remove.
		return nil
	}

	req := ldap.NewModifyRequest(dn, nil)
	req.Delete(ppolicyLockedTime, []string{lockedTime})
	if err := c.Modify(req); err != nil {
		return WrapLDAPError("UnlockUser", l.config.Server, err)
	}

	l.logger.Info("user_unlocked",
		slog.String("operation", "UnlockUser"),
		slog.String("dn", dn))

	if l.cacheEnabled() {
		l.cache.InvalidateByPrimaryKey(dn)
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
