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

// UnlockUser clears the account lockout of the user identified by
// distinguished name.
//
// On Active Directory it sets the lockoutTime attribute to 0. The bound
// account needs the right to write lockoutTime on the user object.
//
// On other servers it deletes pwdAccountLockedTime, the attribute in which the
// OpenLDAP ppolicy overlay records a lock. The overlay then also deletes the
// account's pwdFailureTime values, so the failure count starts again. The
// bound account needs write access to pwdAccountLockedTime; the Relax control
// is not needed. Deleting the attribute also lifts a lock that an
// administrator set on purpose (the value 000001010000Z). A temporary
// lockout of the policy's pwdMinDelay (pwdAccountTmpLockoutEnd) cannot be
// lifted by a client and ends by itself. A server that does not know
// pwdAccountLockedTime answers with ErrUnlockNotSupported.
//
// Unlocking an account that is not locked succeeds and changes nothing.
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

	return l.unlockPpolicy(ctx, dn)
}

// unlockPpolicy deletes pwdAccountLockedTime. A Delete, not a Replace without
// values: the overlay removes pwdFailureTime only when the modification is a
// Delete of pwdAccountLockedTime (ITS#8762), and pwdFailureTime is a
// no-user-modification attribute that a client cannot delete itself.
func (l *LDAP) unlockPpolicy(ctx context.Context, dn string) error {
	c, err := l.GetConnectionContext(ctx)
	if err != nil {
		return connectionError("unlock", "user", err)
	}
	defer func() {
		l.logConnectionReleaseError("UnlockUser", l.ReleaseConnection(c))
	}()

	req := ldap.NewModifyRequest(dn, nil)
	req.Delete(ppolicyLockedTime, nil)

	err = c.Modify(req)
	switch {
	case err == nil:
	case ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchAttribute):
		// The account holds no lock: there is nothing to remove.
		return nil
	case ldap.IsErrorWithCode(err, ldap.LDAPResultUndefinedAttributeType):
		// Returned bare, as the old early return was, so callers that
		// compare with == keep working.
		return ErrUnlockNotSupported
	default:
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
