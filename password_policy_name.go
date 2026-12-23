package ldap

import (
	"context"
	"fmt"
	"strings"

	"github.com/go-ldap/ldap/v3"
)

// unnamedUsersFilter matches a user entry only when the bound account may
// search pwdPolicySubentry and the entry holds none.
const unnamedUsersFilter = "(&(|(objectClass=user)(objectClass=inetOrgPerson)(objectClass=person))(!(" + ppolicySubentry + "=*)))"

// PasswordExpiriesFor is PasswordExpiryFor for many users: it returns their
// expiries in the order of users. Use it instead of a loop over
// PasswordExpiryFor, which on OpenLDAP sends a request for every user without
// a visible pwdPolicySubentry. This call proves that for all users below
// Config.BaseDN with one paged search, and reads each policy once; a user
// outside Config.BaseDN still needs a request of its own.
//
// A user whose expiry cannot be decided has PasswordExpiryUnknown with a
// Reason and is no error. An error comes with a nil slice. That includes a
// search the server refuses, for example because the directory holds more
// users than its size limit allows: the call does not fall back to a request
// per user, which the caller can do with PasswordExpiryFor.
//
// On Active Directory the entries alone decide, and no request is sent.
func (l *LDAP) PasswordExpiriesFor(ctx context.Context, users []User) ([]PasswordExpiry, error) {
	resolve := l.expiryResolver(ctx)
	expiries := make([]PasswordExpiry, len(users))
	for i := range users {
		expiry, err := resolve(&users[i])
		if err != nil {
			return nil, err
		}
		expiries[i] = expiry
	}

	return expiries, nil
}

// expiryResolver returns PasswordExpiryFor for use on many users: the first
// user without a visible pwdPolicySubentry makes it search once for all users
// that provably hold none. It is not safe for concurrent use.
func (l *LDAP) expiryResolver(ctx context.Context) func(*User) (PasswordExpiry, error) {
	var unnamed map[string]bool
	namesNoPolicy := func(ctx context.Context, user *User) (_ bool, err error) {
		key, ok := l.keyBelowBaseDN(user.DN())
		if !ok {
			return l.namesNoPolicy(ctx, user)
		}
		if unnamed == nil {
			if unnamed, err = l.unnamedUsers(ctx); err != nil {
				return false, err
			}
		}

		return unnamed[key], nil
	}

	return func(user *User) (PasswordExpiry, error) {
		if l.config.IsActiveDirectory {
			return activeDirectoryExpiry(user), nil
		}

		return l.expiryUnderPolicy(ctx, user, namesNoPolicy)
	}
}

// namesNoPolicy reports whether the entry of user provably holds no
// pwdPolicySubentry. An attribute that an access rule hides is missing from
// the entry like one that is not set, so only the filter
// (!(pwdPolicySubentry=*)) tells them apart.
func (l *LDAP) namesNoPolicy(ctx context.Context, user *User) (absent bool, err error) {
	dn := user.DN()
	if dn == "" {
		return false, nil // an empty base DN would read the root DSE
	}
	err = l.withExpirySearch(ctx, func(_ *ldap.Conn, search searchFunc) (err error) {
		probe := &attributeProbe{search: search, server: l.config.Server}
		absent, err = probe.matchesAbsent(dn, ppolicySubentry)
		if readRefused(err) {
			return nil
		}

		return err
	})

	return absent, err
}

// readRefused reports whether err, wrapped by WrapLDAPError, is an answer with
// which the server does not show the entry to the bound account.
func readRefused(err error) bool {
	code := GetLDAPResultCode(err)
	return code == ldap.LDAPResultNoSuchObject || code == ldap.LDAPResultInsufficientAccessRights
}

// unnamedUsers returns the entryKey of the users below the base DN whose
// entries provably hold no pwdPolicySubentry, read with one paged search.
func (l *LDAP) unnamedUsers(ctx context.Context) (map[string]bool, error) {
	unnamed := make(map[string]bool)
	err := l.withExpirySearch(ctx, func(conn *ldap.Conn, search searchFunc) error {
		res, err := l.searchPagedWithRanges(ctx, "PasswordExpiriesFor", conn, search, &ldap.SearchRequest{
			BaseDN:       l.config.BaseDN,
			Scope:        ldap.ScopeWholeSubtree,
			DerefAliases: ldap.NeverDerefAliases,
			Filter:       unnamedUsersFilter,
			Attributes:   []string{"1.1"},
		})
		if err != nil {
			return fmt.Errorf("search for users without pwdPolicySubentry: %w", err)
		}
		for _, entry := range res.Entries {
			if dn, err := ldap.ParseDN(entry.DN); err == nil {
				unnamed[entryKey(dn)] = true
			}
		}

		return nil
	})
	if err != nil {
		return nil, err
	}

	return unnamed, nil
}

// keyBelowBaseDN returns the entryKey of dn. ok is false when dn is not at or
// below Config.BaseDN, where the search of unnamedUsers does not look, or when
// one of the two cannot be parsed.
func (l *LDAP) keyBelowBaseDN(dn string) (key string, ok bool) {
	base, err := ldap.ParseDN(l.config.BaseDN)
	if err != nil {
		return "", false
	}
	parsed, err := ldap.ParseDN(dn)
	if err != nil || !base.AncestorOfFold(parsed) && !base.EqualFold(parsed) {
		return "", false
	}

	return entryKey(parsed), true
}

// entryKey returns a string that is the same for two spellings of one DN,
// such as "a\,b" and "a\2Cb", and differs for any two DNs with different values.
// Values are escaped, so a separator inside a value cannot pass for one
// between two parts, and keep their case, since some attributes match by
// case; the server returns an entry's DN in the same case every time.
func entryKey(dn *ldap.DN) string {
	var b strings.Builder
	for _, rdn := range dn.RDNs {
		for i, attr := range rdn.Attributes {
			if i > 0 {
				b.WriteByte('+')
			}
			b.WriteString(strings.ToLower(attr.Type))
			b.WriteByte('=')
			b.WriteString(ldap.EscapeDN(attr.Value))
		}
		b.WriteByte(',')
	}

	return b.String()
}
