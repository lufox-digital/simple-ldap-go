package ldap

import (
	"context"
	"log/slog"
	"time"

	"github.com/go-ldap/ldap/v3"
)

// policyNameProbeLimit is the number of users per policyRecheckAfter that
// PasswordExpiryFor asks the directory about one by one. For the next one it
// lists the answers for all users at once, so that a loop over many users
// does not need a request, or without a pool a connection, for each.
const policyNameProbeLimit = 8

const (
	userEntriesFilter = "(|(objectClass=user)(objectClass=inetOrgPerson)(objectClass=person))"

	// unnamedUsersFilter matches a user entry only when the bound account may
	// search pwdPolicySubentry and the entry holds none.
	unnamedUsersFilter = "(&" + userEntriesFilter + "(!(" + ppolicySubentry + "=*)))"
)

// policyNames remembers for policyRecheckAfter whether a user entry provably
// holds no pwdPolicySubentry, by normalizeDNKey of its DN.
type policyNames struct {
	until  time.Time
	absent map[string]bool
	probes int  // users asked about one by one
	listed bool // the answers for all users were requested
}

// currentNames returns the answers of the running period, and starts a new
// one when it has ended. The caller holds c.mu.
func (c *policyCache) currentNames() *policyNames {
	if now := c.now(); !now.Before(c.names.until) {
		c.names = policyNames{until: now.Add(policyRecheckAfter), absent: make(map[string]bool)}
	}

	return &c.names
}

// nameAbsent returns the remembered answer for the user key.
func (c *policyCache) nameAbsent(key string) (absent, known bool) {
	if c == nil {
		return false, false
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	absent, known = c.currentNames().absent[key]

	return absent, known
}

// listNames reports whether the caller is to list the answers for all users:
// once per period, after policyNameProbeLimit users were asked about.
func (c *policyCache) listNames() bool {
	if c == nil {
		return false
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	names := c.currentNames()
	if names.listed || names.probes < policyNameProbeLimit {
		names.probes++
		return false
	}
	names.listed = true

	return true
}

func (c *policyCache) putNames(absent map[string]bool) {
	if c == nil {
		return
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	names := c.currentNames()
	for key, value := range absent {
		names.absent[key] = value
	}
}

// namesNoPolicy reports whether the entry of user provably holds no
// pwdPolicySubentry. An attribute that an access rule hides is missing from
// the entry like one that is not set, so only the filter
// (!(pwdPolicySubentry=*)) tells them apart.
func (l *LDAP) namesNoPolicy(ctx context.Context, user *User) (bool, error) {
	dn := user.DN()
	if dn == "" {
		return false, nil // an empty base DN would read the root DSE
	}
	key := normalizeDNKey(dn)
	if absent, known := l.policies.nameAbsent(key); known {
		return absent, nil
	}

	answers := make(map[string]bool)
	err := l.withExpirySearch(ctx, func(conn *ldap.Conn, search searchFunc) error {
		if l.policies.listNames() {
			listed, err := l.listPolicyNames(ctx, conn, search)
			switch {
			case err == nil:
				answers = listed
			case ctx.Err() != nil:
				return err
			default:
				// Such as a size limit: the one user is asked about below.
				l.logger.Debug("password_policy_names_not_listed", slog.String("error", err.Error()))
			}
			if _, ok := answers[key]; ok {
				return nil
			}
		}

		probe := &attributeProbe{search: search, server: l.config.Server}
		absent, err := probe.matchesAbsent(dn, ppolicySubentry)
		if err != nil && !readRefused(err) {
			return err
		}
		answers[key] = absent

		return nil
	})
	if err != nil {
		return false, err
	}
	l.policies.putNames(answers)

	return answers[key], nil
}

// readRefused reports whether err, wrapped by WrapLDAPError, is an answer with
// which the server does not show the entry to the bound account.
func readRefused(err error) bool {
	code := GetLDAPResultCode(err)
	return code == ldap.LDAPResultNoSuchObject || code == ldap.LDAPResultInsufficientAccessRights
}

// listPolicyNames answers namesNoPolicy for every user entry below the base
// DN with two paged searches.
func (l *LDAP) listPolicyNames(ctx context.Context, conn *ldap.Conn, search searchFunc) (map[string]bool, error) {
	users, err := l.userKeys(ctx, conn, search, userEntriesFilter)
	if err != nil {
		return nil, err
	}
	unnamed, err := l.userKeys(ctx, conn, search, unnamedUsersFilter)
	if err != nil {
		return nil, err
	}
	for key := range users {
		users[key] = unnamed[key]
	}

	return users, nil
}

// unnamedUsers returns the users below the base DN whose entries provably hold
// no pwdPolicySubentry, read with one paged search.
func (l *LDAP) unnamedUsers(ctx context.Context) (unnamed map[string]bool, err error) {
	err = l.withExpirySearch(ctx, func(conn *ldap.Conn, search searchFunc) (err error) {
		unnamed, err = l.userKeys(ctx, conn, search, unnamedUsersFilter)

		return err
	})

	return unnamed, err
}

// userKeys returns the set of normalizeDNKey of the entries below the base DN
// that match filter.
func (l *LDAP) userKeys(ctx context.Context, conn *ldap.Conn, search searchFunc, filter string) (map[string]bool, error) {
	res, err := l.searchPagedWithRanges(ctx, "PasswordExpiryFor", conn, search, &ldap.SearchRequest{
		BaseDN:       l.config.BaseDN,
		Scope:        ldap.ScopeWholeSubtree,
		DerefAliases: ldap.NeverDerefAliases,
		Filter:       filter,
		Attributes:   []string{"1.1"},
	})
	if err != nil {
		return nil, err
	}
	keys := make(map[string]bool, len(res.Entries))
	for _, entry := range res.Entries {
		keys[normalizeDNKey(entry.DN)] = true
	}

	return keys, nil
}
