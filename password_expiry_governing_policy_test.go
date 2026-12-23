//go:build !integration

package ldap

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	governedUserDN  = "uid=anna,ou=people,dc=example,dc=com"
	defaultPolicyDN = "cn=default,dc=example,dc=com"
	noPolicyName    = "(!(pwdPolicySubentry=*))"
)

// expiryDirectory is a directory of users whose entries show no
// pwdPolicySubentry, and of the policies they may be governed by.
type expiryDirectory struct {
	users    []string              // the DNs of the users
	hidden   []string              // the users whose pwdPolicySubentry the bound account may not search
	policies map[string][]fakeAttr // the policies the bound account may read
	answers  map[string]fakeResult // the answers for other base DNs
	named    map[string]string     // the visible pwdPolicySubentry of a user
}

func (d expiryDirectory) handle(req fakeSearch) fakeResult {
	if attrs, ok := d.policies[req.base]; ok {
		return fakeResult{entries: []fakeEntry{{dn: req.base, attrs: attrs}}}
	}
	if answer, ok := d.answers[req.base]; ok {
		return answer
	}
	res := fakeResult{}
	for _, dn := range d.users {
		if req.scope == ldap.ScopeBaseObject && req.base != dn {
			continue
		}
		if strings.Contains(req.filter, noPolicyName) && (slices.Contains(d.hidden, dn) || d.named[dn] != "") {
			continue
		}
		uid := strings.TrimPrefix(strings.Split(dn, ",")[0], "uid=")
		attrs := []fakeAttr{
			{name: "cn", values: []string{uid}},
			{name: "uid", values: []string{uid}},
			{name: "pwdChangedTime", values: []string{"20260101000000Z"}},
		}
		if policy := d.named[dn]; policy != "" {
			attrs = append(attrs, fakeAttr{name: "pwdPolicySubentry", values: []string{policy}})
		}
		res.entries = append(res.entries, fakeEntry{dn: dn, attrs: attrs})
	}
	return res
}

// client returns a client for d with defaultPolicyDN as the default policy.
func (d expiryDirectory) client(t *testing.T) (*LDAP, *fakeLDAPServer) {
	t.Helper()
	server := newFakeLDAPServer(t, d.handle)
	client := newFakeOpenLDAPClient(t, server)
	client.config.PasswordPolicyDN = defaultPolicyDN
	return client, server
}

func maxAgeAttr(value string) []fakeAttr {
	return []fakeAttr{{name: "pwdMaxAge", values: []string{value}}}
}

// changedUser is a user with a password change time and no visible policy.
func changedUser(dn string) *User {
	return &User{Object: Object{dn: dn}, PwdChangedAt: 1750000000}
}

// TestUsersWithExpiringPasswords_MissingPolicy: the overlay applies no policy
// to a user whose pwdPolicySubentry names an entry that does not exist, so
// the password does not expire and the other users are still reported.
func TestUsersWithExpiringPasswords_MissingPolicy(t *testing.T) {
	t.Parallel()

	const goneDN = "cn=gone,dc=example,dc=com"
	dir := expiryDirectory{
		users:    []string{governedUserDN, "uid=ben,ou=people,dc=example,dc=com"},
		named:    map[string]string{governedUserDN: goneDN},
		policies: map[string][]fakeAttr{defaultPolicyDN: maxAgeAttr("3600")},
		answers:  map[string]fakeResult{goneDN: {resultCode: ldap.LDAPResultNoSuchObject, matchedDN: "dc=example,dc=com"}},
	}
	client, _ := dir.client(t)

	got, err := client.UsersWithExpiringPasswords(context.Background(), time.Hour)
	require.NoError(t, err)
	require.Len(t, got, 1)
	assert.Equal(t, "ben", got[0].User.CN())

	user := changedUser(governedUserDN)
	user.PasswordPolicyDN = goneDN
	expiry, err := client.PasswordExpiryFor(context.Background(), user)
	require.NoError(t, err)
	assert.Equal(t, "never-expires", expiry.Status.String())

	client.config.PasswordPolicyDN = goneDN
	_, err = client.PasswordExpiryFor(context.Background(), changedUser("uid=ben,ou=people,dc=example,dc=com"))
	require.ErrorIs(t, err, ErrPasswordPolicyNotFound, "a missing default policy is a configuration error")
}
