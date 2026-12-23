//go:build !integration

package ldap

import (
	"context"
	"fmt"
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

// TestPasswordExpiryFor_LoopNeedsFewConnections: calls for many users reuse
// the answers about policies and policy names, also negative ones; without a
// pool every request that is not saved dials and binds.
func TestPasswordExpiryFor_LoopNeedsFewConnections(t *testing.T) {
	t.Parallel()

	const refusedDN, missingDN = "cn=refused,dc=example,dc=com", "cn=missing,dc=example,dc=com"
	dir := expiryDirectory{
		policies: map[string][]fakeAttr{defaultPolicyDN: maxAgeAttr("3600")},
		answers: map[string]fakeResult{
			refusedDN: {resultCode: ldap.LDAPResultInsufficientAccessRights},
			missingDN: {resultCode: ldap.LDAPResultNoSuchObject, matchedDN: "dc=example,dc=com"},
		},
	}
	for i := range 200 {
		dir.users = append(dir.users, fmt.Sprintf("uid=u%03d,ou=people,dc=example,dc=com", i))
	}

	for name, tt := range map[string]struct {
		policyDN string
		hidden   []string
		want     string
		max      int
	}{
		"unreadable policy": {policyDN: refusedDN, want: "unknown", max: 1},
		"missing policy":    {policyDN: missingDN, want: "never-expires", max: 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			dir := dir
			dir.hidden = tt.hidden
			client, server := dir.client(t)
			before := server.connections()
			for _, dn := range dir.users {
				user := changedUser(dn)
				user.PasswordPolicyDN = tt.policyDN
				got, err := client.PasswordExpiryFor(context.Background(), user)
				require.NoError(t, err)
				require.Equal(t, tt.want, got.Status.String(), dn)
			}
			assert.LessOrEqual(t, server.connections()-before, tt.max)
		})
	}
}

// connections returns the number of connections accepted so far.
func (s *fakeLDAPServer) connections() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.conns
}

// TestPasswordExpiryFor_ContextErrorsMatchBothNames: an ended context matches
// the standard error and the library's own, whichever request it ends.
func TestPasswordExpiryFor_ContextErrorsMatchBothNames(t *testing.T) {
	t.Parallel()

	for name, silent := range map[string]func(fakeSearch) bool{
		"policy read":     func(req fakeSearch) bool { return req.base == defaultPolicyDN && req.filter == anyObject },
		"pwdMaxAge probe": func(req fakeSearch) bool { return req.base == defaultPolicyDN && req.filter != anyObject },
	} {
		for _, cancelled := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, cancelled=%v", name, cancelled), func(t *testing.T) {
				t.Parallel()

				dir := expiryDirectory{users: []string{governedUserDN}, policies: map[string][]fakeAttr{defaultPolicyDN: {}}}
				ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
				defer cancel()
				block := make(chan struct{})
				client := newFakeOpenLDAPClient(t, newFakeLDAPServer(t, func(req fakeSearch) fakeResult {
					if silent(req) {
						if cancelled {
							cancel()
						}
						<-block
					}
					return dir.handle(req)
				}))
				client.config.PasswordPolicyDN = defaultPolicyDN
				t.Cleanup(func() { close(block) }) // runs before the client's cleanup

				_, err := client.PasswordExpiryFor(ctx, changedUser(governedUserDN))
				if cancelled {
					require.ErrorIs(t, err, context.Canceled)
					require.ErrorIs(t, err, ErrContextCancelled)
					return
				}
				require.ErrorIs(t, err, context.DeadlineExceeded)
				require.ErrorIs(t, err, ErrContextDeadlineExceeded)
			})
		}
	}
}
