//go:build !integration

package ldap

import (
	"context"
	"errors"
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
		if req.scope == ldap.ScopeBaseObject && !strings.EqualFold(req.base, dn) {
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

// TestPasswordExpiryFor_HiddenPolicyName: the default policy governs a user
// only when the entry provably names no other policy.
func TestPasswordExpiryFor_HiddenPolicyName(t *testing.T) {
	t.Parallel()

	dir := expiryDirectory{users: []string{governedUserDN}, policies: map[string][]fakeAttr{defaultPolicyDN: maxAgeAttr("0")}}

	client, _ := dir.client(t)
	got, err := client.PasswordExpiryFor(context.Background(), changedUser(governedUserDN))
	require.NoError(t, err)
	assert.Equal(t, "never-expires", got.Status.String(), "the entry provably names no policy")

	dir.hidden = dir.users
	client, _ = dir.client(t)
	got, err = client.PasswordExpiryFor(context.Background(), changedUser(governedUserDN))
	require.NoError(t, err)
	assert.Equal(t, "unknown", got.Status.String(), "the entry may name another policy")
	assert.Equal(t, "policy-subentry-not-readable", got.Reason.String())
}

// TestPasswordExpiryFor_PolicyNameEdges covers the answers about
// pwdPolicySubentry beside a plain yes and no.
func TestPasswordExpiryFor_PolicyNameEdges(t *testing.T) {
	t.Parallel()

	refused := fakeResult{resultCode: ldap.LDAPResultInsufficientAccessRights}
	gone := fakeResult{resultCode: ldap.LDAPResultNoSuchObject}
	for name, answer := range map[string]fakeResult{"refused": refused, "gone": gone} {
		dir := expiryDirectory{answers: map[string]fakeResult{governedUserDN: answer}}
		client, _ := dir.client(t)
		got, err := client.PasswordExpiryFor(context.Background(), changedUser(governedUserDN))
		require.NoError(t, err, name)
		assert.Equal(t, PasswordExpiryPolicySubentryNotReadable, got.Reason, name)
	}

	busy := expiryDirectory{answers: map[string]fakeResult{governedUserDN: {resultCode: ldap.LDAPResultBusy}}}
	client, _ := busy.client(t)
	_, err := client.PasswordExpiryFor(context.Background(), changedUser(governedUserDN))
	require.True(t, ldap.IsErrorWithCode(err, ldap.LDAPResultBusy), "got %v", err)

	noDefault := expiryDirectory{users: []string{governedUserDN}}
	client, _ = noDefault.client(t)
	client.config.PasswordPolicyDN = ""
	got, err := client.PasswordExpiryFor(context.Background(), changedUser(governedUserDN))
	require.NoError(t, err)
	assert.Equal(t, PasswordExpiryNoPolicy, got.Reason)
}

// TestUsersWithExpiringPasswords_HiddenPolicyName: a user whose
// pwdPolicySubentry is hidden is named in the error, and the scan proves all
// users with one search.
func TestUsersWithExpiringPasswords_HiddenPolicyName(t *testing.T) {
	t.Parallel()

	dir := expiryDirectory{policies: map[string][]fakeAttr{defaultPolicyDN: maxAgeAttr("3600")}}
	for i := range 50 {
		dir.users = append(dir.users, fmt.Sprintf("uid=u%02d,ou=people,dc=example,dc=com", i))
	}
	dir.hidden = dir.users[:20]
	client, server := dir.client(t)

	got, err := client.UsersWithExpiringPasswords(context.Background(), time.Hour)
	require.ErrorIs(t, err, ErrPasswordPolicyNotReadable)
	var unresolved *UnresolvedExpiryError
	require.True(t, errors.As(err, &unresolved))
	assert.Len(t, unresolved.Users, 20)
	assert.Equal(t, "policy-subentry-not-readable", unresolved.Users[0].Expiry.Reason.String())
	assert.Len(t, got, 30)
	assert.Len(t, server.recorded(), 3, "the users, the proof and the policy")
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
// the answers about a policy, also negative ones; without a pool every request
// that is not saved dials and binds.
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
		want     string
		max      int
	}{
		"unreadable policy": {policyDN: refusedDN, want: "unknown", max: 1},
		"missing policy":    {policyDN: missingDN, want: "never-expires", max: 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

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

// TestUsersWithExpiringPasswords_SimilarDNs: an escaped comma in a value does
// not make two users one, so the proof for one never answers for the other.
func TestUsersWithExpiringPasswords_SimilarDNs(t *testing.T) {
	t.Parallel()

	const plain, escaped = "uid=mix00000,ou=people,dc=example,dc=com", "uid=mix00000\\,ou\\3Dpeople,dc=example,dc=com"
	dir := expiryDirectory{
		users:    []string{plain, escaped},
		hidden:   []string{plain},
		policies: map[string][]fakeAttr{defaultPolicyDN: maxAgeAttr("0")},
	}
	client, _ := dir.client(t)

	_, err := client.UsersWithExpiringPasswords(context.Background(), time.Hour)
	var unresolved *UnresolvedExpiryError
	require.True(t, errors.As(err, &unresolved), "got %v", err)
	require.Len(t, unresolved.Users, 1)
	assert.Equal(t, plain, unresolved.Users[0].User.DN())
}

// TestPasswordExpiryFor_AsksForOneUser: a call reads the one user it is asked
// about, however many calls came before it.
func TestPasswordExpiryFor_AsksForOneUser(t *testing.T) {
	t.Parallel()

	dir := expiryDirectory{policies: map[string][]fakeAttr{defaultPolicyDN: maxAgeAttr("3600")}}
	for i := range 20 {
		dir.users = append(dir.users, fmt.Sprintf("uid=u%02d,ou=people,dc=example,dc=com", i))
	}
	client, server := dir.client(t)
	for _, dn := range dir.users {
		_, err := client.PasswordExpiryFor(context.Background(), changedUser(dn))
		require.NoError(t, err)
	}
	for _, s := range server.recorded() {
		assert.Equal(t, int64(ldap.ScopeBaseObject), s.scope, "search of %s", s.base)
	}
	assert.Len(t, server.recorded(), len(dir.users)+1, "one request per user and one for the policy")
}

// TestPasswordExpiriesFor: the results are in the order of the users, and one
// search answers for all users without a visible policy name.
func TestPasswordExpiriesFor(t *testing.T) {
	t.Parallel()

	const refusedDN, outsideDN = "cn=refused,dc=example,dc=com", "uid=outside,dc=other"
	dir := expiryDirectory{
		policies: map[string][]fakeAttr{defaultPolicyDN: maxAgeAttr("0")},
		answers: map[string]fakeResult{
			refusedDN: {resultCode: ldap.LDAPResultInsufficientAccessRights},
			outsideDN: {entries: []fakeEntry{{dn: outsideDN}}},
		},
	}
	var users []User
	var want []PasswordExpiry
	add := func(user *User, expiry PasswordExpiry) {
		users, want = append(users, *user), append(want, expiry)
	}
	unknown := func(reason PasswordExpiryUnknownReason) PasswordExpiry {
		return PasswordExpiry{Status: PasswordExpiryUnknown, Reason: reason}
	}
	never := PasswordExpiry{Status: PasswordNeverExpires}
	for i := range 60 {
		dn := fmt.Sprintf("uid=u%02d,ou=people,dc=example,dc=com", i)
		dir.users = append(dir.users, dn)
		if i%3 == 0 {
			dir.hidden = append(dir.hidden, dn)
			add(changedUser(dn), unknown(PasswordExpiryPolicySubentryNotReadable))
			continue
		}
		add(changedUser(dn), never)
	}
	refused := changedUser(dir.users[0])
	refused.PasswordPolicyDN = refusedDN
	add(refused, unknown(PasswordExpiryPolicyNotReadable))
	add(&User{}, unknown(PasswordExpiryNotReported))
	add(changedUser(""), unknown(PasswordExpiryPolicySubentryNotReadable))
	add(changedUser("no dn"), unknown(PasswordExpiryPolicySubentryNotReadable))
	add(changedUser(outsideDN), never) // the search does not look there
	client, server := dir.client(t)

	got, err := client.PasswordExpiriesFor(context.Background(), users)
	require.NoError(t, err)
	assert.Equal(t, want, got)
	assert.Len(t, server.recorded(), 5, "the search, two policies and the two users it does not cover")

	got, err = client.PasswordExpiriesFor(context.Background(), nil)
	require.NoError(t, err)
	assert.Empty(t, got)
	assert.Len(t, server.recorded(), 5, "no user, no request")
}

// TestPasswordExpiriesFor_Errors: a refused search and an ended context are
// errors without results.
func TestPasswordExpiriesFor_Errors(t *testing.T) {
	t.Parallel()

	refusing := expiryDirectory{
		policies: map[string][]fakeAttr{defaultPolicyDN: maxAgeAttr("0")},
		answers:  map[string]fakeResult{"dc=example,dc=com": {resultCode: ldap.LDAPResultSizeLimitExceeded}},
	}
	client, server := refusing.client(t)
	users := []User{*changedUser(governedUserDN), *changedUser("uid=ben,ou=people,dc=example,dc=com")}
	got, err := client.PasswordExpiriesFor(context.Background(), users)
	require.True(t, ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded), "got %v", err)
	assert.Nil(t, got)
	assert.Len(t, server.recorded(), 1, "no request per user")

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	got, err = client.PasswordExpiriesFor(ctx, users)
	require.ErrorIs(t, err, context.Canceled)
	require.ErrorIs(t, err, ErrContextCancelled)
	assert.Nil(t, got)
}

// TestPasswordExpiriesFor_ActiveDirectory: the entries alone decide.
func TestPasswordExpiriesFor_ActiveDirectory(t *testing.T) {
	t.Parallel()

	client := &LDAP{config: &Config{IsActiveDirectory: true}}
	got, err := client.PasswordExpiriesFor(context.Background(), []User{{PasswordExpiresAt: -1}, {MustChangePassword: true}})
	require.NoError(t, err)
	assert.Equal(t, []PasswordExpiry{{Status: PasswordNeverExpires}, {Status: PasswordMustChange}}, got)
}

func TestEntryKey(t *testing.T) {
	t.Parallel()

	key := func(dn string) string {
		parsed, err := ldap.ParseDN(dn)
		require.NoError(t, err, dn)
		return entryKey(parsed)
	}
	for _, same := range [][2]string{
		{"UID=anna, OU=people,dc=example", "uid=anna,ou=people,dc=example"},
		{`uid=a\,b,dc=example`, `uid=a\2Cb,dc=example`},
	} {
		assert.Equal(t, key(same[0]), key(same[1]), "%q", same)
	}
	for _, different := range [][2]string{
		{`uid=mix00000,ou=people,dc=example`, `uid=mix00000\,ou\3Dpeople,dc=example`},
		{`uid=a+cn=b,dc=example`, `uid=a\+cn\3Db,dc=example`},
		{`uid=a+cn=b,dc=example`, `uid=a,cn=b,dc=example`},
		{`uid=a\\,dc=b`, `uid=a\\\,dc\3Db`},
		{"uid=anna,dc=example", "uid=Anna,dc=example"},
	} {
		assert.NotEqual(t, key(different[0]), key(different[1]), "%q", different)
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
		"policy name probe": func(req fakeSearch) bool { return req.base == governedUserDN },
		"policy read":       func(req fakeSearch) bool { return req.base == defaultPolicyDN && req.filter == anyObject },
		"pwdMaxAge probe":   func(req fakeSearch) bool { return req.base == defaultPolicyDN && req.filter != anyObject },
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
