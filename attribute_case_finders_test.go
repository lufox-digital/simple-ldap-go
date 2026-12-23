//go:build !integration

package ldap

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// caseTestValues holds the values of the attributes that are parsed; every
// other attribute gets its own name as the value.
var caseTestValues = map[string]string{
	"userAccountControl":                  "514",
	"lastLogonTimestamp":                  "134000000000000000",
	"accountExpires":                      "134100000000000000",
	"pwdLastSet":                          "0",
	"lockoutTime":                         "134200000000000000",
	"msDS-UserPasswordExpiryTimeComputed": "134300000000000000",
	"pwdChangedTime":                      "20260101000000Z",
	"adminCount":                          "1",
	"whenCreated":                         "20260102000000.0Z",
	"whenChanged":                         "20260103000000.0Z",
	"groupType":                           "-2147483646",
}

// caseTestEntry returns an entry that holds names. The attributes for which
// upper is true carry their name in upper case.
func caseTestEntry(names []string, upper func(name string) bool) fakeEntry {
	entry := fakeEntry{dn: "CN=x,DC=example,DC=com"}
	for _, name := range names {
		value, ok := caseTestValues[name]
		if !ok {
			value = "value of " + name
		}
		if upper(name) {
			name = strings.ToUpper(name)
		}
		entry.attrs = append(entry.attrs, fakeAttr{name: name, values: []string{value}})
	}
	return entry
}

func ldapEntry(e fakeEntry) *ldap.Entry {
	entry := &ldap.Entry{DN: e.dn}
	for _, a := range e.attrs {
		entry.Attributes = append(entry.Attributes, ldap.NewEntryAttribute(a.name, a.values))
	}
	return entry
}

// TestObjectsFromEntry_AttributeNamesAreCaseInsensitive: every attribute the
// finders request is read whatever case the server returns its name in. Each
// attribute is also left out once, so that one the object does not depend on
// cannot pass unnoticed.
func TestObjectsFromEntry_AttributeNamesAreCaseInsensitive(t *testing.T) {
	t.Parallel()

	without := func(names []string, drop ...string) []string {
		return slices.DeleteFunc(slices.Clone(names), func(n string) bool { return slices.Contains(drop, n) })
	}
	user := func(e *ldap.Entry) (any, error) { return userFromEntry(e) }
	computer := func(e *ldap.Entry) (any, error) { return computerFromEntry(e) }
	group := func(e *ldap.Entry) (any, error) { return groupFromEntry(e), nil }

	for name, tt := range map[string]struct {
		from   func(*ldap.Entry) (any, error)
		names  []string
		unused []string // read only in another case below
	}{
		"Active Directory user":     {user, userFields, []string{"uid"}},
		"OpenLDAP user":             {user, without(userFields, "userAccountControl"), []string{"sAMAccountName"}},
		"OpenLDAP user without uid": {user, without(userFields, "userAccountControl", "uid"), []string{"sAMAccountName"}},
		"group":                     {group, groupFields, nil},
		"Active Directory computer": {computer, computerFields, nil},
		"OpenLDAP computer":         {computer, without(computerFields, "userAccountControl"), []string{"sAMAccountName"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			build := func(names []string, upper func(string) bool) any {
				object, err := tt.from(ldapEntry(caseTestEntry(names, upper)))
				require.NoError(t, err)
				return object
			}
			none := func(string) bool { return false }
			want := build(tt.names, none)
			for _, attr := range tt.names {
				got := build(tt.names, func(n string) bool { return n == attr })
				assert.Equal(t, want, got, "%s in upper case", attr)
				if !slices.Contains(tt.unused, attr) {
					assert.NotEqual(t, want, build(without(tt.names, attr), none), "the object shows %s", attr)
				}
			}
		})
	}
}

// TestFinders_AttributeNamesAreCaseInsensitive runs the reads that go through
// a client against a server that returns every attribute name in upper case.
func TestFinders_AttributeNamesAreCaseInsensitive(t *testing.T) {
	t.Parallel()

	const dn = "CN=x,DC=example,DC=com"
	client := func(t *testing.T, names ...string) (*LDAP, *fakeLDAPServer) {
		server := newFakeLDAPServer(t, func(fakeSearch) fakeResult {
			return fakeResult{entries: []fakeEntry{caseTestEntry(names, func(string) bool { return true })}}
		})
		server.onModify(func(fakeModify) int64 { return ldap.LDAPResultSuccess })
		return newFakeClient(t, server, nil), server
	}

	t.Run("user", func(t *testing.T) {
		t.Parallel()
		c, _ := client(t, userFields...)
		user, err := c.FindUserByDN(dn)
		require.NoError(t, err)
		assert.Equal(t, "value of sAMAccountName", user.SAMAccountName)
		assert.False(t, user.Enabled)
		users, err := c.FindUsers()
		require.NoError(t, err)
		require.Len(t, users, 1)
		assert.Equal(t, *user, users[0])
	})

	t.Run("group members", func(t *testing.T) {
		t.Parallel()
		c, _ := client(t, "member", "memberUid", "uniqueMember")
		var members []string
		for member, err := range c.GroupMembersIter(context.Background(), dn) {
			require.NoError(t, err)
			members = append(members, member)
		}
		assert.Equal(t, []string{"value of member", "value of memberUid", "value of uniqueMember"}, members)
	})

	t.Run("enable user", func(t *testing.T) {
		t.Parallel()
		c, server := client(t, "userAccountControl")
		require.NoError(t, c.EnableUser(dn))
		require.Equal(t, []fakeModify{{dn: dn, changes: []fakeChange{
			{operation: ldap.ReplaceAttribute, attribute: "userAccountControl", values: []string{"512"}},
		}}}, server.recordedModifies())
	})
}
