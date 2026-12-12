package ldap

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Active Directory ranges every multi-valued attribute above MaxValRange, not
// only member: a user, computer or group in more groups than that gets
// "memberOf;range=0-1499". The tests below drive every finder that maps
// memberOf (Group.MemberOf, User.Groups, Computer.Groups) against the fake
// server of ranged_attributes_test.go.

// rangingDirectory answers like Active Directory for any attribute it holds:
// more values than maxValRange come back as "<name>;range=<low>-<high>", and a
// request for "<name>;range=<low>-*" returns the next chunk. It does not
// evaluate filters: a subtree search returns every entry.
type rangingDirectory struct {
	maxValRange int
	entries     map[string]map[string][]string // DN -> attribute -> values
}

func (d rangingDirectory) handle(req fakeSearch) fakeResult {
	var dns []string
	if req.scope == int64(ldap.ScopeBaseObject) {
		if _, ok := d.entries[req.base]; ok {
			dns = []string{req.base}
		}
	} else {
		for dn := range d.entries {
			dns = append(dns, dn)
		}
		sort.Strings(dns)
	}

	var result fakeResult
	for _, dn := range dns {
		result.entries = append(result.entries, d.entry(dn, req.attributes))
	}
	return result
}

func (d rangingDirectory) entry(dn string, requested []string) fakeEntry {
	e := fakeEntry{dn: dn}
	for _, attribute := range requested {
		base, options, hasOptions := strings.Cut(attribute, ";")
		name, values, ok := d.lookup(dn, base)
		switch {
		case !ok:
		case !hasOptions && len(values) <= d.maxValRange:
			e.attrs = append(e.attrs, fakeAttr{name: name, values: values})
		case !hasOptions:
			// MS-ADTS 3.1.1.3.1.3.3: the attribute without the range option and
			// with no values, followed by the first range.
			e.attrs = append(e.attrs, fakeAttr{name: name}, d.chunk(name, values, 0))
		case strings.HasPrefix(options, "range="):
			lowText, _, _ := strings.Cut(strings.TrimPrefix(options, "range="), "-")
			low, _ := strconv.Atoi(lowText)
			e.attrs = append(e.attrs, d.chunk(name, values, low))
		}
	}
	return e
}

func (d rangingDirectory) lookup(dn, attribute string) (string, []string, bool) {
	for name, values := range d.entries[dn] {
		if strings.EqualFold(name, attribute) {
			return name, values, true
		}
	}
	return "", nil, false
}

func (d rangingDirectory) chunk(name string, values []string, low int) fakeAttr {
	if low >= len(values) {
		return fakeAttr{name: fmt.Sprintf("%s;range=%d-*", name, low)}
	}
	high := min(low+d.maxValRange, len(values)) - 1
	if high == len(values)-1 {
		return fakeAttr{name: fmt.Sprintf("%s;range=%d-*", name, low), values: values[low:]}
	}
	return fakeAttr{name: fmt.Sprintf("%s;range=%d-%d", name, low, high), values: values[low : high+1]}
}

func groupDNs(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("CN=group%04d,OU=Groups,DC=example,DC=com", i)
	}
	return out
}

const (
	aliceDN  = "CN=alice,OU=Users,DC=example,DC=com"
	serverDN = "CN=srv01,OU=Computers,DC=example,DC=com"
)

// memberOfPath is one public finder that maps memberOf, with the directory
// entry it reads and how to get the memberOf values from its result.
type memberOfPath struct {
	name string
	dn   string
	// call returns the finder's result as it came back, and the memberOf
	// values it carries when err is nil.
	call func(*LDAP) (result any, memberOf []string, err error)
}

// memberOfOf returns result and err as the finder returned them, with the
// memberOf values get reads from result when err is nil.
func memberOfOf[T any](result T, err error, get func(T) []string) (any, []string, error) {
	if err != nil {
		return result, nil, err
	}
	return result, get(result), nil
}

// soleGroup, soleUser and soleComputer read memberOf from a list result that
// must hold exactly the one directory entry.
func soleGroup(groups []Group) []string {
	if len(groups) != 1 {
		return nil
	}
	return groups[0].MemberOf
}

func soleUser(users []User) []string {
	if len(users) != 1 {
		return nil
	}
	return users[0].Groups
}

func soleComputer(computers []Computer) []string {
	if len(computers) != 1 {
		return nil
	}
	return computers[0].Groups
}

func groupMemberOf(g *Group) []string     { return g.MemberOf }
func userGroups(u *User) []string         { return u.Groups }
func computerGroups(c *Computer) []string { return c.Groups }

func memberOfPaths() []memberOfPath {
	return []memberOfPath{
		{name: "FindGroupByDN", dn: bigGroupDN, call: func(c *LDAP) (any, []string, error) {
			g, err := c.FindGroupByDN(bigGroupDN)
			return memberOfOf(g, err, groupMemberOf)
		}},
		{name: "FindGroups", dn: bigGroupDN, call: func(c *LDAP) (any, []string, error) {
			groups, err := c.FindGroups()
			return memberOfOf(groups, err, soleGroup)
		}},
		{name: "FindUserByDN", dn: aliceDN, call: func(c *LDAP) (any, []string, error) {
			u, err := c.FindUserByDN(aliceDN)
			return memberOfOf(u, err, userGroups)
		}},
		{name: "FindUserBySAMAccountName", dn: aliceDN, call: func(c *LDAP) (any, []string, error) {
			u, err := c.FindUserBySAMAccountName("alice")
			return memberOfOf(u, err, userGroups)
		}},
		{name: "FindUserByMail", dn: aliceDN, call: func(c *LDAP) (any, []string, error) {
			u, err := c.FindUserByMail("alice@example.com")
			return memberOfOf(u, err, userGroups)
		}},
		{name: "FindUsers", dn: aliceDN, call: func(c *LDAP) (any, []string, error) {
			users, err := c.FindUsers()
			return memberOfOf(users, err, soleUser)
		}},
		{name: "FindComputerByDN", dn: serverDN, call: func(c *LDAP) (any, []string, error) {
			cm, err := c.FindComputerByDN(serverDN)
			return memberOfOf(cm, err, computerGroups)
		}},
		{name: "FindComputerBySAMAccountName", dn: serverDN, call: func(c *LDAP) (any, []string, error) {
			cm, err := c.FindComputerBySAMAccountName("srv01")
			return memberOfOf(cm, err, computerGroups)
		}},
		{name: "FindComputers", dn: serverDN, call: func(c *LDAP) (any, []string, error) {
			computers, err := c.FindComputers()
			return memberOfOf(computers, err, soleComputer)
		}},
	}
}

// directoryWith holds one entry, dn, in the given number of groups.
func directoryWith(dn string, groups int) rangingDirectory {
	cn, _, _ := strings.Cut(strings.TrimPrefix(dn, "CN="), ",")
	return rangingDirectory{
		maxValRange: 10,
		entries: map[string]map[string][]string{dn: {
			"cn":       {cn},
			"memberOf": groupDNs(groups),
		}},
	}
}

func TestMemberOfRanges_EveryReadPath(t *testing.T) {
	t.Parallel()

	for _, path := range memberOfPaths() {
		t.Run(path.name, func(t *testing.T) {
			t.Parallel()

			server := newFakeLDAPServer(t, directoryWith(path.dn, 25).handle)
			client := newFakeClient(t, server, nil)

			_, memberOf, err := path.call(client)
			require.NoError(t, err)
			assert.Equal(t, groupDNs(25), memberOf)

			searches := server.recorded()
			require.Len(t, searches, 3)
			assert.Equal(t, []string{"memberOf;range=10-*"}, searches[1].attributes)
			assert.Equal(t, []string{"memberOf;range=20-*"}, searches[2].attributes)
			// Every range on the connection that returned the first one.
			assert.Equal(t, searches[0].conn, searches[1].conn)
			assert.Equal(t, searches[0].conn, searches[2].conn)
		})
	}
}

func TestMemberOfRanges_PlainNeedsNoFollowUp(t *testing.T) {
	t.Parallel()

	for _, path := range memberOfPaths() {
		t.Run(path.name, func(t *testing.T) {
			t.Parallel()

			server := newFakeLDAPServer(t, directoryWith(path.dn, 10).handle)
			client := newFakeClient(t, server, nil)

			_, memberOf, err := path.call(client)
			require.NoError(t, err)
			assert.Equal(t, groupDNs(10), memberOf)
			assert.Len(t, server.recorded(), 1, "a plain memberOf attribute must not cause a follow-up search")
		})
	}
}

func TestMemberOfRanges_ErrorFailsTheCall(t *testing.T) {
	t.Parallel()

	answers := []struct {
		name  string
		attrs []fakeAttr
	}{
		{name: "range starts elsewhere", attrs: []fakeAttr{{name: "memberOf;range=5-*", values: []string{"x"}}}},
		{name: "no form of the attribute"},
	}

	for _, answer := range answers {
		for _, path := range memberOfPaths() {
			t.Run(answer.name+"/"+path.name, func(t *testing.T) {
				t.Parallel()

				dir := directoryWith(path.dn, 25)
				server := newFakeLDAPServer(t, func(req fakeSearch) fakeResult {
					if len(req.attributes) == 1 && req.attributes[0] == "memberOf;range=10-*" {
						return fakeResult{entries: []fakeEntry{{dn: path.dn, attrs: answer.attrs}}}
					}
					return dir.handle(req)
				})
				client := newFakeClient(t, server, nil)

				result, _, err := path.call(client)
				require.ErrorIs(t, err, errAttributeRange, "a failed follow-up must not come back as a short group list")
				assert.Nil(t, result)
			})
		}
	}
}

// FindUserBySAMAccountName retries with a uid filter when the
// sAMAccountName search finds nothing on a server not configured as Active
// Directory; the retry completes memberOf ranges as well.
func TestFindUserBySAMAccountName_UIDFallbackFollowsMemberOfRanges(t *testing.T) {
	t.Parallel()

	dir := directoryWith(aliceDN, 25)
	subtreeSearches := 0
	server := newFakeLDAPServer(t, func(req fakeSearch) fakeResult {
		if req.scope == int64(ldap.ScopeWholeSubtree) {
			subtreeSearches++
			if subtreeSearches == 1 {
				return fakeResult{} // the sAMAccountName filter finds nothing
			}
		}
		return dir.handle(req)
	})
	client, err := New(Config{
		Server: server.url(),
		BaseDN: "DC=example,DC=com",
	}, "CN=admin,DC=example,DC=com", "secret")
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })

	user, err := client.FindUserBySAMAccountName("alice")
	require.NoError(t, err)
	assert.Equal(t, groupDNs(25), user.Groups)
	assert.Len(t, server.recorded(), 4, "two subtree searches and two follow-ups")
}

func TestFindGroupByDN_MemberAndMemberOfRanged(t *testing.T) {
	t.Parallel()

	server := newFakeLDAPServer(t, rangingDirectory{
		maxValRange: 10,
		entries: map[string]map[string][]string{bigGroupDN: {
			"cn":       {"big"},
			"member":   memberDNs(25),
			"memberOf": groupDNs(15),
		}},
	}.handle)
	client := newFakeClient(t, server, nil)

	group, err := client.FindGroupByDN(bigGroupDN)
	require.NoError(t, err)
	assert.Equal(t, memberDNs(25), group.Members)
	assert.Equal(t, groupDNs(15), group.MemberOf)

	var followUps [][]string
	for _, s := range server.recorded()[1:] {
		followUps = append(followUps, s.attributes)
	}
	assert.Equal(t, [][]string{{"member;range=10-*"}, {"member;range=20-*"}, {"memberOf;range=10-*"}}, followUps)
	assert.Len(t, searchConns(server, bigGroupDN), 1)
}
