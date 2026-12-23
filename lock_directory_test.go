//go:build !integration

package ldap

import (
	"slices"
	"strconv"
	"strings"

	"github.com/go-ldap/ldap/v3"
)

// lockDirectory answers the searches of AccountLockStateFor and UnlockUser:
// the user entry, the policy, the probes for absent attributes (requested as
// "1.1" with the filter (!(attr=*))), the root DSE and the subschema.
type lockDirectory struct {
	user       []fakeAttr // nil: the user does not exist
	hidden     bool       // the user exists, but its search returns no entry
	unreadable []string   // attributes whose probe does not match
	schema     []string   // attribute types the subschema lists; nil: no subschema
	policy     []fakeAttr // nil: the policy does not exist
	policyCode int64
	matchedDN  string // the matched DN of the noSuchObject for a missing policy
	userParent string // the matched DN of the noSuchObject for a missing user
	userCode   int64  // the answer to the user entry's read when not 0
	probeCode  int64  // the answer to every probe when not 0
	rootCode   int64  // the answer to the root DSE search when not 0
	schemaCode int64  // the answer to the subschema search when not 0
}

const (
	lockUserDN   = "uid=jdoe,ou=people,dc=example,dc=com"
	lockPolicyDN = "cn=lockout,dc=example,dc=com"
	lockSchemaDN = "cn=Subschema"
)

func (d lockDirectory) handle(req fakeSearch) fakeResult {
	if req.base == "" || req.base == lockSchemaDN {
		return d.handleSchema(req)
	}
	switch {
	case req.base == lockPolicyDN && d.policyCode != 0:
		return fakeResult{resultCode: d.policyCode}
	case req.base == lockPolicyDN && d.policy == nil:
		return fakeResult{resultCode: ldap.LDAPResultNoSuchObject, matchedDN: d.matchedDN}
	case req.base == lockUserDN && d.userCode != 0 && req.filter == anyObject:
		return fakeResult{resultCode: d.userCode}
	case req.base == lockUserDN && d.user == nil:
		return fakeResult{resultCode: ldap.LDAPResultNoSuchObject, matchedDN: d.userParent}
	case req.base == lockUserDN && d.hidden:
		return fakeResult{}
	case len(req.attributes) == 1 && req.attributes[0] == "1.1" && d.probeCode != 0:
		return fakeResult{resultCode: d.probeCode}
	case len(req.attributes) == 1 && req.attributes[0] == "1.1":
		attr := strings.TrimSuffix(strings.TrimPrefix(req.filter, "(!("), "=*))")
		if attr == req.filter || slices.Contains(d.unreadable, attr) {
			return fakeResult{}
		}
		return fakeResult{entries: []fakeEntry{{dn: req.base}}}
	case req.base == lockPolicyDN:
		return fakeResult{entries: []fakeEntry{{dn: lockPolicyDN, attrs: d.policy}}}
	default:
		return fakeResult{entries: []fakeEntry{{dn: req.base, attrs: d.user}}}
	}
}

// handleSchema answers the root DSE and the subschema.
func (d lockDirectory) handleSchema(req fakeSearch) fakeResult {
	switch {
	case req.base == "" && d.rootCode != 0:
		return fakeResult{resultCode: d.rootCode}
	case req.base == lockSchemaDN && d.schemaCode != 0:
		return fakeResult{resultCode: d.schemaCode}
	case req.base == "" && d.schema == nil:
		return fakeResult{entries: []fakeEntry{{dn: ""}}}
	case req.base == "":
		return fakeResult{entries: []fakeEntry{{dn: "", attrs: []fakeAttr{{name: "subschemaSubentry", values: []string{lockSchemaDN}}}}}}
	}
	types := make([]string, 0, len(d.schema))
	for i, name := range d.schema {
		types = append(types, "( 1.3.6.1.4.1.42."+strconv.Itoa(i)+" NAME '"+name+"' EQUALITY generalizedTimeMatch )")
	}
	return fakeResult{entries: []fakeEntry{{dn: lockSchemaDN, attrs: []fakeAttr{{name: "attributeTypes", values: types}}}}}
}

// ppolicyTypes are the attribute types of the ppolicy schema the fake
// subschema lists.
var ppolicyTypes = []string{"pwdAccountLockedTime", "pwdAccountTmpLockoutEnd", "pwdPolicySubentry"}
