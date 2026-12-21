package ldap

import (
	"regexp"
	"strings"

	"github.com/go-ldap/ldap/v3"
)

// anyObject is the filter of a base search that reads one entry.
const anyObject = "(objectClass=*)"

// attributeProbe tells an attribute an entry does not hold from one the bound
// account may not read: a search result leaves out both.
type attributeProbe struct {
	search searchFunc
	server string
}

// matchesAbsent reports whether a base search on dn with the filter
// (!(attr=*)) matches. On OpenLDAP it matches only when the bound account may
// search attr and the entry holds none of it; an attribute the server does not
// define makes the filter Undefined there, so it does not match. Other servers
// may evaluate an undefined attribute differently, so a match proves that the
// attribute is defined only together with lookupType.
func (p *attributeProbe) matchesAbsent(dn, attr string) (bool, error) {
	res, err := p.search(ldap.NewSearchRequest(
		dn, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 0, false,
		"(!("+attr+"=*))", []string{"1.1"}, nil,
	))
	if err != nil {
		return false, WrapLDAPError("probe "+attr, p.server, err)
	}
	return len(res.Entries) > 0, nil
}

// lookupType reports whether the subschema that the root DSE names lists the
// attribute type attr. readable is false, and defined with it, when the root
// DSE names no subschema, the subschema shows no attribute types, or the
// server answers the read with noSuchObject or insufficientAccessRights: these
// answers hold for the bound account until the directory changes. Any other
// failed read, such as a busy server, a lost connection or an ended context,
// is returned, since a later call may read the subschema.
func (p *attributeProbe) lookupType(attr string) (defined, readable bool, err error) {
	root, err := p.search(ldap.NewSearchRequest(
		"", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 0, false,
		anyObject, []string{"subschemaSubentry"}, nil,
	))
	if err != nil {
		return false, false, p.readError("read root DSE", err)
	}
	if len(root.Entries) == 0 || root.Entries[0].GetEqualFoldAttributeValue("subschemaSubentry") == "" {
		return false, false, nil
	}
	res, err := p.search(ldap.NewSearchRequest(
		root.Entries[0].GetEqualFoldAttributeValue("subschemaSubentry"), ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 0, false,
		"(objectClass=subschema)", []string{"attributeTypes"}, nil,
	))
	if err != nil {
		return false, false, p.readError("read subschema", err)
	}
	if len(res.Entries) == 0 || len(res.Entries[0].GetEqualFoldAttributeValues("attributeTypes")) == 0 {
		return false, false, nil
	}
	for _, description := range res.Entries[0].GetEqualFoldAttributeValues("attributeTypes") {
		for _, name := range attributeTypeNames(description) {
			if strings.EqualFold(name, attr) {
				return true, true, nil
			}
		}
	}
	return false, true, nil
}

// absentAndDefined reports whether dn provably holds no value of attr: the
// probe (!(attr=*)) matches, and the subschema defines attr, so that a server
// that lets a filter on an undefined attribute match is not read as "holds
// none". When it is not proven, reason says why: the probe did not match
// (AccountLockAttributeNotReadable), the subschema could not be read
// (AccountLockSchemaNotReadable), or it does not define attr
// (AccountLockAttributeNotDefined). The subschema is read only after the probe
// matched.
func (p *attributeProbe) absentAndDefined(dn, attr string) (absent bool, reason AccountLockUnknownReason, err error) {
	matched, err := p.matchesAbsent(dn, attr)
	if err != nil {
		return false, AccountLockReasonNone, err
	}
	if !matched {
		return false, AccountLockAttributeNotReadable, nil
	}
	defined, readable, err := p.lookupType(attr)
	switch {
	case err != nil:
		return false, AccountLockReasonNone, err
	case defined:
		return true, AccountLockReasonNone, nil
	case !readable:
		return false, AccountLockSchemaNotReadable, nil
	default:
		return false, AccountLockAttributeNotDefined, nil
	}
}

// readError returns nil for a refusal that is definite for the bound account
// (noSuchObject, insufficientAccessRights) and err, wrapped, for every other
// failure.
func (p *attributeProbe) readError(operation string, err error) error {
	if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) || ldap.IsErrorWithCode(err, ldap.LDAPResultInsufficientAccessRights) {
		return nil
	}
	return WrapLDAPError(operation, p.server, err)
}

// attributeTypeNamePattern finds the NAME of an attribute type description
// (RFC 4512 section 4.1.2): one quoted name, or a list of them in parentheses.
var attributeTypeNamePattern = regexp.MustCompile(`\bNAME\s+(?:'([^']*)'|\(([^)]*)\))`)

// attributeTypeNames returns the names an attribute type description gives.
func attributeTypeNames(description string) []string {
	m := attributeTypeNamePattern.FindStringSubmatch(description)
	switch {
	case m == nil:
		return nil
	case m[1] != "":
		return []string{m[1]}
	}
	var names []string
	for _, field := range strings.Fields(m[2]) {
		if name := strings.Trim(field, "'"); name != "" {
			names = append(names, name)
		}
	}
	return names
}
