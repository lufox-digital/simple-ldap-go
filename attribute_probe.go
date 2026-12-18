package ldap

import (
	"regexp"
	"strings"

	"github.com/go-ldap/ldap/v3"
)

// attributeProbe tells an attribute an entry does not hold from one the bound
// account may not read: a search result leaves out both.
type attributeProbe struct {
	search searchFunc
	server string
}

// absent reports whether the entry dn provably holds no value of attr. A base
// search with the filter (!(attr=*)) matches only when the bound account may
// search attr and the entry holds none of it. An attribute that the server
// does not define makes the filter Undefined, so it never matches; with
// undefinedIsAbsent such an attribute counts as absent, which the subschema
// decides. When the subschema cannot be read, the attribute is not absent.
func (p *attributeProbe) absent(dn, attr string, undefinedIsAbsent bool) (bool, error) {
	res, err := p.search(ldap.NewSearchRequest(
		dn, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 0, false,
		"(!("+attr+"=*))", []string{"1.1"}, nil,
	))
	if err != nil {
		return false, WrapLDAPError("probe "+attr, p.server, err)
	}
	if len(res.Entries) > 0 {
		return true, nil
	}
	if !undefinedIsAbsent {
		return false, nil
	}
	defined, err := p.definedAttributes()
	if err != nil {
		return false, err
	}
	return defined != nil && !defined[strings.ToLower(attr)], nil
}

// definedAttributes returns the lower-case names of the attribute types in
// the subschema the root DSE names, or nil when it cannot be read.
func (p *attributeProbe) definedAttributes() (map[string]bool, error) {
	root, err := p.search(ldap.NewSearchRequest(
		"", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 0, false,
		anyObject, []string{"subschemaSubentry"}, nil,
	))
	if err != nil {
		return nil, WrapLDAPError("read root DSE", p.server, err)
	}
	if len(root.Entries) == 0 || root.Entries[0].GetAttributeValue("subschemaSubentry") == "" {
		return nil, nil
	}
	res, err := p.search(ldap.NewSearchRequest(
		root.Entries[0].GetAttributeValue("subschemaSubentry"), ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 0, false,
		"(objectClass=subschema)", []string{"attributeTypes"}, nil,
	))
	if err != nil {
		return nil, WrapLDAPError("read subschema", p.server, err)
	}
	if len(res.Entries) == 0 {
		return nil, nil
	}
	types := res.Entries[0].GetAttributeValues("attributeTypes")
	if len(types) == 0 {
		return nil, nil
	}
	defined := make(map[string]bool, len(types))
	for _, description := range types {
		for _, name := range attributeTypeNames(description) {
			defined[strings.ToLower(name)] = true
		}
	}
	return defined, nil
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
