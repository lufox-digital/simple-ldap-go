package ldap

import (
	"context"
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
// attribute is defined only together with defines.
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

// defines reports whether the subschema that the root DSE names lists the
// attribute type attr. known is false when the root DSE or the subschema
// cannot be read; defined is then false too. err is set only when ctx, the
// context the probe's searches end with, ended during a read, which is no
// answer about the subschema.
func (p *attributeProbe) defines(ctx context.Context, attr string) (defined, known bool, err error) {
	root, err := p.search(ldap.NewSearchRequest(
		"", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 0, false,
		anyObject, []string{"subschemaSubentry"}, nil,
	))
	if err != nil {
		return false, false, p.contextError(ctx, "read root DSE", err)
	}
	if len(root.Entries) == 0 || root.Entries[0].GetAttributeValue("subschemaSubentry") == "" {
		return false, false, nil
	}
	res, err := p.search(ldap.NewSearchRequest(
		root.Entries[0].GetAttributeValue("subschemaSubentry"), ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 0, false,
		"(objectClass=subschema)", []string{"attributeTypes"}, nil,
	))
	if err != nil {
		return false, false, p.contextError(ctx, "read subschema", err)
	}
	if len(res.Entries) == 0 || len(res.Entries[0].GetAttributeValues("attributeTypes")) == 0 {
		return false, false, nil
	}
	for _, description := range res.Entries[0].GetAttributeValues("attributeTypes") {
		for _, name := range attributeTypeNames(description) {
			if strings.EqualFold(name, attr) {
				return true, true, nil
			}
		}
	}
	return false, true, nil
}

// contextError returns err, wrapped, when ctx has ended, and nil for any
// other failure of a read, which leaves the answer unknown.
func (p *attributeProbe) contextError(ctx context.Context, operation string, err error) error {
	if ctx.Err() == nil {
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
