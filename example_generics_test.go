package ldap_test

import (
	"context"
	"errors"
	"fmt"

	goldap "github.com/go-ldap/ldap/v3"
	ldap "github.com/netresearch/simple-ldap-go"
)

// device is a type of the application that the generic functions can search,
// create and modify.
type device struct {
	dn, cn, description string
}

func (d *device) DN() string { return d.dn }
func (d *device) CN() string { return d.cn }

func (d *device) GetObjectClass() string        { return "device" }
func (d *device) GetSearchAttributes() []string { return []string{"cn", "description"} }
func (d *device) FromEntry(entry *goldap.Entry) (*device, error) {
	return &device{
		dn:          entry.DN,
		cn:          entry.GetAttributeValue("cn"),
		description: entry.GetAttributeValue("description"),
	}, nil
}

func (d *device) Validate() error {
	if d.dn == "" || d.cn == "" {
		return errors.New("a device needs a DN and a CN")
	}
	return nil
}

func (d *device) ToAddRequest() (*goldap.AddRequest, error) {
	req := goldap.NewAddRequest(d.dn, nil)
	req.Attribute("objectClass", []string{"device"})
	req.Attribute("cn", []string{d.cn})
	req.Attribute("description", []string{d.description})
	return req, nil
}

func (d *device) GetModifiableAttributes() []string { return []string{"description"} }
func (d *device) ToModifyRequest(changes map[string][]string) (*goldap.ModifyRequest, error) {
	req := goldap.NewModifyRequest(d.dn, nil)
	for name, values := range changes {
		req.Replace(name, values)
	}
	return req, nil
}

// The generic functions work with a type of the application that has the
// methods of Searchable, Creatable and Modifiable.
func Example_genericFunctions() {
	run := func(ctx context.Context, client *ldap.LDAP, baseDN string) error {
		printer := &device{dn: "cn=printer," + baseDN, cn: "printer", description: "ground floor"}
		dn, err := ldap.Create(ctx, client, printer)
		if err != nil {
			return err
		}
		if err := ldap.Modify(ctx, client, printer, map[string][]string{"description": {"first floor"}}); err != nil {
			return err
		}
		found, err := ldap.FindByDN[*device](ctx, client, dn)
		if err != nil {
			return err
		}
		fmt.Println(found.CN(), found.description)

		devices, err := ldap.Search[*device](ctx, client, "(objectClass=device)", baseDN)
		if err != nil {
			return err
		}
		fmt.Println(len(devices))
		return ldap.Delete(ctx, client, printer)
	}
	_ = run // needs a directory
}
