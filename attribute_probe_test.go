//go:build !integration

package ldap

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestAttributeTypeNames(t *testing.T) {
	t.Parallel()

	tests := map[string][]string{
		"( 1.3.6.1.4.1.42.2.27.8.1.17 NAME 'pwdAccountLockedTime' EQUALITY generalizedTimeMatch )": {"pwdAccountLockedTime"},
		"( 2.5.4.3 NAME ( 'cn' 'commonName' ) SUP name )":                                          {"cn", "commonName"},
		"( 2.5.4.0 DESC 'no name' )":                                                               nil,
	}
	for description, want := range tests {
		assert.Equal(t, want, attributeTypeNames(description), description)
	}
}
