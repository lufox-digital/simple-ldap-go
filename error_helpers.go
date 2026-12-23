package ldap

import (
	"fmt"
)

// Error helper functions to improve consistency and efficiency
// These reduce repetitive error construction patterns across the codebase

// samAccountOperation names, in a connectionError, the functions that take a
// sAMAccountName.
const samAccountOperation = "SAM account"

// connectionError creates a standardized connection error
func connectionError(operation, context string, err error) error {
	return fmt.Errorf("failed to get connection for %s %s: %w", operation, context, err)
}

// builderError is the error of a builder's Build: the errors that its methods
// collected, which errors.Is and errors.As find in it.
type builderError struct {
	kind string
	errs []error
}

func (e *builderError) Error() string {
	return fmt.Sprintf("%s builder validation failed: %v", e.kind, e.errs)
}

func (e *builderError) Unwrap() []error { return e.errs }

// authenticationError creates a standardized authentication error
func authenticationError(operation, identifier string, err error) error {
	ldapErr, ok := err.(*LDAPError)
	if !ok {
		ldapErr = &LDAPError{
			Op:  operation,
			Err: err,
		}
	}
	return fmt.Errorf("authentication failed for %s: %w", identifier, ldapErr)
}
