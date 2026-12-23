package ldap

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// answerFollowUps serves dir, and answers every range follow-up with result.
func answerFollowUps(dir rangingDirectory, result fakeResult) func(fakeSearch) fakeResult {
	p := &pagedDirectory{dir: dir, maxPageSize: 2}
	return func(req fakeSearch) fakeResult {
		switch {
		case len(req.attributes) == 1 && strings.Contains(req.attributes[0], ";range="):
			return result
		case req.paging == nil:
			return dir.handle(req)
		default:
			return p.handle(req)
		}
	}
}

// A failed follow-up costs one entry and is an *AttributeRangeError, which
// names that entry and the attribute and unwraps to the server's error.
func TestSearchIters_FailedFollowUpIsAnAttributeRangeError(t *testing.T) {
	t.Parallel()

	for name, iterate := range entryIterators() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			server := newFakeLDAPServer(t, answerFollowUps(rangedEntries(),
				fakeResult{resultCode: ldap.LDAPResultInsufficientAccessRights}))
			client := newFakeClient(t, server, nil)

			_, errs := drainSteps(iterate(context.Background(), client, subtreeRequest("cn", "member")))
			require.Len(t, errs, 1)
			rangeErr, ok := errors.AsType[*AttributeRangeError](errs[0])
			require.True(t, ok, "got %T: %v", errs[0], errs[0])
			assert.Equal(t, bigGroupDN, rangeErr.DN)
			assert.Equal(t, "member", rangeErr.Attribute)
			assert.True(t, ldap.IsErrorWithCode(errs[0], ldap.LDAPResultInsufficientAccessRights), "got %v", errs[0])
			assert.Equal(t, rangeErr.Err.Error(), errs[0].Error(), "the message is the follow-up's")
		})
	}
}

// An error that ends the iteration is not an *AttributeRangeError, also when
// a follow-up met it: more than that one entry is missing.
func TestSearchIters_ErrorThatEndsTheSearchIsNotAnAttributeRangeError(t *testing.T) {
	t.Parallel()

	for name, iterate := range entryIterators() {
		t.Run("failed search/"+name, func(t *testing.T) {
			t.Parallel()
			server := newFakeLDAPServer(t, func(fakeSearch) fakeResult {
				return fakeResult{resultCode: ldap.LDAPResultInsufficientAccessRights}
			})
			client := newFakeClient(t, server, nil)
			assertEndsWithoutRangeError(t, iterate(context.Background(), client, subtreeRequest("cn", "member")))
		})
		t.Run("lost connection/"+name, func(t *testing.T) {
			t.Parallel()
			server := newFakeLDAPServer(t, answerFollowUps(twoRangedGroups(), fakeResult{resultCode: resultCloseConnection}))
			client := newFakeClient(t, server, nil)
			assertEndsWithoutRangeError(t, iterate(context.Background(), client, subtreeRequest("cn", "member")))
		})
		t.Run("ended context/"+name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			serve := answerFollowUps(twoRangedGroups(), fakeResult{resultCode: ldap.LDAPResultBusy})
			server := newFakeLDAPServer(t, func(req fakeSearch) fakeResult {
				if len(req.attributes) == 1 {
					cancel()
				}
				return serve(req)
			})
			client := newFakeClient(t, server, nil)
			assertEndsWithoutRangeError(t, iterate(ctx, client, subtreeRequest("cn", "member")))
		})
	}
}

func assertEndsWithoutRangeError(t *testing.T, seq func(func(*ldap.Entry, error) bool)) {
	t.Helper()
	steps, errs := drainSteps(seq)
	assert.Equal(t, []string{"error"}, steps)
	require.Len(t, errs, 1)
	_, ok := errors.AsType[*AttributeRangeError](errs[0])
	assert.False(t, ok, "got %v", errs[0])
}
