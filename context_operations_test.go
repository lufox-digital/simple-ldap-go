package ldap

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The tests below call every exported operation that takes a context against a
// server that stops answering, and expect each to end with the context.

const (
	stalledUserDN  = "CN=jdoe,OU=Users,DC=example,DC=com"
	stalledGroupDN = "CN=staff,OU=Groups,DC=example,DC=com"
)

// stallingObject is an LDAPObject for the generic functions.
type stallingObject struct{ dn string }

func (o *stallingObject) DN() string                    { return o.dn }
func (o *stallingObject) CN() string                    { return "" }
func (o *stallingObject) GetObjectClass() string        { return "person" }
func (o *stallingObject) GetSearchAttributes() []string { return []string{"cn", "member"} }
func (o *stallingObject) FromEntry(entry *ldap.Entry) (*stallingObject, error) {
	return &stallingObject{dn: entry.DN}, nil
}
func (o *stallingObject) ToAddRequest() (*ldap.AddRequest, error) {
	return ldap.NewAddRequest(o.dn, nil), nil
}
func (o *stallingObject) Validate() error                   { return nil }
func (o *stallingObject) GetModifiableAttributes() []string { return []string{"mail"} }
func (o *stallingObject) ToModifyRequest(changes map[string][]string) (*ldap.ModifyRequest, error) {
	req := ldap.NewModifyRequest(o.dn, nil)
	for name, values := range changes {
		req.Replace(name, values)
	}
	return req, nil
}

// contextOperation is one exported operation.
type contextOperation struct {
	name string
	// ad makes the client one for Active Directory.
	ad bool
	// matchesBoth marks a read whose error of an ended context matches the
	// standard error and the library's own, as every write's does.
	matchesBoth bool
	run         func(ctx context.Context, l *LDAP) error
}

func firstError[T any](results []WorkResult[T], err error) error {
	for _, result := range results {
		err = errors.Join(err, result.Error)
	}
	return err
}

// readOperations wait for the answer to a search.
func readOperations() []contextOperation {
	return []contextOperation{
		{name: "FindUserByDN", run: func(ctx context.Context, l *LDAP) error {
			_, err := l.FindUserByDNContext(ctx, stalledUserDN)
			return err
		}},
		{name: "FindUserBySAMAccountName", ad: true, run: func(ctx context.Context, l *LDAP) error {
			_, err := l.FindUserBySAMAccountNameContext(ctx, "jdoe")
			return err
		}},
		{name: "FindUserBySAMAccountName/uid", run: func(ctx context.Context, l *LDAP) error {
			_, err := l.FindUserBySAMAccountNameContext(ctx, "jdoe")
			return err
		}},
		{name: "FindUsersBySAMAccountNames", run: func(ctx context.Context, l *LDAP) error {
			_, err := l.FindUsersBySAMAccountNamesContext(ctx, []string{"jdoe"})
			return err
		}},
		{name: "BulkFindUsersBySAMAccountName", run: func(ctx context.Context, l *LDAP) error {
			_, err := l.BulkFindUsersBySAMAccountName(ctx, []string{"jdoe"}, nil)
			return err
		}},
		{name: "FindUserByMail", run: func(ctx context.Context, l *LDAP) error {
			_, err := l.FindUserByMailContext(ctx, "jdoe@example.com")
			return err
		}},
		{name: "FindUsers", run: func(ctx context.Context, l *LDAP) error {
			_, err := l.FindUsersContext(ctx)
			return err
		}},
		{name: "UsersWithExpiringPasswords", run: func(ctx context.Context, l *LDAP) error {
			_, err := l.UsersWithExpiringPasswords(ctx, time.Hour)
			return err
		}},
		{name: "FindGroupByDN", run: func(ctx context.Context, l *LDAP) error {
			_, err := l.FindGroupByDNContext(ctx, stalledGroupDN)
			return err
		}},
		{name: "FindGroups", run: func(ctx context.Context, l *LDAP) error {
			_, err := l.FindGroupsContext(ctx)
			return err
		}},
		{name: "FindComputerByDN", run: func(ctx context.Context, l *LDAP) error {
			_, err := l.FindComputerByDNContext(ctx, stalledUserDN)
			return err
		}},
		{name: "FindComputerBySAMAccountName", ad: true, run: func(ctx context.Context, l *LDAP) error {
			_, err := l.FindComputerBySAMAccountNameContext(ctx, "PC1$")
			return err
		}},
		{name: "FindComputers", run: func(ctx context.Context, l *LDAP) error {
			_, err := l.FindComputersContext(ctx)
			return err
		}},
		{name: "CheckPasswordForSAMAccountName", matchesBoth: true, run: func(ctx context.Context, l *LDAP) error {
			_, err := l.CheckPasswordForSAMAccountNameContext(ctx, "jdoe", "Passw0rd!")
			return err
		}},
		{name: "CheckPasswordForDN", matchesBoth: true, run: func(ctx context.Context, l *LDAP) error {
			_, err := l.CheckPasswordForDNContext(ctx, stalledUserDN, "Passw0rd!")
			return err
		}},
		{name: "DisableUser", ad: true, matchesBoth: true, run: func(ctx context.Context, l *LDAP) error {
			return l.DisableUserContext(ctx, stalledUserDN)
		}},
		{name: "EnableUser", ad: true, matchesBoth: true, run: func(ctx context.Context, l *LDAP) error {
			return l.EnableUserContext(ctx, stalledUserDN)
		}},
		{name: "DisableComputer", ad: true, matchesBoth: true, run: func(ctx context.Context, l *LDAP) error {
			return l.DisableComputerContext(ctx, stalledUserDN)
		}},
		{name: "EnableComputer", ad: true, matchesBoth: true, run: func(ctx context.Context, l *LDAP) error {
			return l.EnableComputerContext(ctx, stalledUserDN)
		}},
		{name: "UnlockUser", run: func(ctx context.Context, l *LDAP) error {
			return l.UnlockUserContext(ctx, stalledUserDN)
		}},
		{name: "ConcurrentLDAPOperations.BulkFindUsers", run: func(ctx context.Context, l *LDAP) error {
			_, errs := NewConcurrentOperations(l, 1).BulkFindUsers(ctx, []string{stalledUserDN})
			return errors.Join(errs...)
		}},
		{name: "SearchIter", run: func(ctx context.Context, l *LDAP) error {
			_, err := drainEntries(l.SearchIter(ctx, subtreeRequest("cn")))
			return err
		}},
		{name: "SearchPagedIter", run: func(ctx context.Context, l *LDAP) error {
			_, err := drainEntries(l.SearchPagedIter(ctx, subtreeRequest("cn"), 10))
			return err
		}},
		{name: "GroupMembersIter", run: func(ctx context.Context, l *LDAP) error {
			for _, err := range l.GroupMembersIter(ctx, stalledGroupDN) {
				if err != nil {
					return err
				}
			}
			return nil
		}},
		{name: "Search", matchesBoth: true, run: func(ctx context.Context, l *LDAP) error {
			_, err := Search[*stallingObject](ctx, l, "(objectClass=person)", "")
			return err
		}},
		{name: "FindByDN", matchesBoth: true, run: func(ctx context.Context, l *LDAP) error {
			_, err := FindByDN[*stallingObject](ctx, l, stalledUserDN)
			return err
		}},
	}
}

// writeOperations wait for the answer to a write, after the searches that
// come before it were answered.
func writeOperations() []contextOperation {
	name := "jdoe"
	user := FullUser{CN: "jdoe", FirstName: "J", LastName: "Doe", SAMAccountName: &name}
	object := &stallingObject{dn: stalledUserDN}
	changes := map[string][]string{"mail": {"jdoe@example.com"}}

	return []contextOperation{
		{name: "AddUserToGroup", run: func(ctx context.Context, l *LDAP) error {
			return l.AddUserToGroupContext(ctx, stalledUserDN, stalledGroupDN)
		}},
		{name: "RemoveUserFromGroup", run: func(ctx context.Context, l *LDAP) error {
			return l.RemoveUserFromGroupContext(ctx, stalledUserDN, stalledGroupDN)
		}},
		{name: "CreateUser", run: func(ctx context.Context, l *LDAP) error {
			_, err := l.CreateUserContext(ctx, user, "")
			return err
		}},
		{name: "ModifyUser", run: func(ctx context.Context, l *LDAP) error {
			return l.ModifyUserContext(ctx, stalledUserDN, changes)
		}},
		{name: "DeleteUser", run: func(ctx context.Context, l *LDAP) error {
			return l.DeleteUserContext(ctx, stalledUserDN)
		}},
		{name: "DisableUser", ad: true, run: func(ctx context.Context, l *LDAP) error {
			return l.DisableUserContext(ctx, stalledUserDN)
		}},
		{name: "ChangePasswordForSAMAccountName", run: func(ctx context.Context, l *LDAP) error {
			return l.ChangePasswordForSAMAccountNameContext(ctx, "jdoe", "0ldPassw0rd!", "N3wPassw0rd!")
		}},
		{name: "ResetPasswordForSAMAccountName", run: func(ctx context.Context, l *LDAP) error {
			return l.ResetPasswordForSAMAccountNameContext(ctx, "jdoe", "N3wPassw0rd!")
		}},
		{name: "BulkCreateUsers", run: func(ctx context.Context, l *LDAP) error {
			return firstError(l.BulkCreateUsersContext(ctx, []FullUser{user}, "", nil))
		}},
		{name: "BulkModifyUsers", run: func(ctx context.Context, l *LDAP) error {
			return firstError(l.BulkModifyUsersContext(ctx, []UserModification{{DN: stalledUserDN, Attributes: changes}}, nil))
		}},
		{name: "BulkDeleteUsers", run: func(ctx context.Context, l *LDAP) error {
			return firstError(l.BulkDeleteUsersContext(ctx, []string{stalledUserDN}, nil))
		}},
		{name: "ConcurrentLDAPOperations.BulkCreateUsers", run: func(ctx context.Context, l *LDAP) error {
			return errors.Join(NewConcurrentOperations(l, 1).BulkCreateUsers(ctx, []FullUser{user}, "")...)
		}},
		{name: "ConcurrentLDAPOperations.BulkDeleteUsers", run: func(ctx context.Context, l *LDAP) error {
			return errors.Join(NewConcurrentOperations(l, 1).BulkDeleteUsers(ctx, []string{stalledUserDN})...)
		}},
		{name: "Create", run: func(ctx context.Context, l *LDAP) error {
			_, err := Create(ctx, l, object)
			return err
		}},
		{name: "Modify", run: func(ctx context.Context, l *LDAP) error {
			return Modify(ctx, l, object, changes)
		}},
		{name: "Delete", run: func(ctx context.Context, l *LDAP) error {
			return Delete(ctx, l, object)
		}},
		{name: "BatchProcess", run: func(ctx context.Context, l *LDAP) error {
			results, err := BatchProcess(ctx, l, []BatchOperation[*stallingObject]{{Operation: "delete", Object: object}})
			if err == nil {
				return nil
			}
			return results[0].Error
		}},
	}
}

// stallingServer answers binds. While stalled is false it answers every
// search; afterwards it answers only the pool's health check, until the first
// other search blocks the connection. It never answers a write.
type stallingServer struct {
	*fakeLDAPServer
	stalled atomic.Bool
}

func newStallingServer(t *testing.T) *stallingServer {
	t.Helper()
	block := make(chan struct{})
	s := &stallingServer{}
	s.fakeLDAPServer = newFakeLDAPServer(t, func(req fakeSearch) fakeResult {
		healthCheck := len(req.attributes) == 1 && req.attributes[0] == "1.1"
		if s.stalled.Load() && !healthCheck {
			<-block
		}
		if healthCheck {
			return fakeResult{}
		}
		return fakeResult{entries: []fakeEntry{{dn: stalledUserDN, attrs: []fakeAttr{
			{name: "cn", values: []string{"jdoe"}}, {name: "uid", values: []string{"jdoe"}},
			{name: "sAMAccountName", values: []string{"jdoe"}}, {name: "userAccountControl", values: []string{"512"}},
		}}}}
	})
	t.Cleanup(func() { close(block) })
	return s
}

func (s *stallingServer) client(t *testing.T, ad bool, pool *PoolConfig) *LDAP {
	t.Helper()
	client, err := New(Config{
		Server: s.url(), BaseDN: "DC=example,DC=com", IsActiveDirectory: ad, Pool: pool, EnableBulkOps: true,
	}, setupUser, setupPassword)
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })
	return client
}

// assertEndsWithContext runs operation with a context of 200ms and returns its
// error.
func assertEndsWithContext(t *testing.T, client *LDAP, operation func(context.Context, *LDAP) error) (err error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	start := time.Now()
	go func() { done <- operation(ctx, client) }()
	select {
	case err = <-done:
		assertDeadlineError(t, err)
		assert.Less(t, time.Since(start), 2*time.Second, "the call ended long after its 200ms context")
	case <-time.After(3 * time.Second):
		t.Fatal("still blocked 3s after the 200ms context began")
	}
	return err
}

func TestContextOperations_EndWithTheContext(t *testing.T) {
	t.Parallel()

	pools := map[string]*PoolConfig{"direct": nil, "pooled": {MaxConnections: 3, MinConnections: 3}}
	kinds := map[string][]contextOperation{"read": readOperations(), "write": writeOperations()}
	for kind, operations := range kinds {
		for poolName, pool := range pools {
			for _, operation := range operations {
				t.Run(strings.Join([]string{kind, poolName, operation.name}, "/"), func(t *testing.T) {
					t.Parallel()
					server := newStallingServer(t)
					client := server.client(t, operation.ad, pool)
					server.stalled.Store(kind == "read")
					err := assertEndsWithContext(t, client, operation.run)
					if kind == "write" || operation.matchesBoth {
						assert.ErrorIs(t, err, context.DeadlineExceeded)
						assert.ErrorIs(t, err, ErrContextDeadlineExceeded)
					}
				})
			}
		}
	}
}

// A peer that does not read blocks go-ldap while it writes the request; the
// write and the release of its connection end with the context all the same.
func TestWriteWithContext_EndsABlockedWrite(t *testing.T) {
	t.Parallel()

	pipe, peer := net.Pipe() // unbuffered: a write waits for a read
	t.Cleanup(func() { _ = peer.Close() })
	conn := ldap.NewConn(pipe, false)
	conn.Start()
	err := assertEndsWithContext(t, &LDAP{config: &Config{}, logger: slog.Default()}, func(ctx context.Context, l *LDAP) error {
		defer func() { _ = l.releaseConnectionContext(ctx, conn) }()
		return deleteWithContext(ctx, conn, ldap.NewDelRequest(stalledUserDN, nil))
	})
	require.ErrorIs(t, err, context.DeadlineExceeded)
}

// The unicodePwd write of Active Directory needs ldaps://, which the fake
// server does not speak, so this calls the write itself.
func TestWritePassword_ActiveDirectoryEndsWithTheContext(t *testing.T) {
	t.Parallel()

	client := newStallingServer(t).client(t, true, nil)
	err := assertEndsWithContext(t, client, func(ctx context.Context, l *LDAP) error {
		conn, err := l.GetConnection()
		if err != nil {
			return err
		}
		defer func() { _ = conn.Close() }()
		return l.writePassword(ctx, conn, passwordWrite{userDN: stalledUserDN, newEncoded: "x"})
	})
	require.ErrorIs(t, err, context.DeadlineExceeded)
}

// When the context ends a bulk call, the items without a result are not
// dropped in silence.
func TestBulkOperations_ReportUnprocessedItems(t *testing.T) {
	t.Parallel()

	client := newStallingServer(t).client(t, false, nil)
	dns := make([]string, 50)
	for i := range dns {
		dns[i] = stalledUserDN
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	results, err := client.BulkDeleteUsersContext(ctx, dns, &WorkerPoolConfig{WorkerCount: 1, BufferSize: 100, Timeout: time.Minute})
	require.ErrorIs(t, err, context.DeadlineExceeded)
	assert.Less(t, len(results), len(dns))
}

// Search reads every page and completes Active Directory ranges, as the list
// finders do.
func TestSearch_ReadsEveryPage(t *testing.T) {
	t.Parallel()

	p := &pagedDirectory{dir: finderCases()[0].directory(25, 100), maxPageSize: 10}
	server := newFakeLDAPServer(t, p.handle)
	client := newPagedClient(t, server, 10)

	objects, err := Search[*stallingObject](context.Background(), client, "(objectClass=person)", "")
	require.NoError(t, err)
	require.Len(t, objects, 25)
	assert.Equal(t, []uint32{10, 10, 10}, pageSizes(server))
}
