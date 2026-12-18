//go:build !integration

package ldap

import (
	"context"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParsePpolicyTime(t *testing.T) {
	t.Parallel()

	at := func(s string) time.Time {
		v, err := time.Parse(time.RFC3339Nano, s)
		require.NoError(t, err)
		return v.UTC()
	}
	tests := []struct {
		value     string
		want      time.Time
		permanent bool
		ok        bool
	}{
		{value: "20261218101500Z", want: at("2026-12-18T10:15:00Z"), ok: true},
		{value: "20261218101500.123456Z", want: at("2026-12-18T10:15:00Z"), ok: true},
		{value: "20261218101500,5Z", want: at("2026-12-18T10:15:00Z"), ok: true},
		{value: "202612181015Z", want: at("2026-12-18T10:15:00Z"), ok: true},
		{value: "2026121810Z", want: at("2026-12-18T10:00:00Z"), ok: true},
		{value: "2026121810.5Z", want: at("2026-12-18T10:30:00Z"), ok: true},
		{value: "202612181015.5Z", want: at("2026-12-18T10:15:30Z"), ok: true},
		{value: "20261218111500+0100", want: at("2026-12-18T10:15:00Z"), ok: true},
		{value: "20261218091500-01", want: at("2026-12-18T10:15:00Z"), ok: true},
		{value: "000001010000Z", permanent: true, ok: true},
		{value: "00000101000000Z", permanent: true, ok: true},
		{value: "00000101000000.999Z", permanent: true, ok: true},
		{value: "19700101000000Z", permanent: true, ok: true},
		{value: "19700101000000.5Z", permanent: true, ok: true},
		{value: "19700101010000+0100", permanent: true, ok: true},
		{value: "00000101000001Z", want: time.Date(0, 1, 1, 0, 0, 1, 0, time.UTC), ok: true},
		{value: ""},
		{value: "yesterday"},
		{value: "20261318101500Z"},
		{value: "20261218241500Z"},
		{value: "20261218101500"},
	}
	for _, tt := range tests {
		got, permanent, ok := parsePpolicyTime(tt.value)
		assert.Equal(t, tt.ok, ok, tt.value)
		assert.Equal(t, tt.permanent, permanent, tt.value)
		if tt.ok && !tt.permanent {
			assert.Equal(t, tt.want, got, tt.value)
		}
	}
}

func TestAccountLockStatus_String(t *testing.T) {
	t.Parallel()

	assert.Equal(t, "unknown", AccountLockUnknown.String())
	assert.Equal(t, "not-locked", AccountNotLocked.String())
	assert.Equal(t, "locked", AccountLocked.String())
	assert.Equal(t, "invalid", AccountLockStatus(42).String())
	assert.Equal(t, AccountLockUnknown, AccountLockState{}.Status, "the zero value is unknown")
}

func TestPpolicyLockState(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	stamp := func(d time.Duration) string { return now.Add(d).Format("20060102150405Z") }
	hourLock := &lockoutPolicy{lockout: true, duration: time.Hour}

	tests := []struct {
		name   string
		locked string
		tmpEnd string
		policy *lockoutPolicy
		want   AccountLockState
	}{
		{name: "locked within the duration", locked: stamp(-10 * time.Minute), policy: hourLock,
			want: AccountLockState{Status: AccountLocked, LockedAt: now.Add(-10 * time.Minute), Until: now.Add(50 * time.Minute)}},
		{name: "fractional stamp", locked: now.Add(-10*time.Minute).Format("20060102150405") + ".123456Z", policy: hourLock,
			want: AccountLockState{Status: AccountLocked, LockedAt: now.Add(-10 * time.Minute), Until: now.Add(50 * time.Minute)}},
		{name: "lock has ended", locked: stamp(-2 * time.Hour), policy: hourLock,
			want: AccountLockState{Status: AccountNotLocked}},
		{name: "lock ends exactly now", locked: stamp(-time.Hour), policy: hourLock,
			want: AccountLockState{Status: AccountNotLocked}},
		{name: "no duration locks until an administrator unlocks", locked: stamp(-48 * time.Hour), policy: &lockoutPolicy{lockout: true},
			want: AccountLockState{Status: AccountLocked, LockedAt: now.Add(-48 * time.Hour)}},
		{name: "permanent lock", locked: "000001010000Z", policy: hourLock,
			want: AccountLockState{Status: AccountLocked}},
		{name: "permanent lock, 14 digits", locked: "00000101000000Z", policy: hourLock,
			want: AccountLockState{Status: AccountLocked}},
		{name: "permanent lock, epoch", locked: "19700101000000Z", policy: hourLock,
			want: AccountLockState{Status: AccountLocked}},
		{name: "permanent lock, epoch with offset and fraction", locked: "19700101010000.25+0100", policy: hourLock,
			want: AccountLockState{Status: AccountLocked}},
		{name: "one second after the epoch is a stamp", locked: "19700101000001Z", policy: &lockoutPolicy{lockout: true},
			want: AccountLockState{Status: AccountLocked, LockedAt: time.Unix(1, 0).UTC()}},
		{name: "stamp in the future is not yet in effect", locked: stamp(time.Hour), policy: hourLock,
			want: AccountLockState{Status: AccountNotLocked}},
		{name: "policy does not lock", locked: stamp(-time.Minute), tmpEnd: stamp(time.Minute), policy: &lockoutPolicy{},
			want: AccountLockState{Status: AccountNotLocked}},
		{name: "temporary lockout", tmpEnd: stamp(5 * time.Minute), policy: hourLock,
			want: AccountLockState{Status: AccountLocked, Until: now.Add(5 * time.Minute)}},
		{name: "temporary lockout has ended", tmpEnd: stamp(-time.Minute), policy: hourLock,
			want: AccountLockState{Status: AccountNotLocked}},
		{name: "temporary lockout outlasts the lock", locked: stamp(-50 * time.Minute), tmpEnd: stamp(20 * time.Minute), policy: hourLock,
			want: AccountLockState{Status: AccountLocked, LockedAt: now.Add(-50 * time.Minute), Until: now.Add(20 * time.Minute)}},
		{name: "lock outlasts the temporary lockout", locked: stamp(-10 * time.Minute), tmpEnd: stamp(time.Minute), policy: hourLock,
			want: AccountLockState{Status: AccountLocked, LockedAt: now.Add(-10 * time.Minute), Until: now.Add(50 * time.Minute)}},
		{name: "permanent lock beside a temporary lockout", locked: "000001010000Z", tmpEnd: stamp(time.Minute), policy: hourLock,
			want: AccountLockState{Status: AccountLocked}},
		{name: "no policy", locked: stamp(-time.Minute), policy: nil,
			want: AccountLockState{Status: AccountLockUnknown, LockedAt: now.Add(-time.Minute)}},
		{name: "no policy, permanent lock", locked: "000001010000Z", policy: nil,
			want: AccountLockState{Status: AccountLockUnknown}},
		{name: "unparsable stamp", locked: "yesterday", policy: hourLock,
			want: AccountLockState{Status: AccountLockUnknown}},
		{name: "unparsable temporary lockout", locked: stamp(-time.Minute), tmpEnd: "soon", policy: hourLock,
			want: AccountLockState{Status: AccountLockUnknown, LockedAt: now.Add(-time.Minute)}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, ppolicyLockState(tt.locked, tt.tmpEnd, tt.policy, now))
		})
	}
}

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
	probeCode  int64 // the answer to every probe when not 0
	rootCode   int64 // the answer to the root DSE search when not 0
	schemaCode int64 // the answer to the subschema search when not 0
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
		return fakeResult{resultCode: ldap.LDAPResultNoSuchObject}
	case req.base == lockUserDN && d.user == nil:
		return fakeResult{resultCode: ldap.LDAPResultNoSuchObject}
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
		types = append(types, "( 1.3.6.1.4.1.42."+fmtInt(int64(i))+" NAME '"+name+"' EQUALITY generalizedTimeMatch )")
	}
	return fakeResult{entries: []fakeEntry{{dn: lockSchemaDN, attrs: []fakeAttr{{name: "attributeTypes", values: types}}}}}
}

func TestAccountLockStateFor_OpenLDAP(t *testing.T) {
	t.Parallel()

	lockedAt := time.Now().UTC().Add(-10 * time.Minute).Truncate(time.Second)
	stamp := lockedAt.Format("20060102150405Z")
	expiredStamp := lockedAt.Add(-2 * time.Hour).Format("20060102150405Z")
	readablePolicy := []fakeAttr{
		{name: "pwdAttribute", values: []string{"2.5.4.35"}},
		{name: "pwdLockout", values: []string{"TRUE"}},
		{name: "pwdLockoutDuration", values: []string{"3600"}},
	}

	tests := []struct {
		name     string
		dir      lockDirectory
		policyDN string
		want     AccountLockState
		wantErr  error
	}{
		{name: "locked, policy from the configuration",
			dir:      lockDirectory{user: []fakeAttr{{name: "pwdAccountLockedTime", values: []string{stamp}}}, policy: readablePolicy},
			policyDN: lockPolicyDN,
			want:     AccountLockState{Status: AccountLocked, LockedAt: lockedAt, Until: lockedAt.Add(time.Hour)}},
		{name: "locked, policy from the entry",
			dir: lockDirectory{user: []fakeAttr{
				{name: "pwdAccountLockedTime", values: []string{stamp}},
				{name: "pwdPolicySubentry", values: []string{lockPolicyDN}},
			}, policy: readablePolicy},
			want: AccountLockState{Status: AccountLocked, LockedAt: lockedAt, Until: lockedAt.Add(time.Hour)}},
		{name: "locked, no policy resolvable",
			dir:  lockDirectory{user: []fakeAttr{{name: "pwdAccountLockedTime", values: []string{stamp}}}},
			want: AccountLockState{Status: AccountLockUnknown, LockedAt: lockedAt}},
		{name: "locked, policy not readable",
			dir:      lockDirectory{user: []fakeAttr{{name: "pwdAccountLockedTime", values: []string{stamp}}}, policy: []fakeAttr{}},
			policyDN: lockPolicyDN,
			want:     AccountLockState{Status: AccountLockUnknown, LockedAt: lockedAt}},
		{name: "locked, policy missing",
			dir:      lockDirectory{user: []fakeAttr{{name: "pwdAccountLockedTime", values: []string{stamp}}}},
			policyDN: lockPolicyDN,
			wantErr:  ErrPasswordPolicyNotFound},
		{name: "locked, policy read fails",
			dir:      lockDirectory{user: []fakeAttr{{name: "pwdAccountLockedTime", values: []string{stamp}}}, policyCode: ldap.LDAPResultBusy},
			policyDN: lockPolicyDN,
			wantErr:  errBusyMatcher},
		{name: "no lock attributes, probes match",
			dir:  lockDirectory{user: []fakeAttr{}, schema: ppolicyTypes},
			want: AccountLockState{Status: AccountNotLocked}},
		{name: "no lock attributes visible, probes do not match",
			dir:  lockDirectory{user: []fakeAttr{}, unreadable: []string{"pwdAccountLockedTime", "pwdAccountTmpLockoutEnd"}},
			want: AccountLockState{Status: AccountLockUnknown}},
		{name: "probe fails",
			dir:     lockDirectory{user: []fakeAttr{}, probeCode: ldap.LDAPResultBusy},
			wantErr: errBusyMatcher},
		{name: "root DSE read fails",
			dir:  lockDirectory{user: []fakeAttr{}, rootCode: ldap.LDAPResultBusy},
			want: AccountLockState{Status: AccountLockUnknown}},
		{name: "subschema read fails",
			dir:  lockDirectory{user: []fakeAttr{}, schema: ppolicyTypes, schemaCode: ldap.LDAPResultBusy},
			want: AccountLockState{Status: AccountLockUnknown}},
		{name: "lock attribute probe matches, subschema does not define it",
			dir:  lockDirectory{user: []fakeAttr{}, schema: []string{"cn"}},
			want: AccountLockState{Status: AccountLockUnknown}},
		{name: "lock attribute probe matches, subschema not readable",
			dir:  lockDirectory{user: []fakeAttr{}},
			want: AccountLockState{Status: AccountLockUnknown}},
		{name: "subschema attribute types not readable",
			dir: lockDirectory{user: []fakeAttr{{name: "pwdAccountLockedTime", values: []string{expiredStamp}}},
				unreadable: []string{"pwdAccountTmpLockoutEnd"}, schema: []string{}, policy: readablePolicy},
			policyDN: lockPolicyDN,
			want:     AccountLockState{Status: AccountLockUnknown}},
		{name: "entry not readable",
			dir:  lockDirectory{user: []fakeAttr{}, hidden: true},
			want: AccountLockState{Status: AccountLockUnknown}},
		{name: "temporary lockout not defined by the server (OpenLDAP 2.4)",
			dir: lockDirectory{user: []fakeAttr{}, unreadable: []string{"pwdAccountTmpLockoutEnd"},
				schema: []string{"pwdAccountLockedTime", "pwdPolicySubentry"}},
			want: AccountLockState{Status: AccountNotLocked}},
		{name: "temporary lockout not matched, subschema not readable",
			dir: lockDirectory{user: []fakeAttr{{name: "pwdAccountLockedTime", values: []string{expiredStamp}}},
				unreadable: []string{"pwdAccountTmpLockoutEnd"}, policy: readablePolicy},
			policyDN: lockPolicyDN,
			want:     AccountLockState{Status: AccountLockUnknown}},
		{name: "lock attribute not defined by the server",
			dir: lockDirectory{user: []fakeAttr{}, unreadable: []string{"pwdAccountLockedTime", "pwdAccountTmpLockoutEnd"},
				schema: []string{"cn"}},
			want: AccountLockState{Status: AccountLockUnknown}},
		{name: "lock expired, temporary lockout hidden",
			dir: lockDirectory{user: []fakeAttr{{name: "pwdAccountLockedTime", values: []string{expiredStamp}}},
				unreadable: []string{"pwdAccountTmpLockoutEnd"}, schema: []string{"pwdAccountLockedTime", "pwdAccountTmpLockoutEnd"},
				policy: readablePolicy},
			policyDN: lockPolicyDN,
			want:     AccountLockState{Status: AccountLockUnknown}},
		{name: "lock expired, temporary lockout absent",
			dir:      lockDirectory{user: []fakeAttr{{name: "pwdAccountLockedTime", values: []string{expiredStamp}}}, policy: readablePolicy},
			policyDN: lockPolicyDN,
			want:     AccountLockState{Status: AccountNotLocked}},
		{name: "pwdPolicySubentry not readable",
			dir: lockDirectory{user: []fakeAttr{{name: "pwdAccountLockedTime", values: []string{stamp}}},
				unreadable: []string{"pwdPolicySubentry"}, policy: readablePolicy},
			policyDN: lockPolicyDN,
			want:     AccountLockState{Status: AccountLockUnknown, LockedAt: lockedAt}},
		{name: "pwdLockout not readable",
			dir: lockDirectory{user: []fakeAttr{{name: "pwdAccountLockedTime", values: []string{stamp}}},
				unreadable: []string{"pwdLockout"}, policy: withoutAttr(readablePolicy, "pwdLockout")},
			policyDN: lockPolicyDN,
			want:     AccountLockState{Status: AccountLockUnknown, LockedAt: lockedAt}},
		{name: "pwdLockout absent means FALSE",
			dir:      lockDirectory{user: []fakeAttr{{name: "pwdAccountLockedTime", values: []string{stamp}}}, policy: withoutAttr(readablePolicy, "pwdLockout")},
			policyDN: lockPolicyDN,
			want:     AccountLockState{Status: AccountNotLocked}},
		{name: "pwdLockoutDuration not readable",
			dir: lockDirectory{user: []fakeAttr{{name: "pwdAccountLockedTime", values: []string{stamp}}},
				unreadable: []string{"pwdLockoutDuration"}, policy: withoutAttr(readablePolicy, "pwdLockoutDuration")},
			policyDN: lockPolicyDN,
			want:     AccountLockState{Status: AccountLockUnknown, LockedAt: lockedAt}},
		{name: "pwdLockoutDuration absent locks until an administrator unlocks",
			dir:      lockDirectory{user: []fakeAttr{{name: "pwdAccountLockedTime", values: []string{stamp}}}, policy: withoutAttr(readablePolicy, "pwdLockoutDuration")},
			policyDN: lockPolicyDN,
			want:     AccountLockState{Status: AccountLocked, LockedAt: lockedAt}},
		{name: "user missing",
			dir:     lockDirectory{},
			wantErr: ErrUserNotFound},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			server := newFakeLDAPServer(t, tt.dir.handle)
			client := newFakeOpenLDAPClient(t, server)
			client.config.PasswordPolicyDN = tt.policyDN

			got, err := client.AccountLockStateFor(context.Background(), lockUserDN)
			switch {
			case tt.wantErr == errBusyMatcher:
				require.True(t, ldap.IsErrorWithCode(err, ldap.LDAPResultBusy), "got %v", err)
			case tt.wantErr != nil:
				require.ErrorIs(t, err, tt.wantErr)
			default:
				require.NoError(t, err)
				assert.Equal(t, tt.want, got)
			}
		})
	}
}

// withoutAttr returns attrs without the attribute name.
func withoutAttr(attrs []fakeAttr, name string) []fakeAttr {
	out := make([]fakeAttr, 0, len(attrs))
	for _, a := range attrs {
		if a.name != name {
			out = append(out, a)
		}
	}
	return out
}

// ppolicyTypes are the attribute types of the ppolicy schema the fake
// subschema lists.
var ppolicyTypes = []string{"pwdAccountLockedTime", "pwdAccountTmpLockoutEnd", "pwdPolicySubentry"}

// errBusyMatcher marks a case whose error is checked by its LDAP code.
var errBusyMatcher = &ldap.Error{ResultCode: ldap.LDAPResultBusy}

func TestAccountLockStateFor_ActiveDirectory(t *testing.T) {
	t.Parallel()

	lockedAt := time.Date(2026, 12, 17, 11, 0, 0, 0, time.UTC)
	fileTime := (lockedAt.Unix() + 11644473600) * 10000000

	tests := []struct {
		name string
		user []fakeAttr
		want AccountLockState
	}{
		{name: "locked", user: []fakeAttr{
			{name: "msDS-User-Account-Control-Computed", values: []string{"16"}},
			{name: "lockoutTime", values: []string{fmtInt(fileTime)}},
		}, want: AccountLockState{Status: AccountLocked, LockedAt: lockedAt}},
		{name: "locked without lockoutTime", user: []fakeAttr{
			{name: "msDS-User-Account-Control-Computed", values: []string{"16"}},
		}, want: AccountLockState{Status: AccountLocked}},
		{name: "lock has ended though lockoutTime is set", user: []fakeAttr{
			{name: "msDS-User-Account-Control-Computed", values: []string{"0"}},
			{name: "lockoutTime", values: []string{fmtInt(fileTime)}},
		}, want: AccountLockState{Status: AccountNotLocked}},
		{name: "other flags only", user: []fakeAttr{
			{name: "msDS-User-Account-Control-Computed", values: []string{"8388608"}},
		}, want: AccountLockState{Status: AccountNotLocked}},
		{name: "computed attribute not readable", user: []fakeAttr{},
			want: AccountLockState{Status: AccountLockUnknown}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			server := newFakeLDAPServer(t, func(req fakeSearch) fakeResult {
				return fakeResult{entries: []fakeEntry{{dn: req.base, attrs: tt.user}}}
			})
			client := newFakeClient(t, server, nil)

			got, err := client.AccountLockStateFor(context.Background(), "CN=jdoe,DC=example,DC=com")
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
			assert.Equal(t, []string{"msDS-User-Account-Control-Computed", "lockoutTime"}, server.recorded()[0].attributes)
		})
	}
}

func TestAccountLockStateFor_ActiveDirectoryUserMissing(t *testing.T) {
	t.Parallel()

	server := newFakeLDAPServer(t, func(fakeSearch) fakeResult {
		return fakeResult{resultCode: ldap.LDAPResultNoSuchObject}
	})
	client := newFakeClient(t, server, nil)

	_, err := client.AccountLockStateFor(context.Background(), "CN=nobody,DC=example,DC=com")
	require.ErrorIs(t, err, ErrUserNotFound)
}

func TestAccountLockStateFor_SearchError(t *testing.T) {
	t.Parallel()

	server := newFakeLDAPServer(t, func(fakeSearch) fakeResult {
		return fakeResult{resultCode: ldap.LDAPResultBusy}
	})
	client := newFakeClient(t, server, nil)

	_, err := client.AccountLockStateFor(context.Background(), "CN=jdoe,DC=example,DC=com")
	require.Error(t, err)
	assert.True(t, ldap.IsErrorWithCode(err, ldap.LDAPResultBusy), "got %v", err)
	assert.NotErrorIs(t, err, ErrUserNotFound)
}

func TestAccountLockStateFor_DeadlineBoundsTheSearch(t *testing.T) {
	t.Parallel()

	client := silentClient(t)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	done := make(chan error, 1)
	go func() {
		_, err := client.AccountLockStateFor(ctx, "uid=jdoe,dc=example,dc=com")
		done <- err
	}()
	select {
	case err := <-done:
		assertDeadlineError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("AccountLockStateFor ignored its context deadline")
	}
}

func TestAccountLockStateFor_NoConnection(t *testing.T) {
	t.Parallel()

	client := &LDAP{
		config: &Config{Server: "ldap://127.0.0.1:1", BaseDN: "dc=example,dc=com"},
		logger: slog.New(slog.DiscardHandler),
	}
	_, err := client.AccountLockStateFor(context.Background(), "uid=jdoe,dc=example,dc=com")
	require.Error(t, err)
}

func fmtInt(v int64) string { return strconv.FormatInt(v, 10) }
