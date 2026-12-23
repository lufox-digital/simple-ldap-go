//go:build !integration

package ldap

import (
	"context"
	"log/slog"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAccountLockStatus_String(t *testing.T) {
	t.Parallel()

	assert.Equal(t, "unknown", AccountLockUnknown.String())
	assert.Equal(t, "not-locked", AccountNotLocked.String())
	assert.Equal(t, "locked", AccountLocked.String())
	assert.Equal(t, "invalid", AccountLockStatus(42).String())
	assert.Equal(t, AccountLockUnknown, AccountLockState{}.Status, "the zero value is unknown")
}

func TestAccountLockKind_String(t *testing.T) {
	t.Parallel()

	for kind, want := range map[AccountLockKind]string{
		AccountLockKindNone:        "none",
		AccountLockTemporary:       "temporary",
		AccountLockDuration:        "duration",
		AccountLockUntilUnlocked:   "until-unlocked",
		AccountLockAdministrative:  "administrative",
		AccountLockActiveDirectory: "active-directory",
		AccountLockKind(42):        "invalid",
	} {
		assert.Equal(t, want, kind.String())
	}
	assert.Equal(t, AccountLockKindNone, AccountLockState{}.Kind, "the zero value names no lock")
}

func TestAccountLockUnknownReason_String(t *testing.T) {
	t.Parallel()

	for reason, want := range map[AccountLockUnknownReason]string{
		AccountLockReasonNone:           "none",
		AccountLockEntryNotReadable:     "entry-not-readable",
		AccountLockAttributeNotReadable: "attribute-not-readable",
		AccountLockAttributeNotDefined:  "attribute-not-defined",
		AccountLockSchemaNotReadable:    "schema-not-readable",
		AccountLockNoPolicy:             "no-policy",
		AccountLockPolicyNotReadable:    "policy-not-readable",
		AccountLockValueNotReadable:     "value-not-readable",
		AccountLockUnknownReason(42):    "invalid",
	} {
		assert.Equal(t, want, reason.String())
	}
	assert.Equal(t, AccountLockReasonNone, AccountLockState{}.Reason, "the zero value names no reason")
}

func TestPpolicyLockState(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	stamp := func(d time.Duration) string { return now.Add(d).Format("20060102150405Z") }
	at := func(d time.Duration) time.Time { return now.Add(d) }
	value := func(v string) lockAttribute { return lockAttribute{value: v} }
	hidden := lockAttribute{reason: AccountLockAttributeNotReadable}
	hourLock := &lockoutPolicy{lockout: true, duration: time.Hour}
	untilUnlocked := &lockoutPolicy{lockout: true}

	tests := []struct {
		name   string
		locked lockAttribute
		tmp    lockAttribute
		policy *lockoutPolicy
		want   AccountLockState
	}{
		{name: "locked within the duration", locked: value(stamp(-10 * time.Minute)), policy: hourLock,
			want: AccountLockState{Status: AccountLocked, Kind: AccountLockDuration, LockedAt: at(-10 * time.Minute), Until: at(50 * time.Minute)}},
		{name: "fractional stamp", locked: value(now.Add(-10*time.Minute).Format("20060102150405") + ".123456Z"), policy: hourLock,
			want: AccountLockState{Status: AccountLocked, Kind: AccountLockDuration, LockedAt: at(-10 * time.Minute), Until: at(50 * time.Minute)}},
		{name: "lock has ended", locked: value(stamp(-2 * time.Hour)), policy: hourLock,
			want: AccountLockState{Status: AccountNotLocked, LockedAt: at(-2 * time.Hour), Until: at(-time.Hour)}},
		{name: "lock ends exactly now", locked: value(stamp(-time.Hour)), policy: hourLock,
			want: AccountLockState{Status: AccountNotLocked, LockedAt: at(-time.Hour), Until: now}},
		{name: "negative duration ends the lock before it starts", locked: value(stamp(-time.Minute)),
			policy: &lockoutPolicy{lockout: true, duration: -time.Hour},
			want:   AccountLockState{Status: AccountNotLocked, LockedAt: at(-time.Minute), Until: at(-61 * time.Minute)}},
		{name: "no duration locks until unlocked", locked: value(stamp(-48 * time.Hour)), policy: untilUnlocked,
			want: AccountLockState{Status: AccountLocked, Kind: AccountLockUntilUnlocked, LockedAt: at(-48 * time.Hour)}},
		{name: "permanent lock", locked: value("000001010000Z"), policy: hourLock,
			want: AccountLockState{Status: AccountLocked, Kind: AccountLockAdministrative, AdministrativeLockRecorded: true}},
		{name: "permanent lock, 14 digits", locked: value("00000101000000Z"), policy: hourLock,
			want: AccountLockState{Status: AccountLocked, Kind: AccountLockAdministrative, AdministrativeLockRecorded: true}},
		{name: "permanent lock, epoch", locked: value("19700101000000Z"), policy: hourLock,
			want: AccountLockState{Status: AccountLocked, Kind: AccountLockAdministrative, AdministrativeLockRecorded: true}},
		{name: "permanent lock, epoch with offset and fraction", locked: value("19700101010000.25+0100"), policy: hourLock,
			want: AccountLockState{Status: AccountLocked, Kind: AccountLockAdministrative, AdministrativeLockRecorded: true}},
		{name: "one second after the epoch is a stamp", locked: value("19700101000001Z"), policy: untilUnlocked,
			want: AccountLockState{Status: AccountLocked, Kind: AccountLockUntilUnlocked, LockedAt: time.Unix(1, 0).UTC()}},
		{name: "stamp in the future is not yet in effect", locked: value(stamp(time.Hour)), policy: hourLock,
			want: AccountLockState{Status: AccountNotLocked, LockedAt: at(time.Hour), Until: at(2 * time.Hour)}},
		{name: "stamp in the future without duration", locked: value(stamp(time.Hour)), policy: untilUnlocked,
			want: AccountLockState{Status: AccountNotLocked, LockedAt: at(time.Hour)}},
		{name: "policy does not lock", locked: value(stamp(-time.Minute)), tmp: value(stamp(time.Minute)), policy: &lockoutPolicy{},
			want: AccountLockState{Status: AccountNotLocked, LockedAt: at(-time.Minute), LockoutNotEnforced: true}},
		{name: "policy does not lock, values not readable", locked: value("yesterday"), tmp: value("soon"), policy: &lockoutPolicy{},
			want: AccountLockState{Status: AccountNotLocked, LockoutNotEnforced: true}},
		{name: "policy does not lock, attributes hidden", locked: hidden, tmp: value(stamp(time.Minute)), policy: &lockoutPolicy{},
			want: AccountLockState{Status: AccountNotLocked, LockoutNotEnforced: true}},
		{name: "permanent lock, policy does not lock", locked: value("000001010000Z"), policy: &lockoutPolicy{},
			want: AccountLockState{Status: AccountNotLocked, AdministrativeLockRecorded: true, LockoutNotEnforced: true}},
		{name: "temporary lockout", tmp: value(stamp(5 * time.Minute)), policy: hourLock,
			want: AccountLockState{Status: AccountLocked, Kind: AccountLockTemporary, Until: at(5 * time.Minute), TemporaryUntil: at(5 * time.Minute)}},
		{name: "temporary lockout has ended", tmp: value(stamp(-time.Minute)), policy: hourLock,
			want: AccountLockState{Status: AccountNotLocked}},
		{name: "temporary lockout at time 0 has ended", tmp: value("000001010000Z"), policy: hourLock,
			want: AccountLockState{Status: AccountNotLocked}},
		{name: "temporary lockout that is no time locks", tmp: value("soon"), policy: hourLock,
			want: AccountLockState{Status: AccountLocked, Kind: AccountLockTemporary}},
		{name: "temporary lockout outlasts the lock", locked: value(stamp(-50 * time.Minute)), tmp: value(stamp(20 * time.Minute)), policy: hourLock,
			want: AccountLockState{Status: AccountLocked, Kind: AccountLockDuration, LockedAt: at(-50 * time.Minute), Until: at(20 * time.Minute), TemporaryUntil: at(20 * time.Minute)}},
		{name: "lock outlasts the temporary lockout", locked: value(stamp(-10 * time.Minute)), tmp: value(stamp(time.Minute)), policy: hourLock,
			want: AccountLockState{Status: AccountLocked, Kind: AccountLockDuration, LockedAt: at(-10 * time.Minute), Until: at(50 * time.Minute), TemporaryUntil: at(time.Minute)}},
		{name: "lock beside a temporary lockout that is no time", locked: value(stamp(-10 * time.Minute)), tmp: value("soon"), policy: hourLock,
			want: AccountLockState{Status: AccountLocked, Kind: AccountLockDuration, LockedAt: at(-10 * time.Minute), Until: at(50 * time.Minute)}},
		{name: "permanent lock beside a temporary lockout", locked: value("000001010000Z"), tmp: value(stamp(time.Minute)), policy: hourLock,
			want: AccountLockState{Status: AccountLocked, Kind: AccountLockAdministrative, AdministrativeLockRecorded: true, TemporaryUntil: at(time.Minute)}},
		{name: "lock until unlocked beside a temporary lockout", locked: value(stamp(-time.Hour)), tmp: value(stamp(time.Minute)), policy: untilUnlocked,
			want: AccountLockState{Status: AccountLocked, Kind: AccountLockUntilUnlocked, LockedAt: at(-time.Hour), TemporaryUntil: at(time.Minute)}},
		{name: "ended lock beside a temporary lockout", locked: value(stamp(-2 * time.Hour)), tmp: value(stamp(time.Minute)), policy: hourLock,
			want: AccountLockState{Status: AccountLocked, Kind: AccountLockTemporary, LockedAt: at(-2 * time.Hour), Until: at(time.Minute), TemporaryUntil: at(time.Minute)}},
		{name: "unparsable stamp", locked: value("yesterday"), policy: hourLock,
			want: AccountLockState{Status: AccountLockUnknown, Reason: AccountLockValueNotReadable}},
		{name: "unparsable stamp beside a temporary lockout", locked: value("yesterday"), tmp: value(stamp(time.Minute)), policy: hourLock,
			want: AccountLockState{Status: AccountLocked, Kind: AccountLockTemporary, Until: at(time.Minute), TemporaryUntil: at(time.Minute)}},
		{name: "permanent lock, temporary lockout hidden", locked: value("000001010000Z"), tmp: hidden, policy: hourLock,
			want: AccountLockState{Status: AccountLocked, Kind: AccountLockAdministrative, AdministrativeLockRecorded: true}},
		{name: "lock until unlocked, temporary lockout hidden", locked: value(stamp(-time.Hour)), tmp: hidden, policy: untilUnlocked,
			want: AccountLockState{Status: AccountLocked, Kind: AccountLockUntilUnlocked, LockedAt: at(-time.Hour)}},
		{name: "active lock, temporary lockout hidden", locked: value(stamp(-10 * time.Minute)), tmp: hidden, policy: hourLock,
			want: AccountLockState{Status: AccountLocked, Kind: AccountLockDuration, LockedAt: at(-10 * time.Minute), Until: at(50 * time.Minute)}},
		{name: "ended lock, temporary lockout hidden", locked: value(stamp(-2 * time.Hour)), tmp: hidden, policy: hourLock,
			want: AccountLockState{Status: AccountLockUnknown, Reason: AccountLockAttributeNotReadable, LockedAt: at(-2 * time.Hour), Until: at(-time.Hour)}},
		{name: "ended lock, subschema not readable", locked: value(stamp(-2 * time.Hour)), tmp: lockAttribute{reason: AccountLockSchemaNotReadable}, policy: hourLock,
			want: AccountLockState{Status: AccountLockUnknown, Reason: AccountLockSchemaNotReadable, LockedAt: at(-2 * time.Hour), Until: at(-time.Hour)}},
		{name: "temporary lockout, lock attribute hidden", locked: hidden, tmp: value(stamp(time.Minute)), policy: hourLock,
			want: AccountLockState{Status: AccountLocked, Kind: AccountLockTemporary, Until: at(time.Minute), TemporaryUntil: at(time.Minute)}},
		{name: "ended temporary lockout, lock attribute hidden", locked: hidden, tmp: value(stamp(-time.Minute)), policy: hourLock,
			want: AccountLockState{Status: AccountLockUnknown, Reason: AccountLockAttributeNotReadable}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, ppolicyLockState(tt.locked, tt.tmp, tt.policy, now))
		})
	}
}

func TestAccountLockStateFor_OpenLDAP(t *testing.T) {
	t.Parallel()

	lockedAt := time.Now().UTC().Add(-10 * time.Minute).Truncate(time.Second)
	stamp := lockedAt.Format("20060102150405Z")
	expiredAt := lockedAt.Add(-2 * time.Hour)
	expiredStamp := expiredAt.Format("20060102150405Z")
	tmpEnd := time.Now().UTC().Add(10 * time.Minute).Truncate(time.Second)
	tmpEndStamp := tmpEnd.Format("20060102150405Z")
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
			want:     AccountLockState{Status: AccountLocked, Kind: AccountLockDuration, LockedAt: lockedAt, Until: lockedAt.Add(time.Hour)}},
		{name: "locked, policy from the entry",
			dir: lockDirectory{user: []fakeAttr{
				{name: "pwdAccountLockedTime", values: []string{stamp}},
				{name: "pwdPolicySubentry", values: []string{lockPolicyDN}},
			}, policy: readablePolicy},
			want: AccountLockState{Status: AccountLocked, Kind: AccountLockDuration, LockedAt: lockedAt, Until: lockedAt.Add(time.Hour)}},
		{name: "locked, no policy resolvable",
			dir:  lockDirectory{user: []fakeAttr{{name: "pwdAccountLockedTime", values: []string{stamp}}}},
			want: AccountLockState{Status: AccountLockUnknown, Reason: AccountLockNoPolicy, LockedAt: lockedAt}},
		{name: "locked, policy shows no pwdAttribute",
			dir:      lockDirectory{user: []fakeAttr{{name: "pwdAccountLockedTime", values: []string{stamp}}}, policy: []fakeAttr{}},
			policyDN: lockPolicyDN,
			want:     AccountLockState{Status: AccountLockUnknown, Reason: AccountLockPolicyNotReadable, LockedAt: lockedAt}},
		{name: "locked, policy missing below a matched DN",
			dir:      lockDirectory{user: []fakeAttr{{name: "pwdAccountLockedTime", values: []string{stamp}}}, matchedDN: "dc=example,dc=com"},
			policyDN: lockPolicyDN,
			wantErr:  ErrPasswordPolicyNotFound},
		{name: "locked, pwdPolicySubentry names a missing policy",
			dir: lockDirectory{user: []fakeAttr{
				{name: "pwdAccountLockedTime", values: []string{stamp}},
				{name: "pwdPolicySubentry", values: []string{lockPolicyDN}},
			}, matchedDN: "dc=example,dc=com"},
			want: AccountLockState{Status: AccountNotLocked, LockedAt: lockedAt, LockoutNotEnforced: true}},
		{name: "permanent lock, no policy resolvable",
			dir:  lockDirectory{user: []fakeAttr{{name: "pwdAccountLockedTime", values: []string{"000001010000Z"}}}},
			want: AccountLockState{Status: AccountLockUnknown, Reason: AccountLockNoPolicy, AdministrativeLockRecorded: true}},
		{name: "entry refused",
			dir:  lockDirectory{user: []fakeAttr{}, userCode: ldap.LDAPResultInsufficientAccessRights},
			want: AccountLockState{Status: AccountLockUnknown, Reason: AccountLockEntryNotReadable}},
		{name: "locked, policy answers noSuchObject without a matched DN",
			dir:      lockDirectory{user: []fakeAttr{{name: "pwdAccountLockedTime", values: []string{stamp}}}},
			policyDN: lockPolicyDN,
			want:     AccountLockState{Status: AccountLockUnknown, Reason: AccountLockPolicyNotReadable, LockedAt: lockedAt}},
		{name: "locked, policy answers insufficientAccessRights",
			dir:      lockDirectory{user: []fakeAttr{{name: "pwdAccountLockedTime", values: []string{stamp}}}, policyCode: ldap.LDAPResultInsufficientAccessRights},
			policyDN: lockPolicyDN,
			want:     AccountLockState{Status: AccountLockUnknown, Reason: AccountLockPolicyNotReadable, LockedAt: lockedAt}},
		{name: "locked, policy read fails",
			dir:      lockDirectory{user: []fakeAttr{{name: "pwdAccountLockedTime", values: []string{stamp}}}, policyCode: ldap.LDAPResultBusy},
			policyDN: lockPolicyDN,
			wantErr:  errBusyMatcher},
		{name: "locked, pwdLockoutDuration is no integer",
			dir: lockDirectory{user: []fakeAttr{{name: "pwdAccountLockedTime", values: []string{stamp}}}, policy: append(withoutAttr(readablePolicy, "pwdLockoutDuration"),
				fakeAttr{name: "pwdLockoutDuration", values: []string{"one hour"}})},
			policyDN: lockPolicyDN,
			want:     AccountLockState{Status: AccountLockUnknown, Reason: AccountLockValueNotReadable, LockedAt: lockedAt}},
		{name: "permanent lock",
			dir:      lockDirectory{user: []fakeAttr{{name: "pwdAccountLockedTime", values: []string{"000001010000Z"}}}, policy: readablePolicy},
			policyDN: lockPolicyDN,
			want:     AccountLockState{Status: AccountLocked, Kind: AccountLockAdministrative, AdministrativeLockRecorded: true}},
		{name: "temporary lockout",
			dir:      lockDirectory{user: []fakeAttr{{name: "pwdAccountTmpLockoutEnd", values: []string{tmpEndStamp}}}, schema: ppolicyTypes, policy: readablePolicy},
			policyDN: lockPolicyDN,
			want:     AccountLockState{Status: AccountLocked, Kind: AccountLockTemporary, Until: tmpEnd, TemporaryUntil: tmpEnd}},
		{name: "temporary lockout, lock attribute hidden",
			dir: lockDirectory{user: []fakeAttr{{name: "pwdAccountTmpLockoutEnd", values: []string{tmpEndStamp}}},
				unreadable: []string{"pwdAccountLockedTime"}, schema: ppolicyTypes, policy: readablePolicy},
			policyDN: lockPolicyDN,
			want:     AccountLockState{Status: AccountLocked, Kind: AccountLockTemporary, Until: tmpEnd, TemporaryUntil: tmpEnd}},
		{name: "no lock attributes, probes match",
			dir:  lockDirectory{user: []fakeAttr{}, schema: ppolicyTypes},
			want: AccountLockState{Status: AccountNotLocked}},
		{name: "no lock attributes visible, probes do not match",
			dir:  lockDirectory{user: []fakeAttr{}, unreadable: []string{"pwdAccountLockedTime", "pwdAccountTmpLockoutEnd"}},
			want: AccountLockState{Status: AccountLockUnknown, Reason: AccountLockAttributeNotReadable}},
		{name: "lock attribute hidden, subschema defines it",
			dir:  lockDirectory{user: []fakeAttr{}, unreadable: []string{"pwdAccountLockedTime"}, schema: ppolicyTypes},
			want: AccountLockState{Status: AccountLockUnknown, Reason: AccountLockAttributeNotReadable}},
		{name: "probe fails",
			dir:     lockDirectory{user: []fakeAttr{}, probeCode: ldap.LDAPResultBusy},
			wantErr: errBusyMatcher},
		{name: "root DSE read fails",
			dir:     lockDirectory{user: []fakeAttr{}, rootCode: ldap.LDAPResultBusy},
			wantErr: errBusyMatcher},
		{name: "root DSE refused",
			dir:  lockDirectory{user: []fakeAttr{}, rootCode: ldap.LDAPResultInsufficientAccessRights},
			want: AccountLockState{Status: AccountLockUnknown, Reason: AccountLockSchemaNotReadable}},
		{name: "root DSE answers noSuchObject",
			dir:  lockDirectory{user: []fakeAttr{}, rootCode: ldap.LDAPResultNoSuchObject},
			want: AccountLockState{Status: AccountLockUnknown, Reason: AccountLockSchemaNotReadable}},
		{name: "subschema read fails",
			dir:     lockDirectory{user: []fakeAttr{}, schema: ppolicyTypes, schemaCode: ldap.LDAPResultBusy},
			wantErr: errBusyMatcher},
		{name: "subschema refused",
			dir:  lockDirectory{user: []fakeAttr{}, schema: ppolicyTypes, schemaCode: ldap.LDAPResultInsufficientAccessRights},
			want: AccountLockState{Status: AccountLockUnknown, Reason: AccountLockSchemaNotReadable}},
		{name: "subschema answers noSuchObject",
			dir:  lockDirectory{user: []fakeAttr{}, schema: ppolicyTypes, schemaCode: ldap.LDAPResultNoSuchObject},
			want: AccountLockState{Status: AccountLockUnknown, Reason: AccountLockSchemaNotReadable}},
		{name: "lock attribute probe matches, subschema does not define it",
			dir:  lockDirectory{user: []fakeAttr{}, schema: []string{"cn"}},
			want: AccountLockState{Status: AccountLockUnknown, Reason: AccountLockAttributeNotDefined}},
		{name: "lock attribute probe matches, root DSE names no subschema",
			dir:  lockDirectory{user: []fakeAttr{}},
			want: AccountLockState{Status: AccountLockUnknown, Reason: AccountLockSchemaNotReadable}},
		{name: "subschema attribute types not readable",
			dir: lockDirectory{user: []fakeAttr{{name: "pwdAccountLockedTime", values: []string{expiredStamp}}},
				unreadable: []string{"pwdAccountTmpLockoutEnd"}, schema: []string{}, policy: readablePolicy},
			policyDN: lockPolicyDN,
			want:     AccountLockState{Status: AccountLockUnknown, Reason: AccountLockSchemaNotReadable, LockedAt: expiredAt, Until: expiredAt.Add(time.Hour)}},
		{name: "entry not readable",
			dir:  lockDirectory{user: []fakeAttr{}, hidden: true},
			want: AccountLockState{Status: AccountLockUnknown, Reason: AccountLockEntryNotReadable}},
		{name: "temporary lockout not defined by the server (OpenLDAP 2.4)",
			dir: lockDirectory{user: []fakeAttr{}, unreadable: []string{"pwdAccountTmpLockoutEnd"},
				schema: []string{"pwdAccountLockedTime", "pwdPolicySubentry"}},
			want: AccountLockState{Status: AccountNotLocked}},
		{name: "temporary lockout not matched, subschema not readable",
			dir: lockDirectory{user: []fakeAttr{{name: "pwdAccountLockedTime", values: []string{expiredStamp}}},
				unreadable: []string{"pwdAccountTmpLockoutEnd"}, policy: readablePolicy},
			policyDN: lockPolicyDN,
			want:     AccountLockState{Status: AccountLockUnknown, Reason: AccountLockSchemaNotReadable, LockedAt: expiredAt, Until: expiredAt.Add(time.Hour)}},
		{name: "lock attribute not defined by the server",
			dir: lockDirectory{user: []fakeAttr{}, unreadable: []string{"pwdAccountLockedTime", "pwdAccountTmpLockoutEnd"},
				schema: []string{"cn"}},
			want: AccountLockState{Status: AccountLockUnknown, Reason: AccountLockAttributeNotDefined}},
		{name: "lock expired, temporary lockout hidden",
			dir: lockDirectory{user: []fakeAttr{{name: "pwdAccountLockedTime", values: []string{expiredStamp}}},
				unreadable: []string{"pwdAccountTmpLockoutEnd"}, schema: ppolicyTypes, policy: readablePolicy},
			policyDN: lockPolicyDN,
			want:     AccountLockState{Status: AccountLockUnknown, Reason: AccountLockAttributeNotReadable, LockedAt: expiredAt, Until: expiredAt.Add(time.Hour)}},
		{name: "lock in effect, temporary lockout hidden",
			dir: lockDirectory{user: []fakeAttr{{name: "pwdAccountLockedTime", values: []string{stamp}}},
				unreadable: []string{"pwdAccountTmpLockoutEnd"}, schema: ppolicyTypes, policy: readablePolicy},
			policyDN: lockPolicyDN,
			want:     AccountLockState{Status: AccountLocked, Kind: AccountLockDuration, LockedAt: lockedAt, Until: lockedAt.Add(time.Hour)}},
		{name: "permanent lock, temporary lockout hidden",
			dir: lockDirectory{user: []fakeAttr{{name: "pwdAccountLockedTime", values: []string{"000001010000Z"}}},
				unreadable: []string{"pwdAccountTmpLockoutEnd"}, schema: ppolicyTypes, policy: readablePolicy},
			policyDN: lockPolicyDN,
			want:     AccountLockState{Status: AccountLocked, Kind: AccountLockAdministrative, AdministrativeLockRecorded: true}},
		{name: "lock expired, temporary lockout absent",
			dir:      lockDirectory{user: []fakeAttr{{name: "pwdAccountLockedTime", values: []string{expiredStamp}}}, policy: readablePolicy},
			policyDN: lockPolicyDN,
			want:     AccountLockState{Status: AccountNotLocked, LockedAt: expiredAt, Until: expiredAt.Add(time.Hour)}},
		{name: "pwdPolicySubentry not readable",
			dir: lockDirectory{user: []fakeAttr{{name: "pwdAccountLockedTime", values: []string{stamp}}},
				unreadable: []string{"pwdPolicySubentry"}, policy: readablePolicy},
			policyDN: lockPolicyDN,
			want:     AccountLockState{Status: AccountLockUnknown, Reason: AccountLockAttributeNotReadable, LockedAt: lockedAt}},
		{name: "pwdLockout not readable",
			dir: lockDirectory{user: []fakeAttr{{name: "pwdAccountLockedTime", values: []string{stamp}}},
				unreadable: []string{"pwdLockout"}, policy: withoutAttr(readablePolicy, "pwdLockout")},
			policyDN: lockPolicyDN,
			want:     AccountLockState{Status: AccountLockUnknown, Reason: AccountLockPolicyNotReadable, LockedAt: lockedAt}},
		{name: "pwdLockout absent means FALSE",
			dir:      lockDirectory{user: []fakeAttr{{name: "pwdAccountLockedTime", values: []string{stamp}}}, policy: withoutAttr(readablePolicy, "pwdLockout")},
			policyDN: lockPolicyDN,
			want:     AccountLockState{Status: AccountNotLocked, LockedAt: lockedAt, LockoutNotEnforced: true}},
		{name: "pwdLockoutDuration not readable",
			dir: lockDirectory{user: []fakeAttr{{name: "pwdAccountLockedTime", values: []string{stamp}}},
				unreadable: []string{"pwdLockoutDuration"}, policy: withoutAttr(readablePolicy, "pwdLockoutDuration")},
			policyDN: lockPolicyDN,
			want:     AccountLockState{Status: AccountLockUnknown, Reason: AccountLockPolicyNotReadable, LockedAt: lockedAt}},
		{name: "pwdLockoutDuration absent locks until unlocked",
			dir:      lockDirectory{user: []fakeAttr{{name: "pwdAccountLockedTime", values: []string{stamp}}}, policy: withoutAttr(readablePolicy, "pwdLockoutDuration")},
			policyDN: lockPolicyDN,
			want:     AccountLockState{Status: AccountLocked, Kind: AccountLockUntilUnlocked, LockedAt: lockedAt}},
		{name: "user missing below a matched DN",
			dir:     lockDirectory{userParent: "ou=people,dc=example,dc=com"},
			wantErr: ErrUserNotFound},
		{name: "user answers noSuchObject without a matched DN",
			dir:  lockDirectory{},
			want: AccountLockState{Status: AccountLockUnknown, Reason: AccountLockEntryNotReadable}},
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

// TestAccountLockStateFor_PolicyIntegerOutsideInt: slapd stores any INTEGER
// but reads a policy's integers into a C int, and applies no policy when one
// does not fit.
func TestAccountLockStateFor_PolicyIntegerOutsideInt(t *testing.T) {
	t.Parallel()

	lockedAt := time.Now().UTC().Add(-10 * time.Minute).Truncate(time.Second)
	notEnforced := AccountLockState{Status: AccountNotLocked, LockedAt: lockedAt, LockoutNotEnforced: true}
	untilUnlocked := AccountLockState{Status: AccountLocked, Kind: AccountLockUntilUnlocked, LockedAt: lockedAt}

	state := func(t *testing.T, name, value string, unreadable ...string) AccountLockState {
		t.Helper()
		dir := lockDirectory{
			user: []fakeAttr{{name: "pwdAccountLockedTime", values: []string{lockedAt.Format("20060102150405Z")}}},
			policy: []fakeAttr{
				{name: "pwdAttribute", values: []string{"2.5.4.35"}},
				{name: name, values: []string{value}},
			},
			unreadable: unreadable,
		}
		if name != "pwdLockout" && len(unreadable) == 0 {
			dir.policy = append(dir.policy, fakeAttr{name: "pwdLockout", values: []string{"TRUE"}})
		}
		client := newFakeOpenLDAPClient(t, newFakeLDAPServer(t, dir.handle))
		client.config.PasswordPolicyDN = lockPolicyDN
		got, err := client.AccountLockStateFor(context.Background(), lockUserDN)
		require.NoError(t, err)
		return got
	}

	// The attributes ppolicy_get of OpenLDAP 2.6.15 reads with lutil_atoi.
	integers := []string{
		"pwdMinAge", "pwdMaxAge", "pwdMaxIdle", "pwdInHistory", "pwdCheckQuality", "pwdMinLength", "pwdMaxLength", "pwdMaxFailure",
		"pwdMaxRecordedFailure", "pwdGraceExpiry", "pwdGraceAuthNLimit", "pwdExpireWarning", "pwdFailureCountInterval",
		"pwdLockoutDuration", "pwdMinDelay", "pwdMaxDelay",
	}
	for _, name := range integers {
		for _, value := range []string{"2147483648", "-2147483649", "99999999999999999999"} {
			assert.Equal(t, notEnforced, state(t, name, value), "%s: %s", name, value)
		}
		if name != "pwdLockoutDuration" {
			assert.Equal(t, untilUnlocked, state(t, name, "2147483647"), "%s: the largest C int", name)
			assert.Equal(t, untilUnlocked, state(t, name, "-2147483648"), "%s: the smallest C int", name)
		}
	}
	assert.Equal(t, notEnforced, state(t, "PWDMAXFAILURE", "2147483648"), "attribute names ignore case")
	assert.Equal(t, notEnforced, state(t, "pwdMaxFailure", "2147483648", "pwdLockout"),
		"the value decides although pwdLockout is hidden")
}

// TestAccountLockStateFor_TimeIsTakenAfterTheReads: a temporary lock that
// ends while the policy is read is not in effect when the call returns.
func TestAccountLockStateFor_TimeIsTakenAfterTheReads(t *testing.T) {
	t.Parallel()

	end := time.Now().UTC().Truncate(time.Second).Add(2 * time.Second)
	dir := lockDirectory{
		user: []fakeAttr{{name: "pwdAccountTmpLockoutEnd", values: []string{end.Format("20060102150405Z")}}},
		policy: []fakeAttr{
			{name: "pwdAttribute", values: []string{"2.5.4.35"}},
			{name: "pwdLockout", values: []string{"TRUE"}},
			{name: "pwdLockoutDuration", values: []string{"3600"}},
		},
		schema: ppolicyTypes,
	}
	client := newFakeOpenLDAPClient(t, newFakeLDAPServer(t, func(req fakeSearch) fakeResult {
		if req.base == lockPolicyDN {
			time.Sleep(time.Until(end) + 50*time.Millisecond)
		}
		return dir.handle(req)
	}))
	client.config.PasswordPolicyDN = lockPolicyDN

	got, err := client.AccountLockStateFor(context.Background(), lockUserDN)
	require.NoError(t, err)
	assert.Equal(t, AccountLockState{Status: AccountNotLocked}, got)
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
		}, want: AccountLockState{Status: AccountLocked, Kind: AccountLockActiveDirectory, LockedAt: lockedAt}},
		{name: "locked without lockoutTime", user: []fakeAttr{
			{name: "msDS-User-Account-Control-Computed", values: []string{"16"}},
		}, want: AccountLockState{Status: AccountLocked, Kind: AccountLockActiveDirectory}},
		{name: "lock has ended though lockoutTime is set", user: []fakeAttr{
			{name: "msDS-User-Account-Control-Computed", values: []string{"0"}},
			{name: "lockoutTime", values: []string{fmtInt(fileTime)}},
		}, want: AccountLockState{Status: AccountNotLocked}},
		{name: "other flags only", user: []fakeAttr{
			{name: "msDS-User-Account-Control-Computed", values: []string{"8388608"}},
		}, want: AccountLockState{Status: AccountNotLocked}},
		{name: "computed attribute not readable", user: []fakeAttr{},
			want: AccountLockState{Status: AccountLockUnknown, Reason: AccountLockAttributeNotReadable}},
		{name: "computed attribute is no integer", user: []fakeAttr{
			{name: "msDS-User-Account-Control-Computed", values: []string{"locked"}},
		}, want: AccountLockState{Status: AccountLockUnknown, Reason: AccountLockValueNotReadable}},
		{name: "entry refused", user: []fakeAttr{{name: "refuse"}},
			want: AccountLockState{Status: AccountLockUnknown, Reason: AccountLockEntryNotReadable}},
		{name: "entry not readable", user: nil,
			want: AccountLockState{Status: AccountLockUnknown, Reason: AccountLockEntryNotReadable}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			server := newFakeLDAPServer(t, func(req fakeSearch) fakeResult {
				if tt.user == nil {
					return fakeResult{}
				}
				if len(tt.user) == 1 && tt.user[0].name == "refuse" {
					return fakeResult{resultCode: ldap.LDAPResultInsufficientAccessRights}
				}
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

// TestAccountLockStateFor_DeadlineDuringSubschemaRead: a context that ends
// while the subschema is read gives the context's error, not
// AccountLockUnknown.
func TestAccountLockStateFor_DeadlineDuringSubschemaRead(t *testing.T) {
	t.Parallel()

	for name, dir := range map[string]lockDirectory{
		"pwdAccountLockedTime": {user: []fakeAttr{}, schema: ppolicyTypes},
		"pwdAccountTmpLockoutEnd": {user: []fakeAttr{{name: "pwdAccountLockedTime", values: []string{"20261218101500Z"}}},
			unreadable: []string{"pwdAccountTmpLockoutEnd"}, schema: ppolicyTypes},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			client := blockedRootDSEClient(t, dir)

			ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			defer cancel()
			done := make(chan error, 1)
			go func() {
				_, err := client.AccountLockStateFor(ctx, lockUserDN)
				done <- err
			}()
			select {
			case err := <-done:
				assertDeadlineError(t, err)
			case <-time.After(5 * time.Second):
				t.Fatal("AccountLockStateFor ignored its context deadline during the subschema read")
			}
		})
	}
}

// TestAccountLockStateFor_InvalidDN: an empty or malformed DN is refused
// before any request; an empty base DN would read the root DSE, which the
// probe matches, and the call would report an account that is not locked.
func TestAccountLockStateFor_InvalidDN(t *testing.T) {
	t.Parallel()

	for _, dn := range []string{"", "not a dn", "cn=a,,dc=example,dc=com"} {
		server := newFakeLDAPServer(t, lockDirectory{user: []fakeAttr{}, schema: ppolicyTypes}.handle)
		client := newFakeOpenLDAPClient(t, server)

		state, err := client.AccountLockStateFor(context.Background(), dn)
		require.ErrorIs(t, err, ErrInvalidDN, "dn %q", dn)
		assert.Equal(t, AccountLockState{}, state, "dn %q", dn)
		assert.Empty(t, server.recorded(), "dn %q: no search", dn)
	}
}

// TestAccountLockStateFor_EndedContextDiscardsTheConnection: when the context
// ends while the server has not answered, the connection is closed before it
// goes back, so the pool's health check, which has its own five-second
// timeout, does not wait on the same silent server.
func TestAccountLockStateFor_EndedContextDiscardsTheConnection(t *testing.T) {
	t.Parallel()

	dir := lockDirectory{user: []fakeAttr{{name: "pwdAccountLockedTime", values: []string{"20261218101500Z"}}}}
	block := make(chan struct{})
	var silent atomic.Bool // set by the read of the entry
	server := newFakeLDAPServer(t, func(req fakeSearch) fakeResult {
		if req.base == lockUserDN {
			silent.Store(true)
		}
		if silent.Load() {
			<-block // the server stops answering
		}
		return dir.handle(req)
	})
	client, err := New(Config{
		Server: server.url(),
		BaseDN: "dc=example,dc=com",
		Pool:   &PoolConfig{MaxConnections: 1, MinConnections: 1},
	}, "cn=admin,dc=example,dc=com", "secret")
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })
	t.Cleanup(func() { close(block) }) // runs before the client's cleanup

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = client.AccountLockStateFor(ctx, lockUserDN)
	assertDeadlineError(t, err)
	assert.Less(t, time.Since(start), 2*time.Second, "the release waited on a health check")
	assert.Zero(t, client.connPool.Stats().IdleConnections, "the connection is not back in the pool")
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
