package ldap

import (
	"regexp"
	"strconv"
	"time"
)

// generalizedTimePattern matches a GeneralizedTime (RFC 4517 section 3.3.13):
// year, month, day and hour, optional minute and second, an optional fraction
// of the last of them, and Z or an offset.
var generalizedTimePattern = regexp.MustCompile(
	`^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})?(\d{2})?(?:[.,](\d+))?(Z|[+-]\d{2}(?:\d{2})?)$`,
)

// parsePpolicyTime reads a GeneralizedTime value of the OpenLDAP ppolicy
// overlay, such as pwdAccountLockedTime, in UTC and to the second, as the
// overlay's parse_time does. permanent reports a value parse_time turns into
// 0, which account_locked reads as a lock that lasts until an administrator
// removes it: 0000-01-01T00:00:00Z (the documented 000001010000Z) and
// 1970-01-01T00:00:00Z, in any notation and with any fraction of a second
// (lutil_tm2time in OpenLDAP 2.6.15). ok is false for a value that is no
// GeneralizedTime.
func parsePpolicyTime(value string) (t time.Time, permanent, ok bool) {
	m := generalizedTimePattern.FindStringSubmatch(value)
	if m == nil {
		return time.Time{}, false, false
	}
	number := func(s string) int {
		n, _ := strconv.Atoi(s) // the pattern admits digits only
		return n
	}
	year, month, day, hour := number(m[1]), number(m[2]), number(m[3]), number(m[4])
	minute, second := number(m[5]), number(m[6])
	if month < 1 || month > 12 || day < 1 || day > 31 || hour > 23 || minute > 59 || second > 60 {
		return time.Time{}, false, false
	}
	t = time.Date(year, time.Month(month), day, hour, minute, second, 0, time.UTC)

	if m[7] != "" {
		// A fraction of the hour or the minute adds whole seconds; a
		// fraction of the second is dropped, as parse_time drops it.
		fraction, _ := strconv.ParseFloat("0."+m[7], 64)
		switch {
		case m[5] == "":
			t = t.Add(time.Duration(fraction * float64(time.Hour)).Truncate(time.Second))
		case m[6] == "":
			t = t.Add(time.Duration(fraction * float64(time.Minute)).Truncate(time.Second))
		}
	}

	if zone := m[8]; zone != "Z" {
		offset := time.Duration(number(zone[1:3])) * time.Hour
		if len(zone) == 5 {
			offset += time.Duration(number(zone[3:5])) * time.Minute
		}
		if zone[0] == '-' {
			offset = -offset
		}
		t = t.Add(-offset)
	}

	if t.Equal(time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC)) || t.Equal(time.Unix(0, 0)) {
		return time.Time{}, true, true
	}
	return t, false, true
}
