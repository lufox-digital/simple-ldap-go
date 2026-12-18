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

// parsePpolicyTime returns the time the OpenLDAP ppolicy overlay reads from a
// GeneralizedTime value such as pwdAccountLockedTime: parse_time in
// slapo-ppolicy with lutil_tm2time in OpenLDAP 2.6.15. That is the time in
// UTC to the second, except that lutil_tm2time counts every fourth year as a
// leap year (2100 too) and keeps only the low 32 bits of the seconds since
// 1970, so a stamp after 2106 or before 1970 reads as another time.
// permanent reports a value parse_time turns into 0, which account_locked
// reads as a lock that lasts until an administrator removes it:
// 0000-01-01T00:00:00Z (the documented 000001010000Z), 1970-01-01T00:00:00Z
// and every 2^32 seconds from there, in any notation and with any fraction of
// a second. ok is false for a value that is no GeneralizedTime.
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

	seconds := overlaySeconds(t)
	if seconds == 0 {
		return time.Time{}, true, true
	}
	return time.Unix(int64(seconds), 0).UTC(), false, true
}

// daysBeforeMonth is the number of days in a non-leap year before each month,
// as lutil_tm2time counts them.
var daysBeforeMonth = [12]int64{0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334}

// overlaySeconds computes tt_sec of lutil_tm2time for the UTC time t: the
// seconds since 1970 with a leap day in every year divisible by 4, kept to the
// low 32 bits, and 0 for 0000-01-01T00:00:00.
func overlaySeconds(t time.Time) uint32 {
	if t.Equal(time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC)) {
		return 0
	}
	year := int64(t.Year() - 1900) // tm_year
	days := (year-70)*365 + (year-69)>>2 + daysBeforeMonth[t.Month()-1] + int64(t.Day()-1)
	if year&3 == 0 && t.Month() > time.February {
		days++
	}
	return uint32(days*86400 + int64(t.Hour()*3600+t.Minute()*60+t.Second())) // #nosec G115 -- lutil_tm2time keeps the low 32 bits; the wrap is intended.
}
