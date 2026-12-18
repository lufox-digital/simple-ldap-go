//go:build !integration

package ldap

import (
	"testing"
	"time"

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
		// slapd's generalizedTimeNormalize sets missing minutes and seconds to
		// 00 and moves the fraction behind the seconds, where parse_time
		// drops it.
		{value: "2026121810.5Z", want: at("2026-12-18T10:00:00Z"), ok: true},
		{value: "202612181015.5Z", want: at("2026-12-18T10:15:00Z"), ok: true},
		{value: "1970010100.5Z", permanent: true, ok: true},
		{value: "197001010000.5Z", permanent: true, ok: true},
		{value: "0000010100.5Z", permanent: true, ok: true},
		{value: "20261218111500+0100", want: at("2026-12-18T10:15:00Z"), ok: true},
		{value: "20261218091500-01", want: at("2026-12-18T10:15:00Z"), ok: true},
		{value: "000001010000Z", permanent: true, ok: true},
		{value: "00000101000000Z", permanent: true, ok: true},
		{value: "00000101000000.999Z", permanent: true, ok: true},
		{value: "19700101000000Z", permanent: true, ok: true},
		{value: "19700101000000.5Z", permanent: true, ok: true},
		{value: "19700101010000+0100", permanent: true, ok: true},
		// The overlay counts every fourth year as a leap year and keeps the
		// low 32 bits of the seconds since 1970.
		{value: "21000301000000Z", want: at("2100-03-02T00:00:00Z"), ok: true},
		{value: "21060206062816Z", permanent: true, ok: true},
		{value: "21060207062816Z", want: time.Unix(86400, 0).UTC(), ok: true},
		{value: "19600101000000Z", want: time.Unix(3979348096, 0).UTC(), ok: true},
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
