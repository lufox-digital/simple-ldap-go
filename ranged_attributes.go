package ldap

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"

	"github.com/go-ldap/ldap/v3"
)

// Active Directory returns at most MaxValRange values (1500 by default) of a
// multi-valued attribute per entry. Above that limit it leaves out the plain
// attribute and returns a ranged one instead, for example "member;range=0-1499",
// and the client has to ask for the next range ("member;range=1500-*") until
// the server answers with a range whose upper bound is "*". See
// https://learn.microsoft.com/en-us/windows/win32/adsi/attribute-range-retrieval
//
// go-ldap (v3.4.15) has no helper for this: Entry.GetAttributeValues compares
// the attribute name exactly, so it does not see "member;range=0-1499" at all.
// Servers that never range (OpenLDAP and other RFC 4511 servers) return the
// plain attribute, which the code below reads exactly as before, without any
// further request.

// errAttributeRange reports a ranged attribute the server answered in a way the
// retrieval cannot continue from: a malformed range, a range that does not
// start where it was asked to, or one that does not move forward.
var errAttributeRange = errors.New("invalid attribute range")

// attributeRange is what one entry holds for one attribute name.
type attributeRange struct {
	// values are the plain values followed by the values of the ranged chunk.
	values []string
	// ranged is true when the entry held a "<name>;range=<low>-<high>" attribute.
	ranged bool
	// low is the lower bound of the ranged chunk.
	low int
	// next is the lower bound of the range to request next; set when more is true.
	next int
	// more is true when the server has values beyond this chunk.
	more bool
}

// readAttributeRange collects the values of the attribute name from entry,
// whether the server returned it plain or as an Active Directory range. The
// attribute name is matched case-insensitively, and a ranged description must
// carry the exact name before its options, so "memberOf;range=…" never counts
// as "member".
func readAttributeRange(entry *ldap.Entry, name string) (attributeRange, error) {
	var r attributeRange

	for _, attr := range entry.Attributes {
		base, options, hasOptions := strings.Cut(attr.Name, ";")
		if !strings.EqualFold(base, name) {
			continue
		}

		if !hasOptions {
			r.values = append(r.values, attr.Values...)
			continue
		}

		spec, ok := rangeOption(options)
		if !ok {
			// Another attribute option (a language tag, ";binary"): not
			// something GetAttributeValues(name) returned either.
			continue
		}

		if r.ranged {
			return attributeRange{}, fmt.Errorf("%w: %q holds more than one range of %s", errAttributeRange, entry.DN, name)
		}

		low, high, final, err := parseRange(spec)
		if err != nil {
			return attributeRange{}, fmt.Errorf("%w: %s on %q: %w", errAttributeRange, attr.Name, entry.DN, err)
		}

		r.ranged = true
		r.low = low
		r.values = append(r.values, attr.Values...)
		if !final {
			r.more = true
			r.next = high + 1
		}
	}

	return r, nil
}

// rangeOption returns the "<low>-<high>" part of a "range=" option among the
// semicolon-separated attribute options.
func rangeOption(options string) (string, bool) {
	for option := range strings.SplitSeq(options, ";") {
		key, value, ok := strings.Cut(option, "=")
		if ok && strings.EqualFold(key, "range") {
			return value, true
		}
	}
	return "", false
}

// parseRange parses "<low>-<high>" or "<low>-*".
func parseRange(spec string) (low, high int, final bool, err error) {
	lowText, highText, ok := strings.Cut(spec, "-")
	if !ok {
		return 0, 0, false, fmt.Errorf("range %q has no upper bound", spec)
	}

	low, err = strconv.Atoi(lowText)
	if err != nil || low < 0 {
		return 0, 0, false, fmt.Errorf("range %q has an invalid lower bound", spec)
	}

	if highText == "*" {
		return low, 0, true, nil
	}

	high, err = strconv.Atoi(highText)
	if err != nil || high < low {
		return 0, 0, false, fmt.Errorf("range %q has an invalid upper bound", spec)
	}

	return low, high, false, nil
}

// memberValues returns the member values an entry carries, plain or as the
// first Active Directory range. A malformed range yields what could be read;
// completeGroupMembers reports the error.
func memberValues(entry *ldap.Entry) []string {
	r, _ := readAttributeRange(entry, "member")
	if r.values == nil {
		// Entry.GetAttributeValues, which this replaces, returns an empty
		// slice rather than nil for an absent attribute.
		return []string{}
	}
	return r.values
}

// searchFunc runs one search; (*ldap.Conn).Search satisfies it.
type searchFunc func(*ldap.SearchRequest) (*ldap.SearchResult, error)

// followAttributeRanges requests "<name>;range=<next>-*" on dn until the server
// answers with a final range, passing each chunk's values to emit. emit
// returning false stops the retrieval without an error.
//
// A follow-up that holds no range of the attribute at all ends the retrieval:
// there is nothing more to read. A range that starts somewhere other than
// where it was asked for, or that does not move forward, is an error, so a
// misbehaving server can neither leave a gap in the list nor loop forever.
func followAttributeRanges(ctx context.Context, search searchFunc, dn, name string, next int, emit func([]string) bool) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}

		attribute := name + ";range=" + strconv.Itoa(next) + "-*"
		result, err := search(ldap.NewSearchRequest(
			dn,
			ldap.ScopeBaseObject,
			ldap.NeverDerefAliases, 0, 0, false,
			"(objectClass=*)",
			[]string{attribute},
			nil,
		))
		if err != nil {
			return fmt.Errorf("ranged retrieval of %s on %q: %w", attribute, dn, err)
		}
		if len(result.Entries) == 0 {
			return fmt.Errorf("ranged retrieval of %s on %q: entry not returned", attribute, dn)
		}

		chunk, err := readAttributeRange(result.Entries[0], name)
		if err != nil {
			return err
		}
		if !chunk.ranged {
			// Plain values here would be a server that stopped ranging; take
			// them and stop, as there is no range left to continue from.
			emit(chunk.values)
			return nil
		}
		if chunk.low != next {
			return fmt.Errorf("%w: asked for %s on %q, got a range starting at %d", errAttributeRange, attribute, dn, chunk.low)
		}
		if !emit(chunk.values) || !chunk.more {
			return nil
		}

		// chunk.low == next and parseRange's high >= low make chunk.next
		// larger than next, so every round moves forward.
		next = chunk.next
	}
}

// completeGroupMembers fetches the members Active Directory left out of entry
// because of MaxValRange and appends them to g.Members. It does nothing, and
// takes no connection, when the entry held the plain member attribute.
//
// conn is used for the follow-up searches when it is not nil; otherwise a
// connection is taken from the client only if a follow-up is needed. operation
// names the caller in the error log.
func (l *LDAP) completeGroupMembers(ctx context.Context, operation string, conn *ldap.Conn, entry *ldap.Entry, g *Group) (err error) {
	defer func() {
		if err != nil {
			l.logger.Error("group_members_range_failed",
				slog.String("operation", operation),
				slog.String("dn", entry.DN),
				slog.String("error", err.Error()))
		}
	}()

	r, err := readAttributeRange(entry, "member")
	if err != nil {
		return err
	}
	if !r.more {
		return nil
	}

	if conn == nil {
		c, err := l.GetConnectionContext(ctx)
		if err != nil {
			return err
		}
		defer func() {
			if releaseErr := l.ReleaseConnection(c); releaseErr != nil {
				l.logger.Debug("connection_release_error",
					slog.String("operation", operation),
					slog.String("error", releaseErr.Error()))
			}
		}()
		conn = c
	}

	return followAttributeRanges(ctx, conn.Search, entry.DN, "member", r.next, func(values []string) bool {
		g.Members = append(g.Members, values...)
		return true
	})
}
