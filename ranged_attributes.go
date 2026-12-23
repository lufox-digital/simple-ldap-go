package ldap

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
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

// AttributeRangeError reports that SearchIter or SearchPagedIter could not
// complete an attribute that Active Directory returned in ranges
// ("member;range=0-1499"). It is yielded in place of the entry: that one entry
// is missing from the results, and the iteration goes on with the next one.
// Every other error the iterators yield is about the search itself and ends
// the iteration. Use errors.As to tell the two apart:
//
//	var rangeErr *ldap.AttributeRangeError
//	if errors.As(err, &rangeErr) {
//	    log.Printf("%s left out: %v", rangeErr.DN, err)
//	    continue
//	}
type AttributeRangeError struct {
	// DN is the distinguished name of the missing entry, as the server
	// returned it
	DN string
	// Attribute is the name of the incomplete attribute, without the range
	// option
	Attribute string
	// Err is the underlying error; its message names the entry and the
	// attribute
	Err error
}

// Error implements the error interface with the message of the underlying
// error, which names the entry and the attribute.
func (e *AttributeRangeError) Error() string {
	return e.Err.Error()
}

// Unwrap returns the underlying error, such as the *ldap.Error of a rejected
// follow-up request.
func (e *AttributeRangeError) Unwrap() error {
	return e.Err
}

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

		if !final && len(attr.Values) != high-low+1 {
			// The bounds name the first and the last value returned, so a
			// different count would leave a gap or an overlap.
			return attributeRange{}, fmt.Errorf("%w: %s on %q holds %d values", errAttributeRange, attr.Name, entry.DN, len(attr.Values))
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

// readInitialRange reads the attribute name of an entry returned by the first
// search for it, where a range must start at the first value.
func readInitialRange(entry *ldap.Entry, name string) (attributeRange, error) {
	r, err := readAttributeRange(entry, name)
	if err == nil && r.ranged && r.low != 0 {
		return attributeRange{}, fmt.Errorf("%w: first %s range of %q starts at %d", errAttributeRange, name, entry.DN, r.low)
	}
	return r, err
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

// searchFunc runs one search; (*ldap.Conn).Search satisfies it.
type searchFunc func(*ldap.SearchRequest) (*ldap.SearchResult, error)

// followAttributeRanges requests "<name>;range=<next>-*" on dn until the server
// answers with a final range, passing each chunk's values to emit. emit
// returning false stops the retrieval without an error. Each request carries
// controls (see followUpControls).
//
// A follow-up that holds plain values of the attribute ends the retrieval with
// those values. A follow-up that holds no form of the attribute at all is an
// error: it does not say the list is complete, and ending there would return a
// short list. A range that starts somewhere other than where it was asked for,
// or that does not move forward, is an error too, so a misbehaving server can
// neither leave a gap in the list nor loop forever.
func followAttributeRanges(ctx context.Context, search searchFunc, dn, name string, next int, controls []ldap.Control, emit func([]string) bool) error {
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
			controls,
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
			if len(chunk.values) == 0 {
				return fmt.Errorf("%w: asked for %s on %q, got no %s values", errAttributeRange, attribute, dn, name)
			}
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

// searchWithRanges runs req through search and completes, in every entry it
// returns, each attribute in ranged that Active Directory split into ranges
// (see completeRanges). A search error is returned as search returned it, so
// callers keep telling "no such object" apart from other failures.
//
// The follow-up requests go through the same search: callers build it on the
// connection that returned the entries, because Active Directory keeps the
// order of the values consistent only across range requests on one connection.
func (l *LDAP) searchWithRanges(ctx context.Context, operation string, search searchFunc, req *ldap.SearchRequest, ranged ...string) (*ldap.SearchResult, error) {
	r, err := search(req)
	if err != nil {
		return r, err
	}
	for _, entry := range r.Entries {
		for _, name := range ranged {
			if err := l.completeRanges(ctx, operation, search, entry, name, nil); err != nil {
				return nil, err
			}
		}
	}
	return r, nil
}

// completeRanges fetches the values of the attribute name that Active
// Directory left out of entry because of MaxValRange, using search, and
// rewrites the entry so that it carries the complete list as a plain
// attribute. An entry that already holds the plain attribute is left as it
// is, without a request.
//
// search must run on the connection that returned entry: Active Directory
// keeps the order of the values consistent only across range requests on
// one connection. operation names the caller in the error log. controls go
// with every follow-up request, as in followAttributeRanges.
func (l *LDAP) completeRanges(ctx context.Context, operation string, search searchFunc, entry *ldap.Entry, name string, controls []ldap.Control) (err error) {
	defer func() {
		if err != nil {
			l.logger.Error("attribute_range_failed",
				slog.String("operation", operation),
				slog.String("dn", entry.DN),
				slog.String("attribute", name),
				slog.String("error", err.Error()))
		}
	}()

	r, err := readInitialRange(entry, name)
	if err != nil || !r.ranged {
		return err
	}

	values := r.values
	if r.more {
		err = followAttributeRanges(ctx, search, plainDN(entry.DN), name, r.next, controls, func(chunk []string) bool {
			values = append(values, chunk...)
			return true
		})
		if err != nil {
			return err
		}
	}

	attributes := make([]*ldap.EntryAttribute, 0, len(entry.Attributes))
	for _, attr := range entry.Attributes {
		base, options, hasOptions := strings.Cut(attr.Name, ";")
		if strings.EqualFold(base, name) {
			if _, ranged := rangeOption(options); ranged || !hasOptions {
				continue
			}
		}
		attributes = append(attributes, attr)
	}
	entry.Attributes = append(attributes, ldap.NewEntryAttribute(name, values))
	return nil
}

// completeEntryRanges completes, with completeRanges, every attribute that
// Active Directory returned in ranges in entry, for the generic searches that
// do not know in advance which attributes a server ranges.
//
// An attribute that req itself requests with a range option is left as the
// server returned it: such a caller reads the ranges on its own, and its first
// range need not start at 0. A types-only search carries no values to
// complete, and a search with a control that followUpControls does not repeat
// is left as the server returned it.
//
// The result has the concrete type so that callers reach Err without
// errors.As; compare it with nil before storing it in an error.
func (l *LDAP) completeEntryRanges(ctx context.Context, operation string, search searchFunc, req *ldap.SearchRequest, entry *ldap.Entry) *AttributeRangeError {
	controls, ok := followUpControls(req.Controls)
	if req.TypesOnly || !ok {
		return nil
	}

	// Collect the names first: completeRanges rewrites entry.Attributes.
	var names []string
	for _, attr := range entry.Attributes {
		name, options, hasOptions := strings.Cut(attr.Name, ";")
		if !hasOptions {
			continue
		}
		if _, ranged := rangeOption(options); !ranged || requestsRange(req, name) {
			continue
		}
		if !slices.ContainsFunc(names, func(n string) bool { return strings.EqualFold(n, name) }) {
			names = append(names, name)
		}
	}

	for _, name := range names {
		if err := l.completeRanges(ctx, operation, search, entry, name, controls); err != nil {
			return &AttributeRangeError{DN: entry.DN, Attribute: name, Err: err}
		}
	}
	return nil
}

// rangeFollowUpControlTypes are the controls a range follow-up repeats. Each
// leaves the target of a base search on the entry unchanged, and without it
// the later ranges would come back in another form (Extended-DN, SD-Flags)
// or not at all (Show-Deleted and its relatives on a deleted object).
var rangeFollowUpControlTypes = []string{
	ldap.ControlTypeMicrosoftExtendedDN,
	ldap.ControlTypeMicrosoftShowDeleted,
	ldap.ControlTypeMicrosoftShowRecycled,
	ldap.ControlTypeMicrosoftShowDeactivatedLink,
	ldap.ControlTypeMicrosoftSDFlags,
	ldap.ControlTypeMicrosoftDomainScope,
}

// followUpControls returns the controls of the search that returned an entry
// that its range follow-ups repeat: those in rangeFollowUpControlTypes,
// without the paging control, which belongs to that search alone. ok is
// false when the search carries any other control: such a control (ASQ,
// DirSync, sorting, VLV, an unknown one) can change what a base search on the
// entry returns, so the ranges are not completed.
func followUpControls(controls []ldap.Control) (forward []ldap.Control, ok bool) {
	for _, control := range controls {
		switch controlType := control.GetControlType(); {
		case controlType == ldap.ControlTypePaging:
		case slices.Contains(rangeFollowUpControlTypes, controlType):
			forward = append(forward, control)
		default:
			return nil, false
		}
	}
	return forward, true
}

// plainDN returns dn without the extended form Active Directory and Samba
// use for an entry's DN under the Extended-DN control
// (<GUID=...>;<SID=...>;CN=...): the part after the last ">;". A follow-up
// searches that DN as its base.
func plainDN(dn string) string {
	if !strings.HasPrefix(dn, "<") {
		return dn
	}
	if i := strings.LastIndex(dn, ">;"); i >= 0 {
		return dn[i+2:]
	}
	return dn
}

// completedMemberships returns the membership attributes whose ranges a generic
// search completes: not one that req itself requests with a range option, whose
// type reads the ranges on its own.
func completedMemberships(req *ldap.SearchRequest) []string {
	return slices.DeleteFunc([]string{"member", "memberOf"}, func(name string) bool { return requestsRange(req, name) })
}

// requestsRange reports whether req asks for the attribute name with a range
// option.
func requestsRange(req *ldap.SearchRequest, name string) bool {
	for _, requested := range req.Attributes {
		base, options, hasOptions := strings.Cut(requested, ";")
		if !hasOptions || !strings.EqualFold(base, name) {
			continue
		}
		if _, ranged := rangeOption(options); ranged {
			return true
		}
	}
	return false
}
