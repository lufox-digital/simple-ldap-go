package ldap

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The tests below drive FindGroupByDN, FindGroups and GroupMembersIter against
// an in-process LDAP server that answers like Active Directory with a small
// MaxValRange. The OpenLDAP container of the integration tier never ranges an
// attribute, so it cannot show the behaviour of issue #284.

// fakeAttr is one attribute of a fake search result entry.
type fakeAttr struct {
	name   string
	values []string
}

// fakeEntry is one fake search result entry.
type fakeEntry struct {
	dn    string
	attrs []fakeAttr
}

// fakeSearch is one search request as the fake server received it.
type fakeSearch struct {
	boundAs    string // the DN of the last bind that was accepted on the connection
	conn       int    // which accepted connection carried the search
	base       string
	scope      int64
	attributes []string
	filter     string
	paging     *ldap.ControlPaging // the request's paging control, nil without one
	controls   []string            // the control types the request carries, in order
}

// fakeResult is the fake server's answer to one search.
type fakeResult struct {
	entries    []fakeEntry
	referrals  []string
	resultCode int64
	matchedDN  string              // sent with SearchResultDone
	paging     *ldap.ControlPaging // sent with SearchResultDone when not nil
}

// fakeModify is one modify request as the fake server received it.
type fakeModify struct {
	dn      string
	changes []fakeChange
}

// fakeChange is one change of a modify request.
type fakeChange struct {
	operation int64 // ldap.AddAttribute, ldap.DeleteAttribute or ldap.ReplaceAttribute
	attribute string
	values    []string
}

// fakeLDAPServer answers Bind, Search and Unbind on a loopback listener, and
// Modify once a test set a handler with onModify.
type fakeLDAPServer struct {
	listener net.Listener
	handle   func(fakeSearch) fakeResult
	done     chan struct{}

	mu       sync.Mutex
	conns    int
	searches []fakeSearch
	modify   func(fakeModify) int64
	modifies []fakeModify
	bind     func(dn, password string) int64
	wg       sync.WaitGroup
}

// onModify makes the server answer each modify request with the result code
// handle returns for it.
func (s *fakeLDAPServer) onModify(handle func(fakeModify) int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.modify = handle
}

// onBind makes the server answer each bind with the result code handle returns
// for it, instead of accepting every one.
func (s *fakeLDAPServer) onBind(handle func(dn, password string) int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.bind = handle
}

// recordedModifies returns the modify requests received so far.
func (s *fakeLDAPServer) recordedModifies() []fakeModify {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]fakeModify(nil), s.modifies...)
}

func newFakeLDAPServer(t *testing.T, handle func(fakeSearch) fakeResult) *fakeLDAPServer {
	t.Helper()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	s := &fakeLDAPServer{listener: listener, handle: handle, done: make(chan struct{})}
	s.wg.Add(1)
	go s.serve()
	t.Cleanup(func() {
		close(s.done)
		_ = listener.Close()
		s.wg.Wait()
	})
	return s
}

func (s *fakeLDAPServer) url() string {
	return "ldap://" + s.listener.Addr().String()
}

// recorded returns the searches received so far.
func (s *fakeLDAPServer) recorded() []fakeSearch {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]fakeSearch(nil), s.searches...)
}

func (s *fakeLDAPServer) serve() {
	defer s.wg.Done()
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		s.conns++
		id := s.conns
		s.mu.Unlock()
		s.wg.Add(1)
		go s.serveConn(conn, id)
	}
}

func (s *fakeLDAPServer) serveConn(conn net.Conn, id int) {
	defer s.wg.Done()
	defer func() { _ = conn.Close() }()
	// Close the connection when the test ends, so serveConn returns even if
	// the client keeps it open.
	go func() {
		<-s.done
		_ = conn.Close()
	}()

	boundAs := ""
	for {
		packet, err := ber.ReadPacket(conn)
		if err != nil {
			return
		}
		if len(packet.Children) < 2 {
			return
		}
		messageID, _ := packet.Children[0].Value.(int64)
		op := packet.Children[1]

		switch op.Tag {
		case ldap.ApplicationBindRequest:
			dn, code := s.answerBind(op)
			boundAs = "" // a refused bind leaves the connection anonymous
			if code == ldap.LDAPResultSuccess {
				boundAs = dn
			}
			s.write(conn, messageID, ldap.ApplicationBindResponse, nil, code)
		case ldap.ApplicationUnbindRequest:
			return
		case ldap.ApplicationSearchRequest:
			req := parseFakeSearch(packet)
			req.conn, req.boundAs = id, boundAs
			s.mu.Lock()
			s.searches = append(s.searches, req)
			s.mu.Unlock()

			s.writeResult(conn, messageID, s.handle(req))
		case ldap.ApplicationModifyRequest:
			s.mu.Lock()
			handle := s.modify
			s.mu.Unlock()
			if handle == nil {
				continue // no response, as before modify support
			}
			req := parseFakeModify(op)
			s.mu.Lock()
			s.modifies = append(s.modifies, req)
			s.mu.Unlock()
			s.write(conn, messageID, ldap.ApplicationModifyResponse, nil, handle(req))
		default:
			// Abandon and anything else: no response.
		}
	}
}

// answerBind returns the DN of a BindRequest and the result code for it.
func (s *fakeLDAPServer) answerBind(op *ber.Packet) (dn string, code int64) {
	s.mu.Lock()
	handle := s.bind
	s.mu.Unlock()
	dn, _ = op.Children[1].Value.(string)
	if handle == nil {
		return dn, ldap.LDAPResultSuccess
	}
	return dn, handle(dn, op.Children[2].Data.String())
}

// parseFakeSearch reads a SearchRequest and its controls.
func parseFakeSearch(packet *ber.Packet) fakeSearch {
	op := packet.Children[1]
	req := fakeSearch{paging: pagingControlOf(packet), controls: controlTypesOf(packet)}
	req.base, _ = op.Children[0].Value.(string)
	req.scope, _ = op.Children[1].Value.(int64)
	req.filter, _ = ldap.DecompileFilter(op.Children[6])
	for _, a := range op.Children[7].Children {
		name, _ := a.Value.(string)
		req.attributes = append(req.attributes, name)
	}
	return req
}

// parseFakeModify reads the DN and the changes of a ModifyRequest.
func parseFakeModify(op *ber.Packet) fakeModify {
	req := fakeModify{}
	req.dn, _ = op.Children[0].Value.(string)
	for _, change := range op.Children[1].Children {
		c := fakeChange{}
		c.operation, _ = change.Children[0].Value.(int64)
		c.attribute, _ = change.Children[1].Children[0].Value.(string)
		for _, v := range change.Children[1].Children[1].Children {
			value, _ := v.Value.(string)
			c.values = append(c.values, value)
		}
		req.changes = append(req.changes, c)
	}
	return req
}

// pagingControlOf returns the paging control of an LDAP request packet, or
// nil when the request carries none.
func pagingControlOf(packet *ber.Packet) *ldap.ControlPaging {
	if len(packet.Children) < 3 {
		return nil
	}
	for _, child := range packet.Children[2].Children {
		if control, err := ldap.DecodeControl(child); err == nil {
			if paging, ok := control.(*ldap.ControlPaging); ok {
				return paging
			}
		}
	}
	return nil
}

// controlTypesOf returns the control types of an LDAP request packet.
func controlTypesOf(packet *ber.Packet) []string {
	if len(packet.Children) < 3 {
		return nil
	}
	var types []string
	for _, child := range packet.Children[2].Children {
		if len(child.Children) > 0 {
			controlType, _ := child.Children[0].Value.(string)
			types = append(types, controlType)
		}
	}
	return types
}

// writeResult writes a search's entries, referrals and done message.
func (s *fakeLDAPServer) writeResult(conn net.Conn, messageID int64, result fakeResult) {
	if result.resultCode == resultCloseConnection {
		_ = conn.Close()
		return
	}
	for _, e := range result.entries {
		s.write(conn, messageID, ldap.ApplicationSearchResultEntry, &e, 0)
	}
	for _, ref := range result.referrals {
		s.writeReferral(conn, messageID, ref)
	}
	s.writeDone(conn, messageID, result)
}

// writeReferral sends a SearchResultReference, the answer a server gives when
// the entries live under another naming context.
func (s *fakeLDAPServer) writeReferral(conn net.Conn, messageID int64, uri string) {
	envelope := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "LDAP Response")
	envelope.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, messageID, "MessageID"))
	op := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ldap.ApplicationSearchResultReference, nil, "")
	op.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, uri, "URI"))
	envelope.AppendChild(op)
	_, _ = conn.Write(envelope.Bytes())
}

// writeDone ends a search with result's code and, when it has one, its
// paging control.
func (s *fakeLDAPServer) writeDone(conn net.Conn, messageID int64, result fakeResult) {
	var controls *ber.Packet
	if result.paging != nil {
		controls = ber.Encode(ber.ClassContext, ber.TypeConstructed, 0, nil, "Controls")
		controls.AppendChild(result.paging.Encode())
	}
	s.writeWithControls(conn, messageID, ldap.ApplicationSearchResultDone, nil, result.resultCode, result.matchedDN, controls)
}

func (s *fakeLDAPServer) write(conn net.Conn, messageID int64, tag ber.Tag, entry *fakeEntry, resultCode int64) {
	s.writeWithControls(conn, messageID, tag, entry, resultCode, "", nil)
}

func (s *fakeLDAPServer) writeWithControls(conn net.Conn, messageID int64, tag ber.Tag, entry *fakeEntry, resultCode int64, matchedDN string, controls *ber.Packet) {
	envelope := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "LDAP Response")
	envelope.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, messageID, "MessageID"))

	op := ber.Encode(ber.ClassApplication, ber.TypeConstructed, tag, nil, "")
	if entry != nil {
		op.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, entry.dn, "DN"))
		attrs := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "Attributes")
		for _, a := range entry.attrs {
			attr := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "Attribute")
			attr.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, a.name, "Type"))
			values := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSet, nil, "Values")
			for _, v := range a.values {
				values.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, v, "Value"))
			}
			attr.AppendChild(values)
			attrs.AppendChild(attr)
		}
		op.AppendChild(attrs)
	} else {
		op.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, resultCode, "resultCode"))
		op.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, matchedDN, "matchedDN"))
		op.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "diagnosticMessage"))
	}
	envelope.AppendChild(op)
	if controls != nil {
		envelope.AppendChild(controls)
	}

	// A write error means the client went away; serveConn's next read ends.
	_, _ = conn.Write(envelope.Bytes())
}

// adDirectory answers group searches the way Active Directory does: a member
// list longer than maxValRange comes back as "member;range=<low>-<high>", and a
// request for "member;range=<low>-*" returns the next chunk.
type adDirectory struct {
	maxValRange int
	groups      map[string][]string // DN -> members
	// emptyFinalChunk makes the server report the last values as a closed
	// range and answer the request after it with an empty "<low>-*" range.
	emptyFinalChunk bool
}

func (d adDirectory) handle(req fakeSearch) fakeResult {
	var dns []string
	if req.scope == int64(ldap.ScopeBaseObject) {
		if _, ok := d.groups[req.base]; ok {
			dns = []string{req.base}
		}
	} else {
		for dn := range d.groups {
			dns = append(dns, dn)
		}
	}

	var result fakeResult
	for _, dn := range dns {
		result.entries = append(result.entries, d.entry(dn, req.attributes))
	}
	return result
}

func (d adDirectory) entry(dn string, attributes []string) fakeEntry {
	members := d.groups[dn]
	e := fakeEntry{dn: dn}

	for _, requested := range attributes {
		base, options, _ := strings.Cut(requested, ";")
		switch {
		case strings.EqualFold(requested, "cn"):
			cn, _, _ := strings.Cut(strings.TrimPrefix(dn, "CN="), ",")
			e.attrs = append(e.attrs, fakeAttr{name: "cn", values: []string{cn}})
		case strings.EqualFold(requested, "member"):
			if len(members) <= d.maxValRange {
				e.attrs = append(e.attrs, fakeAttr{name: "member", values: members})
				continue
			}
			// MS-ADTS 3.1.1.3.1.3.3: the attribute without the range option and
			// with no values, followed by the first range.
			e.attrs = append(e.attrs, fakeAttr{name: "member"}, d.chunk(members, 0))
		case strings.EqualFold(base, "member") && strings.HasPrefix(options, "range="):
			lowText, _, _ := strings.Cut(strings.TrimPrefix(options, "range="), "-")
			low, _ := strconv.Atoi(lowText)
			e.attrs = append(e.attrs, d.chunk(members, low))
		}
	}
	return e
}

func (d adDirectory) chunk(members []string, low int) fakeAttr {
	if low >= len(members) {
		return fakeAttr{name: fmt.Sprintf("member;range=%d-*", low)}
	}
	high := min(low+d.maxValRange, len(members)) - 1
	if high == len(members)-1 && !d.emptyFinalChunk {
		return fakeAttr{name: fmt.Sprintf("member;range=%d-*", low), values: members[low:]}
	}
	return fakeAttr{name: fmt.Sprintf("member;range=%d-%d", low, high), values: members[low : high+1]}
}

func memberDNs(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("CN=user%04d,OU=Users,DC=example,DC=com", i)
	}
	return out
}

func newFakeClient(t *testing.T, server *fakeLDAPServer, pool *PoolConfig) *LDAP {
	t.Helper()
	client, err := New(Config{
		Server:            server.url(),
		BaseDN:            "DC=example,DC=com",
		IsActiveDirectory: true,
		Pool:              pool,
	}, "CN=admin,DC=example,DC=com", "secret")
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })
	return client
}

// searchedAttributes lists the attribute lists of all recorded searches.
func searchedAttributes(server *fakeLDAPServer) [][]string {
	var out [][]string
	for _, s := range server.recorded() {
		out = append(out, s.attributes)
	}
	return out
}

const bigGroupDN = "CN=big,OU=Groups,DC=example,DC=com"

func TestFindGroupByDN_FollowsADMemberRanges(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name            string
		members         int
		emptyFinalChunk bool
		followUps       []string
	}{
		{name: "three chunks", members: 25, followUps: []string{"member;range=10-*", "member;range=20-*"}},
		{name: "exact multiple", members: 20, followUps: []string{"member;range=10-*"}},
		{name: "empty final chunk", members: 20, emptyFinalChunk: true, followUps: []string{"member;range=10-*", "member;range=20-*"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			want := memberDNs(tt.members)
			server := newFakeLDAPServer(t, adDirectory{
				maxValRange:     10,
				groups:          map[string][]string{bigGroupDN: want},
				emptyFinalChunk: tt.emptyFinalChunk,
			}.handle)
			client := newFakeClient(t, server, nil)

			group, err := client.FindGroupByDN(bigGroupDN)
			require.NoError(t, err)
			assert.Equal(t, want, group.Members)

			searches := searchedAttributes(server)
			require.Len(t, searches, 1+len(tt.followUps))
			for i, followUp := range tt.followUps {
				assert.Equal(t, []string{followUp}, searches[1+i])
			}
		})
	}
}

func TestFindGroupByDN_PlainMemberNeedsNoFollowUp(t *testing.T) {
	t.Parallel()

	want := memberDNs(10)
	server := newFakeLDAPServer(t, adDirectory{
		maxValRange: 10,
		groups:      map[string][]string{bigGroupDN: want},
	}.handle)
	client := newFakeClient(t, server, nil)

	group, err := client.FindGroupByDN(bigGroupDN)
	require.NoError(t, err)
	assert.Equal(t, want, group.Members)
	assert.Len(t, server.recorded(), 1, "a plain member attribute must not cause a follow-up search")
}

func TestFindGroups_FollowsADMemberRanges(t *testing.T) {
	t.Parallel()

	big := memberDNs(25)
	small := memberDNs(3)
	server := newFakeLDAPServer(t, adDirectory{
		maxValRange: 10,
		groups: map[string][]string{
			bigGroupDN:                             big,
			"CN=small,OU=Groups,DC=example,DC=com": small,
		},
	}.handle)
	client := newFakeClient(t, server, nil)

	groups, err := client.FindGroups()
	require.NoError(t, err)
	require.Len(t, groups, 2)

	byDN := map[string][]string{}
	for _, g := range groups {
		byDN[g.DN()] = g.Members
	}
	assert.Equal(t, big, byDN[bigGroupDN])
	assert.Equal(t, small, byDN["CN=small,OU=Groups,DC=example,DC=com"])
	assert.Len(t, server.recorded(), 3, "one subtree search and two follow-ups for the big group only")
}

func TestFindGroups_RangeErrorIsReported(t *testing.T) {
	t.Parallel()

	dir := adDirectory{maxValRange: 10, groups: map[string][]string{bigGroupDN: memberDNs(25)}}
	server := newFakeLDAPServer(t, func(req fakeSearch) fakeResult {
		if len(req.attributes) == 1 && strings.HasPrefix(req.attributes[0], "member;range=") {
			return fakeResult{resultCode: ldap.LDAPResultBusy}
		}
		return dir.handle(req)
	})
	client := newFakeClient(t, server, nil)

	groups, err := client.FindGroups()
	require.Error(t, err, "a failed follow-up must not come back as a short member list")
	assert.Nil(t, groups)
}

func TestGroupMembersIter_FollowsADMemberRanges(t *testing.T) {
	t.Parallel()

	want := memberDNs(25)
	server := newFakeLDAPServer(t, adDirectory{
		maxValRange: 10,
		groups:      map[string][]string{bigGroupDN: want},
	}.handle)
	// A pool of one: the follow-up must not wait for the connection the
	// first search still holds.
	client := newFakeClient(t, server, &PoolConfig{MaxConnections: 1, MinConnections: 1})

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	var got []string
	for member, err := range client.GroupMembersIter(ctx, bigGroupDN) {
		require.NoError(t, err)
		got = append(got, member)
	}
	assert.Equal(t, want, got)
}

func TestGroupMembersIter_StopsEarlyInARange(t *testing.T) {
	t.Parallel()

	server := newFakeLDAPServer(t, adDirectory{
		maxValRange: 10,
		groups:      map[string][]string{bigGroupDN: memberDNs(25)},
	}.handle)
	client := newFakeClient(t, server, nil)

	count := 0
	for _, err := range client.GroupMembersIter(context.Background(), bigGroupDN) {
		require.NoError(t, err)
		count++
		if count == 12 {
			break
		}
	}
	assert.Equal(t, 12, count)
	assert.Len(t, server.recorded(), 2, "breaking inside the second range must not request the third")
}

func TestGroupMembersIter_RangeErrorIsYielded(t *testing.T) {
	t.Parallel()

	dir := adDirectory{maxValRange: 10, groups: map[string][]string{bigGroupDN: memberDNs(25)}}
	server := newFakeLDAPServer(t, func(req fakeSearch) fakeResult {
		if len(req.attributes) == 1 && req.attributes[0] == "member;range=10-*" {
			// Answer with a range that starts somewhere else.
			return fakeResult{entries: []fakeEntry{{dn: bigGroupDN, attrs: []fakeAttr{
				{name: "member;range=5-*", values: []string{"x"}},
			}}}}
		}
		return dir.handle(req)
	})
	client := newFakeClient(t, server, nil)

	var got []string
	var lastErr error
	for member, err := range client.GroupMembersIter(context.Background(), bigGroupDN) {
		if err != nil {
			lastErr = err
			continue
		}
		got = append(got, member)
	}
	assert.Len(t, got, 10)
	require.ErrorIs(t, lastErr, errAttributeRange)
}

func TestReadAttributeRange(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		attrs   []*ldap.EntryAttribute
		want    attributeRange
		wantErr bool
	}{
		{
			name:  "plain attribute",
			attrs: []*ldap.EntryAttribute{{Name: "member", Values: []string{"a", "b"}}},
			want:  attributeRange{values: []string{"a", "b"}},
		},
		{
			name:  "first range",
			attrs: []*ldap.EntryAttribute{{Name: "member;range=0-1", Values: []string{"a", "b"}}},
			want:  attributeRange{values: []string{"a", "b"}, ranged: true, next: 2, more: true},
		},
		{
			name:  "final range, mixed case",
			attrs: []*ldap.EntryAttribute{{Name: "Member;Range=2-*", Values: []string{"c"}}},
			want:  attributeRange{values: []string{"c"}, ranged: true, low: 2},
		},
		{
			name: "empty plain attribute before the first range",
			attrs: []*ldap.EntryAttribute{
				{Name: "member"},
				{Name: "member;range=0-1", Values: []string{"a", "b"}},
			},
			want: attributeRange{values: []string{"a", "b"}, ranged: true, next: 2, more: true},
		},
		{
			name:  "empty final range",
			attrs: []*ldap.EntryAttribute{{Name: "member;range=4-*"}},
			want:  attributeRange{ranged: true, low: 4},
		},
		{
			name:  "memberOf is not member",
			attrs: []*ldap.EntryAttribute{{Name: "memberOf;range=0-1", Values: []string{"x"}}, {Name: "memberOf", Values: []string{"y"}}},
			want:  attributeRange{},
		},
		{
			name:  "other option ignored",
			attrs: []*ldap.EntryAttribute{{Name: "member;binary", Values: []string{"x"}}},
			want:  attributeRange{},
		},
		{name: "fewer values than the range names", attrs: []*ldap.EntryAttribute{{Name: "member;range=0-9", Values: []string{"a"}}}, wantErr: true},
		{name: "more values than the range names", attrs: []*ldap.EntryAttribute{{Name: "member;range=0-0", Values: []string{"a", "b"}}}, wantErr: true},
		{name: "no upper bound", attrs: []*ldap.EntryAttribute{{Name: "member;range=0"}}, wantErr: true},
		{name: "bad lower bound", attrs: []*ldap.EntryAttribute{{Name: "member;range=x-*"}}, wantErr: true},
		{name: "negative lower bound", attrs: []*ldap.EntryAttribute{{Name: "member;range=-1-*"}}, wantErr: true},
		{name: "upper below lower", attrs: []*ldap.EntryAttribute{{Name: "member;range=5-4"}}, wantErr: true},
		{
			name:    "two ranges",
			attrs:   []*ldap.EntryAttribute{{Name: "member;range=0-1"}, {Name: "member;range=2-*"}},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := readAttributeRange(&ldap.Entry{DN: "CN=g", Attributes: tt.attrs}, "member")
			if tt.wantErr {
				require.ErrorIs(t, err, errAttributeRange)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestFollowAttributeRanges_Misbehaviour(t *testing.T) {
	t.Parallel()

	entry := func(attrs ...*ldap.EntryAttribute) *ldap.SearchResult {
		return &ldap.SearchResult{Entries: []*ldap.Entry{{DN: "CN=g", Attributes: attrs}}}
	}

	tests := []struct {
		name    string
		answer  *ldap.SearchResult
		err     error
		want    []string
		wantErr error
	}{
		{name: "no form of the attribute", answer: entry(), wantErr: errAttributeRange},
		{name: "only another option of the attribute", answer: entry(&ldap.EntryAttribute{Name: "member;binary", Values: []string{"x"}}), wantErr: errAttributeRange},
		{name: "plain values end retrieval", answer: entry(&ldap.EntryAttribute{Name: "member", Values: []string{"p"}}), want: []string{"p"}},
		{name: "entry missing", answer: &ldap.SearchResult{}, wantErr: nil},
		{name: "search error", err: errors.New("boom")},
		{name: "upper bound below lower bound", answer: entry(&ldap.EntryAttribute{Name: "member;range=2-1"}), wantErr: errAttributeRange}}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var got []string
			err := followAttributeRanges(context.Background(), func(*ldap.SearchRequest) (*ldap.SearchResult, error) {
				return tt.answer, tt.err
			}, "CN=g", "member", 2, nil, func(v []string) bool {
				got = append(got, v...)
				return true
			})
			switch {
			case tt.err != nil:
				require.ErrorIs(t, err, tt.err)
			case tt.wantErr != nil:
				require.ErrorIs(t, err, tt.wantErr)
			case tt.answer != nil && len(tt.answer.Entries) == 0:
				require.Error(t, err)
			default:
				require.NoError(t, err)
				assert.Equal(t, tt.want, got)
			}
		})
	}
}

func TestFollowAttributeRanges_CancelledContext(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := followAttributeRanges(ctx, func(*ldap.SearchRequest) (*ldap.SearchResult, error) {
		t.Fatal("no search after cancellation")
		return nil, nil
	}, "CN=g", "member", 2, nil, func([]string) bool { return true })
	require.ErrorIs(t, err, context.Canceled)
}

// searchConns returns the connections that carried a search on dn.
func searchConns(server *fakeLDAPServer, dn string) map[int]bool {
	conns := map[int]bool{}
	for _, s := range server.recorded() {
		if s.base == dn {
			conns[s.conn] = true
		}
	}
	return conns
}

// Active Directory keeps the order of the values consistent only across
// range requests on one connection, so every range of a group must be read on
// the connection that returned the first one. Without a pool each new
// connection is a new dial, which the fake server counts.
func TestMemberRanges_StayOnOneConnection(t *testing.T) {
	t.Parallel()

	newServer := func(t *testing.T) *fakeLDAPServer {
		return newFakeLDAPServer(t, adDirectory{
			maxValRange: 10,
			groups:      map[string][]string{bigGroupDN: memberDNs(25)},
		}.handle)
	}

	t.Run("FindGroupByDN", func(t *testing.T) {
		t.Parallel()
		server := newServer(t)
		client := newFakeClient(t, server, nil)

		_, err := client.FindGroupByDN(bigGroupDN)
		require.NoError(t, err)
		assert.Len(t, server.recorded(), 3)
		assert.Len(t, searchConns(server, bigGroupDN), 1)
	})

	t.Run("FindGroups", func(t *testing.T) {
		t.Parallel()
		server := newServer(t)
		client := newFakeClient(t, server, nil)

		_, err := client.FindGroups()
		require.NoError(t, err)
		conns := map[int]bool{}
		for _, s := range server.recorded() {
			conns[s.conn] = true
		}
		assert.Len(t, server.recorded(), 3)
		assert.Len(t, conns, 1)
	})

	t.Run("GroupMembersIter", func(t *testing.T) {
		t.Parallel()
		server := newServer(t)
		client := newFakeClient(t, server, nil)

		for _, err := range client.GroupMembersIter(context.Background(), bigGroupDN) {
			require.NoError(t, err)
		}
		assert.Len(t, server.recorded(), 3)
		assert.Len(t, searchConns(server, bigGroupDN), 1)
	})
}

func TestFindGroupByDN_RangeErrorIsWrapped(t *testing.T) {
	t.Parallel()

	dir := adDirectory{maxValRange: 10, groups: map[string][]string{bigGroupDN: memberDNs(25)}}
	server := newFakeLDAPServer(t, func(req fakeSearch) fakeResult {
		if len(req.attributes) == 1 && req.attributes[0] == "member;range=10-*" {
			return fakeResult{entries: []fakeEntry{{dn: bigGroupDN, attrs: []fakeAttr{
				{name: "member;range=5-*", values: []string{"x"}},
			}}}}
		}
		return dir.handle(req)
	})
	client := newFakeClient(t, server, nil)

	group, err := client.FindGroupByDN(bigGroupDN)
	assert.Nil(t, group)
	require.ErrorIs(t, err, errAttributeRange)
	assert.Contains(t, err.Error(), "group search failed for DN "+bigGroupDN)
}

// A follow-up answer that carries neither a range nor plain values of the
// attribute does not say the list is complete. Ending there would hand back
// the first range as if it were every member.
func TestFindGroupByDN_FollowUpWithoutTheAttributeFails(t *testing.T) {
	t.Parallel()

	dir := adDirectory{maxValRange: 10, groups: map[string][]string{bigGroupDN: memberDNs(25)}}
	server := newFakeLDAPServer(t, func(req fakeSearch) fakeResult {
		if len(req.attributes) == 1 && req.attributes[0] == "member;range=10-*" {
			return fakeResult{entries: []fakeEntry{{dn: bigGroupDN}}}
		}
		return dir.handle(req)
	})
	client := newFakeClient(t, server, nil)

	group, err := client.FindGroupByDN(bigGroupDN)
	assert.Nil(t, group)
	require.ErrorIs(t, err, errAttributeRange)
}

func TestInitialRangeMustStartAtZero(t *testing.T) {
	t.Parallel()

	_, err := readInitialRange(&ldap.Entry{DN: "CN=g", Attributes: []*ldap.EntryAttribute{
		{Name: "member;range=2-*", Values: []string{"c"}},
	}}, "member")
	require.ErrorIs(t, err, errAttributeRange)

	r, err := readInitialRange(&ldap.Entry{DN: "CN=g", Attributes: []*ldap.EntryAttribute{
		{Name: "member", Values: []string{"a"}},
	}}, "member")
	require.NoError(t, err)
	assert.Equal(t, []string{"a"}, r.values)

	server := newFakeLDAPServer(t, func(req fakeSearch) fakeResult {
		return fakeResult{entries: []fakeEntry{{dn: bigGroupDN, attrs: []fakeAttr{
			{name: "member;range=2-*", values: []string{"c"}},
		}}}}
	})
	client := newFakeClient(t, server, nil)

	_, err = client.FindGroupByDN(bigGroupDN)
	require.ErrorIs(t, err, errAttributeRange)

	var iterErr error
	for _, err := range client.GroupMembersIter(context.Background(), bigGroupDN) {
		iterErr = err
	}
	require.ErrorIs(t, iterErr, errAttributeRange)
}
