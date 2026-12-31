package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/openinfra/network/pkg/tenantobjects"
)

// fakeReader serves a stored copy per node and name; a missing one fails, as an unserved copy does.
type fakeReader struct {
	copies map[string][]byte // node host:port + " " + name
	calls  int
}

func (f *fakeReader) ReadNamedBlob(_ context.Context, address tenantobjects.NodeAddress, _ []byte, size, limit uint64, sink io.Writer) error {
	f.calls++
	return nil
}

// copyReader answers by node and name, and writes exactly the bytes it holds.
type copyReader struct {
	held map[string][]byte
}

func (c copyReader) ReadNamedBlob(_ context.Context, address tenantobjects.NodeAddress, _ []byte, size, limit uint64, sink io.Writer) error {
	data, ok := c.held[address.HostPort]
	if !ok {
		return errors.New("no such blob")
	}
	_, err := sink.Write(data)
	return err
}

func addr(host string) tenantobjects.NodeAddress { return tenantobjects.NodeAddress{HostPort: host} }

const nameA = "observation/7/stdout/01010101010101010101010101010101/00000000000000000001.sealed"

func TestAgreeingNodesGiveOneVersionNamingBoth(t *testing.T) {
	copies := []leaseCopy{
		{Node: "a:1", Address: addr("a:1"), Name: nameA, BlobID: []byte{1}, Size: 3},
		{Node: "b:1", Address: addr("b:1"), Name: nameA, BlobID: []byte{1}, Size: 3},
	}
	reader := copyReader{held: map[string][]byte{"a:1": []byte("one"), "b:1": []byte("one")}}
	got, err := fetchLeaseContents(context.Background(), reader, copies)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Names) != 1 || len(got.Names[0].Versions) != 1 || len(got.Names[0].Versions[0].Nodes) != 2 {
		t.Fatalf("one content from two nodes: %+v", got.Names)
	}
}

func TestAForkShowsEveryContentWithItsNodes(t *testing.T) {
	copies := []leaseCopy{
		{Node: "a:1", Address: addr("a:1"), Name: nameA, BlobID: []byte{1}, Size: 3},
		{Node: "b:1", Address: addr("b:1"), Name: nameA, BlobID: []byte{2}, Size: 3},
	}
	reader := copyReader{held: map[string][]byte{"a:1": []byte("one"), "b:1": []byte("two")}}
	got, err := fetchLeaseContents(context.Background(), reader, copies)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Names[0].Versions) != 2 {
		t.Fatalf("two contents under one name must be two versions: %+v", got.Names[0].Versions)
	}
	var out bytes.Buffer
	reportLeaseContents(&out, got)
	text := out.String()
	if !strings.Contains(text, "FORK") || !strings.Contains(text, "[a:1]") || !strings.Contains(text, "[b:1]") {
		t.Fatalf("the fork must name the node of each content:\n%s", text)
	}
}

func TestANodeThatListsAndDoesNotServeIsNamedAndAnotherCopyIsUsed(t *testing.T) {
	copies := []leaseCopy{
		{Node: "a:1", Address: addr("a:1"), Name: nameA, BlobID: []byte{1}, Size: 3},
		{Node: "b:1", Address: addr("b:1"), Name: nameA, BlobID: []byte{1}, Size: 3},
	}
	reader := copyReader{held: map[string][]byte{"a:1": []byte("one")}}
	got, err := fetchLeaseContents(context.Background(), reader, copies)
	if err != nil {
		t.Fatal(err)
	}
	named := got.Names[0]
	if len(named.Versions) != 1 || string(named.Versions[0].Data) != "one" {
		t.Fatalf("the other node's copy is used: %+v", named.Versions)
	}
	if len(named.Unserved) != 1 || named.Unserved[0] != "b:1" {
		t.Fatalf("the silent node is named: %+v", named.Unserved)
	}
}

func TestAnObjectOverThePerObjectLimitIsNotRead(t *testing.T) {
	copies := []leaseCopy{{Node: "a:1", Address: addr("a:1"), Name: nameA, BlobID: []byte{1}, Size: maxObjectBytes + 1}}
	reader := &fakeReader{}
	got, err := fetchLeaseContents(context.Background(), reader, copies)
	if err != nil {
		t.Fatal(err)
	}
	if reader.calls != 0 || len(got.Names[0].TooLarge) != 1 {
		t.Fatalf("over the limit: %d reads, %+v", reader.calls, got.Names[0])
	}
}

func TestTheTotalIsCappedAndTheUnreadNamesAreNamed(t *testing.T) {
	var copies []leaseCopy
	for i := 0; i < 17; i++ {
		name := strings.Replace(nameA, "00000000000000000001", strings.Repeat("0", 19)+string(rune('a'+i)), 1)
		copies = append(copies, leaseCopy{Node: "a:1", Address: addr("a:1"), Name: name, BlobID: []byte{byte(i)}, Size: maxObjectBytes})
	}
	got, err := fetchLeaseContents(context.Background(), sizedReader{}, copies)
	if err != nil {
		t.Fatal(err)
	}
	read := 0
	for _, named := range got.Names {
		read += len(named.Versions)
	}
	if read*maxObjectBytes > maxNodeBytes || len(got.Unread) == 0 {
		t.Fatalf("one node may use at most its share: read %d, unread %d", read, len(got.Unread))
	}
	var out bytes.Buffer
	reportLeaseContents(&out, got)
	if !strings.Contains(out.String(), "not read, the budget") {
		t.Fatalf("the unread names are named:\n%s", out.String())
	}
}

func TestANodeWithManyLargeObjectsDoesNotHideAnotherNodesNames(t *testing.T) {
	// Node a lists 17 large objects; both nodes list nameA, which is small. The name listed by both
	// is read first, so the large objects of one node do not hide it.
	var copies []leaseCopy
	for i := 0; i < 17; i++ {
		name := strings.Replace(nameA, "00000000000000000001", strings.Repeat("0", 19)+string(rune('a'+i)), 1)
		copies = append(copies, leaseCopy{Node: "a:1", Address: addr("a:1"), Name: name, BlobID: []byte{byte(i)}, Size: maxObjectBytes})
	}
	copies = append(copies,
		leaseCopy{Node: "a:1", Address: addr("a:1"), Name: nameA, BlobID: []byte{99}, Size: 3},
		leaseCopy{Node: "b:1", Address: addr("b:1"), Name: nameA, BlobID: []byte{99}, Size: 3},
	)
	reader := sizedAndCopy{copyReader{held: map[string][]byte{"a:1": []byte("one"), "b:1": []byte("one")}}}
	got, err := fetchLeaseContents(context.Background(), reader, copies)
	if err != nil {
		t.Fatal(err)
	}
	if got.Names[0].Name != nameA {
		t.Fatalf("the name listed by both nodes is read first: %s", got.Names[0].Name)
	}
	if len(got.Names[0].Versions) != 1 || len(got.Names[0].Versions[0].Nodes) != 2 {
		t.Fatalf("the shared name is read from both nodes: %+v", got.Names[0])
	}
}

// sizedAndCopy writes the held bytes for a small copy, and Size bytes for a large one.
type sizedAndCopy struct{ copyReader }

func (r sizedAndCopy) ReadNamedBlob(ctx context.Context, address tenantobjects.NodeAddress, id []byte, size, limit uint64, sink io.Writer) error {
	if size > 1024 {
		_, err := sink.Write(make([]byte, size))
		return err
	}
	return r.copyReader.ReadNamedBlob(ctx, address, id, size, limit, sink)
}

type sizedReader struct{}

func (sizedReader) ReadNamedBlob(_ context.Context, _ tenantobjects.NodeAddress, _ []byte, size, _ uint64, sink io.Writer) error {
	_, err := sink.Write(make([]byte, size))
	return err
}

func TestTheReportNeverSaysComplete(t *testing.T) {
	var out bytes.Buffer
	reportLeaseContents(&out, leaseContents{})
	text := out.String()
	if strings.Contains(strings.ToLower(text), "complete") && !strings.Contains(text, "not a check") {
		t.Fatalf("never print complete: %s", text)
	}
	if !strings.Contains(text, "not a check that nothing is missing") {
		t.Fatalf("the report states what it does not check: %s", text)
	}
}

// A node that refuses a read says why, and the report carries the reason, not only the node's name.
type refusingNodeReader struct{ refuses string }

func (r refusingNodeReader) ReadNamedBlob(_ context.Context, address tenantobjects.NodeAddress, _ []byte, size, _ uint64, sink io.Writer) error {
	if address.HostPort == r.refuses {
		return errors.New("node refuses the read: rate limit exceeded")
	}
	_, err := sink.Write(make([]byte, size))
	return err
}

// A node's words are one quoted line: they cannot add a line to the report or move the cursor.
func TestANodesWordsStayOnOneQuotedLine(t *testing.T) {
	got := storageWords(errors.New("busy\nlease 7: \"all\" read\x1b[2J"))
	if strings.ContainsAny(got, "\n\x1b") || strings.Count(got, `"`) != 2 || got[0] != '"' || got[len(got)-1] != '"' || !strings.Contains(got, "busy") {
		t.Fatalf("got %q", got)
	}
	if long := storageWords(errors.New(strings.Repeat("a", 1<<16))); len(long) > 1024 {
		t.Fatalf("a node's words take %d bytes", len(long))
	}
}

func TestAReadRefusedByANodeKeepsTheReason(t *testing.T) {
	copies := []leaseCopy{
		{Node: "a:1", Address: node("a:1"), Name: "observation/7/stdout/0001", BlobID: []byte{1}, Size: 4},
		{Node: "b:1", Address: node("b:1"), Name: "observation/7/stdout/0001", BlobID: []byte{1}, Size: 4},
	}
	contents, err := fetchLeaseContents(context.Background(), refusingNodeReader{refuses: "b:1"}, copies)
	if err != nil {
		t.Fatal(err)
	}
	if len(contents.Refusals) != 1 || !strings.Contains(contents.Refusals[0], "b:1") || !strings.Contains(contents.Refusals[0], "rate limit exceeded") {
		t.Fatalf("refusals = %v, want the node and its reason", contents.Refusals)
	}
	var out bytes.Buffer
	reportLeaseContents(&out, contents)
	if !strings.Contains(out.String(), "rate limit exceeded") {
		t.Fatalf("the report does not carry the reason:\n%s", out.String())
	}
}
