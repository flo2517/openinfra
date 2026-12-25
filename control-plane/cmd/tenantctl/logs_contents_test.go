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

func TestTheTotalIsCappedAcrossNames(t *testing.T) {
	var copies []leaseCopy
	for i := 0; i < 17; i++ {
		name := strings.Replace(nameA, "00000000000000000001", strings.Repeat("0", 19)+string(rune('a'+i)), 1)
		copies = append(copies, leaseCopy{Node: "a:1", Address: addr("a:1"), Name: name, BlobID: []byte{byte(i)}, Size: maxObjectBytes})
	}
	reader := &sizedReader{}
	_, err := fetchLeaseContents(context.Background(), reader, copies)
	if err == nil || !strings.Contains(err.Error(), "more than") {
		t.Fatalf("the total must stop the read: %v", err)
	}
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
