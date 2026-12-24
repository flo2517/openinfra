package storagechallenge

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"slices"
	"testing"
	"time"
)

const vectorsPath = "../../../sdk/vectors/storage-challenge.json"

// content is the bytes of a test blob: (i + first) mod 251.
func content(first byte, size int) []byte {
	data := make([]byte, size)
	for i := range data {
		data[i] = byte((i + int(first)) % 251)
	}
	return data
}

func tree(t *testing.T, sizes ...int) (Tree, map[Hash][]byte) {
	t.Helper()
	var blobs []Blob
	data := map[Hash][]byte{}
	for i, size := range sizes {
		// Ids that are not in the order given.
		id := Hash{byte(100 - i), byte(i)}
		data[id] = content(byte(i), size)
		blob, err := NewBlob(id, data[id])
		if err != nil {
			t.Fatal(err)
		}
		blobs = append(blobs, blob)
	}
	out, err := NewTree(blobs)
	if err != nil {
		t.Fatal(err)
	}
	return out, data
}

func answer(t *testing.T, tr Tree, data map[Hash][]byte, index uint64) Answer {
	t.Helper()
	blob, local, ok := tr.Locate(index)
	if !ok {
		t.Fatalf("no leaf %d", index)
	}
	whole := data[blob.ID]
	a, ok := tr.Prove(index, whole[local*LeafSize:min(len(whole), int(local+1)*LeafSize)])
	if !ok {
		t.Fatalf("no proof of leaf %d", index)
	}
	return a
}

func TestEveryLeafOfACommitmentVerifiesAndNothingElseDoes(t *testing.T) {
	for _, sizes := range [][]int{
		{1}, {LeafSize}, {LeafSize + 1}, {3 * LeafSize, 7},
		{1, 2*LeafSize + 5, LeafSize, 9, 5 * LeafSize},
	} {
		tr, data := tree(t, sizes...)
		c := tr.Commitment()
		for i := uint64(0); i < c.Leaves; i++ {
			a := answer(t, tr, data, i)
			if !c.Verify(i, a) {
				t.Fatalf("%v: leaf %d does not verify", sizes, i)
			}
			if c.Verify((i+1)%c.Leaves, a) && c.Leaves > 1 {
				t.Fatalf("%v: leaf %d verifies as the next", sizes, i)
			}
			wrong := a
			wrong.Leaf = slices.Clone(a.Leaf)
			wrong.Leaf[0] ^= 1
			if c.Verify(i, wrong) {
				t.Fatalf("%v: changed bytes of leaf %d verify", sizes, i)
			}
			wrong = a
			wrong.BlobLeaves++
			if c.Verify(i, wrong) {
				t.Fatalf("%v: leaf %d verifies with another count", sizes, i)
			}
			if len(a.Path) > 0 {
				wrong = a
				wrong.Path = slices.Clone(a.Path)
				wrong.Path[0].Left = !wrong.Path[0].Left
				if c.Verify(i, wrong) {
					t.Fatalf("%v: leaf %d verifies with a sibling on the other side", sizes, i)
				}
				wrong.Path = a.Path[1:]
				if c.Verify(i, wrong) {
					t.Fatalf("%v: leaf %d verifies with a short path", sizes, i)
				}
			}
		}
		if c.Verify(c.Leaves, answer(t, tr, data, 0)) {
			t.Fatalf("%v: a leaf past the end verifies", sizes)
		}
		if _, ok := tr.Prove(c.Leaves, nil); ok {
			t.Fatalf("%v: a proof past the end", sizes)
		}
	}
}

func TestCountsThatWouldWrapAreRefused(t *testing.T) {
	tr, data := tree(t, LeafSize, 9)
	c := tr.Commitment()
	a := answer(t, tr, data, 0)
	a.Path = []Step{{a.Path[0].Hash, ^uint64(0), true}}
	if c.Verify(0, a) {
		t.Fatal("a count that wraps verifies")
	}
}

func TestABlobListedTwiceOrAnEmptyOneIsRefused(t *testing.T) {
	blob, _ := NewBlob(Hash{1}, []byte("x"))
	if _, err := NewTree([]Blob{blob, blob}); err == nil {
		t.Fatal("the same blob twice")
	}
	if _, err := NewTree(nil); err == nil {
		t.Fatal("nothing")
	}
	if _, err := NewBlob(Hash{1}, nil); err == nil {
		t.Fatal("an empty blob")
	}
}

func TestEveryCommitmentIsSampled(t *testing.T) {
	c := Challenge{Nonce: Hash{1}}
	for _, n := range []int{1, 3, 15, 16, MaxCommitments} {
		commitments := make([]Commitment, n)
		for i := range commitments {
			commitments[i].Leaves = uint64(i + 1)
		}
		samples, err := c.Samples(commitments)
		if err != nil || len(samples) != max(MinSamples, SamplesEach*n) {
			t.Fatalf("%d commitments: %d samples, %v", n, len(samples), err)
		}
		seen := map[int]int{}
		for _, s := range samples {
			seen[s.Commitment]++
			if s.Leaf >= commitments[s.Commitment].Leaves {
				t.Fatalf("%d commitments: leaf %d out of range", n, s.Leaf)
			}
		}
		if len(seen) != n {
			t.Fatalf("%d commitments, %d sampled", n, len(seen))
		}
		for c, asked := range seen {
			if asked < SamplesEach {
				t.Fatalf("%d commitments: %d leaves of the %dth", n, asked, c)
			}
		}
	}
	if _, err := c.Samples(make([]Commitment, MaxCommitments+1)); err == nil {
		t.Fatal("too many commitments")
	}
	if _, err := c.Samples([]Commitment{{}}); err == nil {
		t.Fatal("an empty commitment")
	}
	if Deadline(200) != 10*time.Second || Deadline(257) != 20*time.Second || Deadline(3328) != 130*time.Second {
		t.Fatal("deadline")
	}
}

type vectorFile struct {
	LeafBytes int `json:"leaf_bytes"`
	// Blob k of a commitment holds (i + first) mod 251 for i below size.
	Commitments []vectorCommitment `json:"commitments"`
	Challenge   struct {
		Genesis   string         `json:"genesis"`
		Seed      string         `json:"seed"`
		Node      string         `json:"node"`
		Validator string         `json:"validator"`
		Nonce     string         `json:"nonce"`
		Samples   []vectorSample `json:"samples"`
	} `json:"challenge"`
	Statements vectorStatements `json:"statements"`
}

// vectorStatements are the bytes signed for the challenge above, in round
// Round at time TimeUnix, with a validator signature of 64 bytes of 6, leaves
// hashing to 7, a TLS key of 8 and an expiry of ExpiresUnix.
type vectorStatements struct {
	Round       uint64 `json:"round"`
	TimeUnix    uint64 `json:"time_unix"`
	ExpiresUnix uint64 `json:"expires_unix"`
	Challenge   string `json:"challenge"`
	Answer      string `json:"answer"`
	TLS         string `json:"tls"`
}

type vectorCommitment struct {
	Blobs   []vectorBlob   `json:"blobs"`
	Root    string         `json:"root"`
	Leaves  uint64         `json:"leaves"`
	Answers []vectorAnswer `json:"answers"`
}

type vectorBlob struct {
	ID    string `json:"id"`
	First byte   `json:"first"`
	Size  int    `json:"size"`
	Root  string `json:"challenge_root"`
}

type vectorAnswer struct {
	Index      uint64       `json:"index"`
	BlobPath   []string     `json:"blob_path"`
	BlobLeaves uint64       `json:"blob_leaves"`
	Path       []vectorStep `json:"path"`
}

type vectorStep struct {
	Hash   string `json:"hash"`
	Leaves uint64 `json:"leaves"`
	Left   bool   `json:"left"`
}

type vectorSample struct {
	Commitment int    `json:"commitment"`
	Leaf       uint64 `json:"leaf"`
}

func vectors(t *testing.T) vectorFile {
	t.Helper()
	out := vectorFile{LeafBytes: LeafSize}
	var commitments []Commitment
	for _, sizes := range [][]int{{1}, {LeafSize, 2*LeafSize + 5, 9}, {3*LeafSize + 1, 7, LeafSize + 1, 1, 5 * LeafSize}} {
		tr, data := tree(t, sizes...)
		c := tr.Commitment()
		commitments = append(commitments, c)
		v := vectorCommitment{Root: hex.EncodeToString(c.Root[:]), Leaves: c.Leaves}
		for _, blob := range tr.blobs {
			root := blob.Root()
			v.Blobs = append(v.Blobs, vectorBlob{
				hex.EncodeToString(blob.ID[:]), data[blob.ID][0], len(data[blob.ID]), hex.EncodeToString(root[:]),
			})
		}
		for _, index := range []uint64{0, c.Leaves / 2, c.Leaves - 1} {
			a := answer(t, tr, data, index)
			va := vectorAnswer{Index: index, BlobPath: []string{}, BlobLeaves: a.BlobLeaves, Path: []vectorStep{}}
			for _, h := range a.BlobPath {
				va.BlobPath = append(va.BlobPath, hex.EncodeToString(h[:]))
			}
			for _, s := range a.Path {
				va.Path = append(va.Path, vectorStep{hex.EncodeToString(s.Hash[:]), s.Leaves, s.Left})
			}
			v.Answers = append(v.Answers, va)
		}
		out.Commitments = append(out.Commitments, v)
	}
	challenge := Challenge{Genesis: Hash{1}, Seed: Hash{2}, Node: Hash{3}, Validator: Hash{4}, Nonce: Hash{5}}
	out.Challenge.Genesis = hex.EncodeToString(challenge.Genesis[:])
	out.Challenge.Seed = hex.EncodeToString(challenge.Seed[:])
	out.Challenge.Node = hex.EncodeToString(challenge.Node[:])
	out.Challenge.Validator = hex.EncodeToString(challenge.Validator[:])
	out.Challenge.Nonce = hex.EncodeToString(challenge.Nonce[:])
	samples, err := challenge.Samples(commitments)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range samples {
		out.Challenge.Samples = append(out.Challenge.Samples, vectorSample{s.Commitment, s.Leaf})
	}
	st := vectorStatements{Round: 9, TimeUnix: 1_700_000_000, ExpiresUnix: 1_700_003_600}
	signed := ChallengeStatement(challenge, st.Round, st.TimeUnix)
	signature := bytes.Repeat([]byte{6}, 64)
	st.Challenge = hex.EncodeToString(signed)
	st.Answer = hex.EncodeToString(AnswerStatement(signed, signature, Hash{7}))
	st.TLS = hex.EncodeToString(TLSStatement(challenge.Genesis, challenge.Validator, Hash{8}, st.ExpiresUnix))
	out.Statements = st
	return out
}

// Run with OPENINFRA_REGENERATE_CHALLENGE_VECTORS=1 to write the file.
func TestSharedVectors(t *testing.T) {
	want, err := json.MarshalIndent(vectors(t), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	want = append(want, '\n')
	if os.Getenv("OPENINFRA_REGENERATE_CHALLENGE_VECTORS") != "" {
		if err := os.WriteFile(vectorsPath, want, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile(vectorsPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Fatal("sdk/vectors/storage-challenge.json differs from what this package computes")
	}
}
