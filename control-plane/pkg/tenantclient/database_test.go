package tenantclient

import (
	"bytes"
	"testing"

	"github.com/openinfra/network/internal/specdomain"
	"github.com/openinfra/network/internal/tenantsecrets"
	agentv1 "github.com/openinfra/network/protocol/generated/go/agent/v1"
	"google.golang.org/protobuf/proto"
)

const dbDigest = "postgres@sha256:" +
	"5bf055c7e002b432aea71501b03b09c53097f68e4456a87529efb48637fae579"

func goodDatabase() DatabaseInputs {
	return DatabaseInputs{
		Image:        dbDigest,
		StorageBytes: 1 << 30,
		MemoryBytes:  512 << 20,
		NanoCPUs:     1_000_000_000,
		PidsLimit:    256,
		ServerKey:    bytes.Repeat([]byte{0x11}, 32),
		GroupID:      bytes.Repeat([]byte{0x22}, 32),
	}
}

func databaseSecrets() []tenantsecrets.Secret {
	var out []tenantsecrets.Secret
	for _, name := range DatabaseSecretNames {
		out = append(out, tenantsecrets.Secret{Name: name, Value: []byte("x")})
	}
	return out
}

func TestValidateDatabaseRefusesWhatTheAgentWouldRefuse(t *testing.T) {
	bad := map[string]func(*DatabaseInputs){
		"a tag":         func(d *DatabaseInputs) { d.Image = "postgres:18" },
		"a short pin":   func(d *DatabaseInputs) { d.ServerKey = d.ServerKey[:31] },
		"a short group": func(d *DatabaseInputs) { d.GroupID = d.GroupID[:31] },
		"a zero group":  func(d *DatabaseInputs) { d.GroupID = make([]byte, 32) },
		"no storage":    func(d *DatabaseInputs) { d.StorageBytes = 0 },
		"no memory":     func(d *DatabaseInputs) { d.MemoryBytes = 0 },
	}
	for name, mutate := range bad {
		d := goodDatabase()
		mutate(&d)
		if err := ValidateDatabase(d); err == nil {
			t.Fatalf("%s must be refused", name)
		}
	}
	if err := ValidateDatabase(goodDatabase()); err != nil {
		t.Fatalf("a good block must pass: %v", err)
	}
}

func TestDatabaseSpecCarriesTheBlockUnderV3WithItsThreeSecrets(t *testing.T) {
	salt := bytes.Repeat([]byte{0xa5}, SaltLen)
	d := goodDatabase()
	spec, err := BuildSpecBytes(SpecInputs{
		WorkloadID: "67e55044-10b1-426f-9247-bb680e5fe0c8",
		Database:   &d,
		Secrets:    databaseSecrets(),
	}, salt)
	if err != nil {
		t.Fatal(err)
	}
	var request agentv1.DeployRequest
	if err := proto.Unmarshal(spec[SaltLen:], &request); err != nil {
		t.Fatal(err)
	}
	block := request.GetDatabase()
	if block == nil || block.GetEngine() != "postgresql" || block.GetVersion() != 18 ||
		block.GetUsername() != "tenant" || block.GetDatabase() != "app" ||
		!bytes.Equal(block.GetServerKey(), d.ServerKey) || !bytes.Equal(block.GetGroupId(), d.GroupID) {
		t.Fatalf("the database block did not round-trip: %v", block)
	}
	if len(request.GetSecrets()) != 3 {
		t.Fatalf("a database spec carries exactly three secrets, got %d", len(request.GetSecrets()))
	}
	fields, err := specdomain.TopLevelFields(spec[SaltLen:])
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range fields {
		found = found || f == 19
	}
	if !found {
		t.Fatalf("field 19 must be a top-level field of the sealed spec, got %v", fields)
	}
}

func TestDatabaseSpecRefusesOtherSecretsAndAFunction(t *testing.T) {
	salt := bytes.Repeat([]byte{0xa5}, SaltLen)
	d := goodDatabase()
	wid := "67e55044-10b1-426f-9247-bb680e5fe0c8"
	extra := append(databaseSecrets(), tenantsecrets.Secret{Name: "api_token", Value: []byte("x")})
	if _, err := BuildSpecBytes(SpecInputs{WorkloadID: wid, Database: &d, Secrets: extra}, salt); err == nil {
		t.Fatal("a database spec with an extra secret must be refused")
	}
	if _, err := BuildSpecBytes(SpecInputs{WorkloadID: wid, Database: &d}, salt); err == nil {
		t.Fatal("a database spec without its three secrets must be refused")
	}
	fn := &FunctionInputs{ImageDigest: goodDigest, MemoryMB: 128}
	if _, err := BuildSpecBytes(SpecInputs{WorkloadID: wid, Database: &d, Function: fn, Secrets: databaseSecrets()}, salt); err == nil {
		t.Fatal("a spec cannot be both a database and a function")
	}
}
