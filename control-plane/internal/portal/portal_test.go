package portal_test

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/eventlog"
	"github.com/openinfra/network/internal/portal"
	"github.com/openinfra/network/internal/portalindex"
	"github.com/openinfra/network/internal/testsupport"
	"github.com/openinfra/network/internal/workloadapi"
	"github.com/openinfra/network/migrations"
)

const (
	genesis       = "0x1111111111111111111111111111111111111111111111111111111111111111"
	attestedLease = uint64(4294967296)
	commitment    = "3333333333333333333333333333333333333333333333333333333333333333"
	runningJSON   = `{"commitment_status":"verified","container_id":"c1","layout":2,"spec_commitment":"` + commitment + `","state":"RUNNING"}`
	stoppedJSON   = `{"layout":2,"state":"STOPPED","stop_reason":"LEASE_COMPLETED"}`
)

var anchor = [32]byte{0xaa}

type signer struct{ private ed25519.PrivateKey }

func newSigner(t *testing.T) signer {
	t.Helper()
	_, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return signer{private: private}
}

func (s signer) PublicKey() [32]byte {
	return [32]byte(s.private.Public().(ed25519.PublicKey))
}

func (s signer) Sign(payload []byte) [64]byte {
	return [64]byte(ed25519.Sign(s.private, payload))
}

func (s signer) providerID() string {
	key := s.PublicKey()
	digest := sha256.Sum256(key[:])
	return hex.EncodeToString(digest[:])
}

// fakeChain is finalized chain state: each lease's provider and state.
type fakeChain map[uint64]blockchainbridge.HeadLease

func (chain fakeChain) LeaseAtFinalizedHead(_ context.Context, leaseID uint64) (blockchainbridge.HeadLease, error) {
	lease, ok := chain[leaseID]
	if !ok {
		return lease, fmt.Errorf("lease %d does not exist", leaseID)
	}
	return lease, nil
}

func (chain fakeChain) TenantCalls(_ context.Context, leaseID uint64, anchorHash string) (blockchainbridge.TenantExport, error) {
	lease := chain[leaseID]
	export := blockchainbridge.TenantExport{
		Format: blockchainbridge.TenantExportFormat, Host: "node.example", Genesis: lease.Genesis,
		ProviderKeyHistory: len(lease.ProviderKeys) > 1,
		Anchor:             anchorHash, AnchorNumber: "100", Lease: strconv.FormatUint(leaseID, 10),
		Provider: "0x" + hex.EncodeToString(lease.Provider[:]), Consumer: "0x" + strings.Repeat("22", 32),
		Bridge: "none", ResourceHash: "0x" + commitment, State: lease.State, HeadState: lease.State,
		HeadNumber: strconv.FormatUint(lease.Head, 10), HeadHash: lease.HeadHash,
		ScheduledAt: "40", Scope: "consumer-signed", Answer: "not-verified", TerminalBlock: "none", HeadTerminalBlock: "none",
		EndReason: "none", EndBlock: "none", HeadEndReason: "none", HeadEndBlock: "none",
	}
	if lease.State == "completed" {
		export.Answer, export.TerminalBlock, export.HeadTerminalBlock = "holds", "90", "90"
		export.EndReason, export.EndBlock, export.HeadEndReason, export.HeadEndBlock = "tenant-stopped", "90", "tenant-stopped", "90"
	}
	return export, nil
}

func leaseOf(provider [32]byte, state string) blockchainbridge.HeadLease {
	return blockchainbridge.HeadLease{Genesis: genesis, Head: 120, HeadHash: "0x" + strings.Repeat("44", 32), Provider: provider, ProviderKeys: [][32]byte{provider}, State: state}
}

// rotated is lease after its provider changed its key to each of keys.
func rotated(lease blockchainbridge.HeadLease, keys ...[32]byte) blockchainbridge.HeadLease {
	lease.ProviderKeys = append([][32]byte{lease.Provider}, keys...)
	return lease
}

// resign signs entries again with s, under the same subject.
func resign(s signer, entries []eventlog.Entry) []eventlog.Entry {
	var signed []eventlog.Entry
	previous := eventlog.ZeroHash
	for i, entry := range entries {
		next := eventlog.Sign(s, entry.SubjectType, entry.SubjectID, uint64(i+1), previous, entry.EventType, entry.Payload, entry.ChainAnchor)
		signed = append(signed, next)
		previous = next.EventID
	}
	return signed
}

// attested signs a provider's log for one lease; steps are (event type, payload).
func attested(s signer, lease uint64, workloadID string, steps ...[2]string) []eventlog.Entry {
	var entries []eventlog.Entry
	previous := eventlog.ZeroHash
	for i, step := range steps {
		entry := eventlog.Sign(s, eventlog.SubjectProviderAttested, []byte(s.providerID()+":"+workloadID),
			uint64(i+1), previous, step[0], []byte(step[1]), &eventlog.ChainAnchor{LeaseID: lease, BlockHash: anchor})
		entries = append(entries, entry)
		previous = entry.EventID
	}
	return entries
}

func file(t *testing.T, lease uint64, entries []eventlog.Entry) portal.Log {
	t.Helper()
	data, err := portalindex.EncodeLog(entries)
	if err != nil {
		t.Fatal(err)
	}
	return portal.Log{LeaseID: lease, Data: data}
}

// newDatabase creates a separate PostgreSQL database, dropped after the test.
func newDatabase(t *testing.T) *pgxpool.Pool {
	t.Helper()
	ctx := context.Background()
	databaseURL := testsupport.RequireDatabaseURL(t)
	admin, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(admin.Close)
	name := "portal_test_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if _, err := admin.Exec(ctx, fmt.Sprintf(`CREATE DATABASE %q`, name)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := admin.Exec(ctx, fmt.Sprintf(`DROP DATABASE %q WITH (FORCE)`, name)); err != nil {
			t.Error(err)
		}
	})
	config, err := pgxpool.ParseConfig(databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	config.ConnConfig.Database = name
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool
}

// controlPlaneWorkload drives one workload to RUNNING through the Control
// Plane's own transition code, in the Control Plane's own database, and returns
// its record there and its exported log.
func controlPlaneWorkload(t *testing.T, s signer, providerKey [32]byte, providerID string) (workloadapi.Workload, []eventlog.Entry) {
	t.Helper()
	ctx, pool := context.Background(), newDatabase(t)
	if err := migrations.Apply(ctx, pool); err != nil {
		t.Fatal(err)
	}
	log := eventlog.NewPostgresRepository(pool)
	repository := workloadapi.NewPostgresRepository(pool)
	repository.SetEventLog(log, s)
	ownerID, workloadID := uuid.NewString(), uuid.NewString()
	for _, insert := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO users (user_id, display_name) VALUES ($1, 'portal-test-owner')`, []any{ownerID}},
		{`INSERT INTO providers (provider_id, public_key, protocol_version, agent_version, capabilities, status, registered_at)
		  VALUES ($1,$2,'1','test',$3,2,now())`, []any{providerID, providerKey[:], []byte{}}},
		{`INSERT INTO workloads (workload_id, request_id, owner_id, request_hash, definition, image, state,
		                         reserved_cpu_millicores, reserved_ram_mb, reserved_storage_gb)
		  VALUES ($1,$2,$3,$4,$5,$6,'REQUESTED',1000,512,10)`,
			[]any{workloadID, uuid.NewString(), ownerID, make([]byte, 32), []byte{1}, "example.invalid/image@sha256:" + strings.Repeat("b", 64)}},
	} {
		if _, err := pool.Exec(ctx, insert.sql, insert.args...); err != nil {
			t.Fatal(err)
		}
	}
	var leaseID uint64
	for _, step := range []func(workloadapi.Workload) error{
		func(item workloadapi.Workload) error { return repository.BeginScheduling(ctx, item) },
		func(item workloadapi.Workload) (err error) {
			leaseID, err = repository.AssignLease(ctx, item, providerID, [32]byte{7},
				workloadapi.ProviderCapacity{TotalCPUMillicores: 8000, TotalRAMMB: 4096, TotalStorageGB: 100})
			return err
		},
		func(item workloadapi.Workload) error { return repository.MarkLeased(ctx, item, leaseID, anchor) },
		func(item workloadapi.Workload) error { return repository.MarkDeploying(ctx, item, leaseID) },
		func(item workloadapi.Workload) error { return repository.MarkRunning(ctx, item, "container-xyz") },
	} {
		item, err := repository.ClaimNext(ctx, uuid.NewString(), time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		if err := step(item); err != nil {
			t.Fatal(err)
		}
	}
	record, err := repository.Get(ctx, workloadID, ownerID)
	if err != nil {
		t.Fatal(err)
	}
	entries, err := log.ExportSubject(ctx, eventlog.SubjectWorkloadLifecycle, []byte(workloadID), 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	return record, entries
}

func rowsOf(t *testing.T, index *portal.Index) []portal.Row {
	t.Helper()
	rows, err := index.Rows(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

// Issue #339's two database criteria. A Portal's index, dropped and rebuilt
// from the chain and the exported logs, holds exactly the same state; and a
// second Portal, with its own database, holds that state too. Both match the
// Control Plane's own record, whose database no Portal ever opens.
func TestAPortalRebuildsTheSameStateAndTwoPortalsAgree(t *testing.T) {
	ctx := context.Background()
	provider, controlPlane := newSigner(t), newSigner(t)
	record, lifecycle := controlPlaneWorkload(t, controlPlane, provider.PublicKey(), provider.providerID())
	recordLease, err := strconv.ParseUint(record.LeaseID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	chain := fakeChain{
		recordLease:       leaseOf(provider.PublicKey(), "active"),
		attestedLease:     leaseOf(provider.PublicKey(), "completed"),
		attestedLease + 1: leaseOf(provider.PublicKey(), "active"),
	}
	logs := []portal.Log{
		file(t, recordLease, lifecycle),
		file(t, attestedLease, attested(provider, attestedLease, "w-ended", [2]string{"RUNNING", runningJSON}, [2]string{"STOPPED", stoppedJSON})),
		file(t, attestedLease+1, attested(provider, attestedLease+1, "w-running", [2]string{"RUNNING", runningJSON})),
	}
	options := portal.Options{Genesis: genesis, ControlPlaneKeys: [][32]byte{controlPlane.PublicKey()}}

	firstDatabase := newDatabase(t)
	first := portal.NewIndex(firstDatabase)
	if _, _, err := first.Rebuild(ctx, chain, logs, options); err != nil {
		t.Fatal(err)
	}
	before := rowsOf(t, first)
	if len(before) != 3 {
		t.Fatalf("want 3 rows, got %+v", before)
	}
	fromRecord, ended, running := before[0], before[1], before[2]
	if fromRecord.WorkloadID != record.WorkloadID || fromRecord.State != record.State || fromRecord.ProviderID != record.ProviderID ||
		fromRecord.ContainerID != record.ContainerID || fromRecord.ErrorCode != record.ErrorCode || fromRecord.LeaseID != recordLease {
		t.Fatalf("the Portal's row differs from the Control Plane's record:\nportal: %+v\nrecord: %+v", fromRecord, record)
	}
	if fromRecord.SignedBy != portal.SignedByControlPlane || fromRecord.Verdict != "not verified" || len(fromRecord.Reasons) == 0 {
		t.Fatalf("a Control Plane's word must not read as verified: %+v", fromRecord)
	}
	if ended.State != "STOPPED" || ended.StopReason != "LEASE_COMPLETED" || ended.WhoAsked != "consumer-signed" ||
		ended.WhoScheduled != "consumer-signed" ||
		ended.Verdict != "verified" || len(ended.Reasons) != 0 || ended.SignedBy != portal.SignedByProvider || ended.WorkloadID != "w-ended" {
		t.Fatalf("unexpected ended lease: %+v", ended)
	}
	if running.State != "RUNNING" || running.ContainerID != "c1" || running.LeaseState != "active" {
		t.Fatalf("unexpected running lease: %+v", running)
	}

	// The database is wiped: the whole schema goes, then a rebuild.
	if _, err := firstDatabase.Exec(ctx, `DROP SCHEMA public CASCADE; CREATE SCHEMA public`); err != nil {
		t.Fatal(err)
	}
	if _, err := first.Rows(ctx); err == nil {
		t.Fatal("the index survived the wipe: the test proves nothing")
	}
	if _, _, err := first.Rebuild(ctx, chain, logs, options); err != nil {
		t.Fatal(err)
	}
	if after := rowsOf(t, first); !reflect.DeepEqual(before, after) {
		t.Fatalf("the rebuilt index differs:\nbefore: %+v\nafter:  %+v", before, after)
	}

	// Another Portal, its own database, the logs in another order.
	second := portal.NewIndex(newDatabase(t))
	if _, _, err := second.Rebuild(ctx, chain, []portal.Log{logs[2], logs[0], logs[1]}, options); err != nil {
		t.Fatal(err)
	}
	if other := rowsOf(t, second); !reflect.DeepEqual(before, other) {
		t.Fatalf("two Portals disagree:\nfirst:  %+v\nsecond: %+v", before, other)
	}
}

// Issue #339's third criterion, and every log a Portal must not index. Each
// refusal leaves the index exactly as it was, even with a good log beside it.
func TestARefusedLogChangesNothing(t *testing.T) {
	ctx := context.Background()
	provider, stranger, controlPlane := newSigner(t), newSigner(t), newSigner(t)
	const lease, other, active, turned, beside = attestedLease, attestedLease + 1, attestedLease + 2, attestedLease + 3, attestedLease + 4
	chain := fakeChain{
		lease:  leaseOf(provider.PublicKey(), "completed"),
		other:  leaseOf(provider.PublicKey(), "completed"),
		active: leaseOf(provider.PublicKey(), "active"),
		beside: leaseOf(provider.PublicKey(), "active"),
		turned: rotated(leaseOf(provider.PublicKey(), "completed"), newSigner(t).PublicKey()),
	}
	options := portal.Options{Genesis: genesis, ControlPlaneKeys: [][32]byte{controlPlane.PublicKey()}}
	index := portal.NewIndex(newDatabase(t))
	good := file(t, beside, attested(provider, beside, "w-good", [2]string{"RUNNING", runningJSON}))
	if _, _, err := index.Rebuild(ctx, chain, []portal.Log{good}, options); err != nil {
		t.Fatal(err)
	}
	before := rowsOf(t, index)

	full := func() []eventlog.Entry {
		return attested(provider, lease, "w1", [2]string{"RUNNING", runningJSON}, [2]string{"STOPPED", stoppedJSON})
	}
	edit := func(change func([]eventlog.Entry)) []eventlog.Entry {
		entries := full()
		change(entries)
		return entries
	}
	lifecycle := func(s signer, providerID, state string) []eventlog.Entry {
		var entries []eventlog.Entry
		previous := eventlog.ZeroHash
		for i, step := range [][2]string{{"SCHEDULING", ""}, {"LEASE_PENDING", providerID}, {"LEASED", ""}, {state, "c1"}} {
			entry := eventlog.Sign(s, eventlog.SubjectWorkloadLifecycle, []byte("w2"), uint64(i+1), previous, step[0], []byte(step[1]),
				&eventlog.ChainAnchor{LeaseID: lease, BlockHash: anchor})
			entries = append(entries, entry)
			previous = entry.EventID
		}
		return entries
	}
	for name, c := range map[string]struct {
		log     portal.Log
		options portal.Options
		want    error // nil: any refusal
	}{
		"unsigned event":                                 {log: file(t, lease, edit(func(e []eventlog.Entry) { e[1].Signature = [64]byte{} }))},
		"changed payload":                                {log: file(t, lease, edit(func(e []eventlog.Entry) { e[0].Payload = []byte(strings.Replace(runningJSON, "c1", "c2", 1)) }))},
		"signed by a stranger":                           {log: file(t, lease, resign(stranger, full())), want: portal.ErrWrongSigner},
		"a stranger's own subject":                       {log: file(t, lease, attested(stranger, lease, "w1", [2]string{"RUNNING", runningJSON}, [2]string{"STOPPED", stoppedJSON})), want: portal.ErrWrongSigner},
		"the provider's keys, another subject":           {log: file(t, lease, resign(provider, attested(stranger, lease, "w1", [2]string{"RUNNING", runningJSON}, [2]string{"STOPPED", stoppedJSON}))), want: portal.ErrWrongProvider},
		"signed by a stranger, provider changed its key": {log: file(t, turned, resign(stranger, attested(provider, turned, "w1", [2]string{"RUNNING", runningJSON}, [2]string{"STOPPED", stoppedJSON}))), want: portal.ErrWrongSigner},
		"workload id with a zero byte":                   {log: file(t, active, attested(provider, active, "w\x00", [2]string{"RUNNING", runningJSON})), want: portal.ErrUnreadable},
		"workload id not UTF-8":                          {log: file(t, active, attested(provider, active, "w\xff", [2]string{"RUNNING", runningJSON})), want: portal.ErrUnreadable},
		"workload id too long":                           {log: file(t, active, attested(provider, active, strings.Repeat("w", 300), [2]string{"RUNNING", runningJSON})), want: portal.ErrUnreadable},
		"cut at the end":                                 {log: file(t, lease, full()[:1])},
		"cut at the start":                               {log: file(t, lease, full()[1:])},
		"given for another lease":                        {log: file(t, other, full()), want: portal.ErrLeaseMismatch},
		"a lease that does not exist":                    {log: file(t, 12, attested(provider, 12, "w1", [2]string{"RUNNING", runningJSON}))},
		"empty log":                                      {log: file(t, lease, nil), want: portalindex.ErrEmptyLog},
		"another chain":                                  {log: file(t, lease, full()), options: portal.Options{Genesis: "0x" + strings.Repeat("22", 32)}, want: portal.ErrWrongChain},
		"control plane: untrusted key":                   {log: file(t, lease, lifecycle(stranger, provider.providerID(), "STOPPED")), want: portalindex.ErrUntrustedSigner},
		"control plane: no trusted key":                  {log: file(t, lease, lifecycle(controlPlane, provider.providerID(), "STOPPED")), options: portal.Options{Genesis: genesis}, want: portalindex.ErrUntrustedSigner},
		"control plane: cut at the end":                  {log: file(t, lease, lifecycle(controlPlane, provider.providerID(), "RUNNING")), want: portal.ErrCutLog},
		"control plane: another lease":                   {log: file(t, other, lifecycle(controlPlane, provider.providerID(), "STOPPED")), want: portal.ErrLeaseMismatch},
		"control plane: another provider":                {log: file(t, lease, lifecycle(controlPlane, stranger.providerID(), "STOPPED")), want: portal.ErrWrongProvider},
	} {
		t.Run(name, func(t *testing.T) {
			if c.options.Genesis == "" {
				c.options = options
			}
			_, _, err := index.Rebuild(ctx, chain, []portal.Log{good, c.log}, c.options)
			if err == nil {
				t.Fatal("the log was accepted")
			}
			if c.want != nil && !errors.Is(err, c.want) {
				t.Fatalf("refused for another reason: %v", err)
			}
			t.Log(err)
			if after := rowsOf(t, index); !reflect.DeepEqual(before, after) {
				t.Fatalf("a refused log changed the index: %+v", after)
			}
		})
	}

	// The same logs, uncut and given for their own lease, are accepted: the
	// refusals above are about the change, not the fixture.
	if _, _, err := index.Rebuild(ctx, chain, []portal.Log{good, file(t, lease, full())}, options); err != nil {
		t.Fatal(err)
	}
	if _, _, err := index.Rebuild(ctx, chain, []portal.Log{good, file(t, lease, lifecycle(controlPlane, provider.providerID(), "STOPPED"))}, options); err != nil {
		t.Fatal(err)
	}
	if _, _, err := index.Rebuild(ctx, chain, []portal.Log{good, good}, options); err == nil {
		t.Fatal("a lease given twice was accepted")
	}
	if _, _, err := index.Rebuild(ctx, chain, nil, options); !errors.Is(err, portal.ErrNoLogs) {
		t.Fatalf("an empty rebuild must not erase the index: %v", err)
	}
}

// A provider that changed its key: an entry signed by any key that has served it
// is accepted, the row says the key was not dated, and it is never verified.
func TestALogOfAProviderThatChangedItsKeyIsNeverVerified(t *testing.T) {
	provider, second, third := newSigner(t), newSigner(t), newSigner(t)
	chain := fakeChain{attestedLease: rotated(leaseOf(provider.PublicKey(), "completed"), third.PublicKey(), second.PublicKey())}
	entries := attested(provider, attestedLease, "w1", [2]string{"RUNNING", runningJSON}, [2]string{"STOPPED", stoppedJSON})
	for name, s := range map[string]signer{"first key": provider, "past key": second, "present key": third} {
		row, _, err := portal.Derive(context.Background(), chain, file(t, attestedLease, resign(s, entries)), portal.Options{Genesis: genesis})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if row.SignedBy != portal.SignedByProviderKeyNotDated || row.Verdict != "not verified" || len(row.Reasons) == 0 {
			t.Fatalf("%s: %+v", name, row)
		}
	}
}

// Every refused lease is named in one pass, and the index carries the oldest
// block it was read at.
func TestEveryRefusedLeaseIsNamedAndTheBlockReadIsKept(t *testing.T) {
	ctx := context.Background()
	provider := newSigner(t)
	running := func(lease uint64) portal.Log {
		return file(t, lease, attested(provider, lease, "w", [2]string{"RUNNING", runningJSON}))
	}
	older := leaseOf(provider.PublicKey(), "active")
	older.Head, older.HeadHash = 110, "0x"+strings.Repeat("55", 32)
	chain := fakeChain{
		1: leaseOf(provider.PublicKey(), "active"), 2: older,
		3: leaseOf(provider.PublicKey(), "completed"), 4: leaseOf(provider.PublicKey(), "completed"),
	}
	index := portal.NewIndex(newDatabase(t))
	if _, _, err := index.Rebuild(ctx, chain, []portal.Log{running(1), running(2)}, portal.Options{Genesis: genesis}); err != nil {
		t.Fatal(err)
	}
	want := portal.AsOf{Block: 110, Hash: older.HeadHash}
	_, _, err := index.Rebuild(ctx, chain, []portal.Log{running(3), running(1), running(4)}, portal.Options{Genesis: genesis})
	if err == nil || !strings.Contains(err.Error(), "lease 3:") || !strings.Contains(err.Error(), "lease 4:") || strings.Contains(err.Error(), "lease 1:") {
		t.Fatalf("want leases 3 and 4 named: %v", err)
	}
	if got, err := index.AsOf(ctx); err != nil || got != want {
		t.Fatalf("as of %+v, %v; want %+v", got, err, want)
	}
}

// Rows lists leases by their number: 9 before 10, not as text.
func TestRowsAreListedByLeaseNumber(t *testing.T) {
	provider := newSigner(t)
	chain := fakeChain{}
	var logs []portal.Log
	for _, lease := range []uint64{10, attestedLease, 9} {
		chain[lease] = leaseOf(provider.PublicKey(), "active")
		logs = append(logs, file(t, lease, attested(provider, lease, fmt.Sprintf("w-%d", lease), [2]string{"RUNNING", runningJSON})))
	}
	index := portal.NewIndex(newDatabase(t))
	if _, _, err := index.Rebuild(context.Background(), chain, logs, portal.Options{Genesis: genesis}); err != nil {
		t.Fatal(err)
	}
	var listed []uint64
	for _, row := range rowsOf(t, index) {
		listed = append(listed, row.LeaseID)
	}
	if want := []uint64{9, 10, attestedLease}; !slices.Equal(listed, want) {
		t.Fatalf("listed %v, want %v", listed, want)
	}
}
