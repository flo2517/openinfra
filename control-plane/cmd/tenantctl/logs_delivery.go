package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/openinfra/network/internal/envelopesig"
	"github.com/openinfra/network/pkg/tenantclient"
)

// pendingDelivery is the sealed envelope of a scheduled lease that the mailboxes do not all hold yet. It is sealed
// for the provider and signed by the consumer, so it holds nothing a mailbox or a reader could not see anyway. It is
// kept, durable and private, so that a rerun delivers the same envelope again instead of paying for a second lease.
type pendingDelivery struct {
	LeaseID   uint64   `json:"lease_id"`
	Envelope  []byte   `json:"envelope"`
	Signature []byte   `json:"signature"`
	Locators  []string `json:"locators"`
}

// pendingDeliveryPath is beside the submit journal of the workload id, the same folder and name rule.
func pendingDeliveryPath(workloadID string) string {
	return filepath.Clean("logs-delivery-" + workloadID + ".json")
}

// savePendingDelivery writes the pending envelope durably and privately, before anything is delivered.
func savePendingDelivery(path string, p pendingDelivery) error {
	blob, err := json.Marshal(p)
	if err != nil {
		return err
	}
	if err := writeFileDurable(path, blob); err != nil {
		return fmt.Errorf("keep the envelope in %s: %w", path, err)
	}
	return nil
}

// loadPendingDelivery reads the pending envelope. A missing file is not an error: nothing is pending.
func loadPendingDelivery(path string) (pendingDelivery, bool, error) {
	blob, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return pendingDelivery{}, false, nil
	}
	if err != nil {
		return pendingDelivery{}, false, fmt.Errorf("read the pending envelope %s: %w", path, err)
	}
	var p pendingDelivery
	if err := json.Unmarshal(blob, &p); err != nil {
		return pendingDelivery{}, false, fmt.Errorf("the pending envelope %s is not valid: %w", path, err)
	}
	if len(p.Envelope) == 0 || len(p.Signature) == 0 || len(p.Locators) == 0 {
		return pendingDelivery{}, false, fmt.Errorf("the pending envelope %s is empty: nothing can be redelivered from it", path)
	}
	return p, true, nil
}

// redeliver PUTs the saved envelope to every locator with the saved signature. It never schedules a lease and
// never pays: only the PUTs run. It returns one outcome per locator, in the saved order.
func (p pendingDelivery) redeliver(ctx context.Context, clients map[string]*http.Client) []tenantclient.LocatorResult {
	var out []tenantclient.LocatorResult
	for _, locator := range p.Locators {
		client := http.DefaultClient
		if own := clients[locator]; own != nil {
			client = own
		}
		status, err := tenantclient.PutEnvelope(ctx, client, locator, p.LeaseID, p.Envelope, p.Signature)
		out = append(out, tenantclient.LocatorResult{Locator: locator, StatusCode: status, Err: err})
	}
	return out
}

// signUnderKeyInForce signs the saved envelope again when the account changed its key since it was saved: the
// mailboxes take a PUT only under the key in force. The envelope itself is the same.
func (p *pendingDelivery) signUnderKeyInForce(genesis [32]byte, wallet ed25519.PrivateKey) {
	key := [32]byte(wallet.Public().(ed25519.PublicKey))
	if !envelopesig.Verify(genesis, p.LeaseID, p.Envelope, key, p.Signature) {
		p.Signature = envelopesig.Sign(wallet, genesis, p.LeaseID, p.Envelope)
	}
}

// deliveredAll reports whether every outcome holds the envelope.
func deliveredAll(results []tenantclient.LocatorResult) bool {
	for _, r := range results {
		if !r.OK() {
			return false
		}
	}
	return true
}

// checkLeaseDeliverable reads the lease before anything is sent. A lease that is not on the chain, belongs to
// another account, or has ended was never going to run: the mailboxes answer 409 for it too, so a 409 proves
// nothing. The refusal names the refund, and nothing is sent.
func checkLeaseDeliverable(lease tenantclient.FinalizedLease, found bool, account [32]byte, leaseID uint64) error {
	if !found {
		return fmt.Errorf("lease %d is not on the chain at the finalized head: it was never delivered, and nothing was sent. Ask for the refund: tenantctl escrow refund", leaseID)
	}
	if lease.Consumer != account {
		return fmt.Errorf("lease %d belongs to another account: refused, nothing was sent", leaseID)
	}
	if lease.State == tenantclient.LeaseStateCompleted || lease.State == leaseStateExpiredValue || lease.State == leaseStateDisputedValue {
		return fmt.Errorf("lease %d has ended (state %d): it was never delivered, and nothing was sent. Ask for the refund: tenantctl escrow refund", leaseID, lease.State)
	}
	return nil
}

// leaseStateExpiredValue and leaseStateDisputedValue are the Expired and Disputed states of the lease record.
const (
	leaseStateExpiredValue  = 3
	leaseStateDisputedValue = 4
)

// redeliverHeldRerun is the rerun of a --logs submit whose lease is already scheduled. It reads the lease first:
// an ended or foreign lease is refused with nothing sent. Otherwise it delivers the saved envelope, and only that,
// and then issues the log grant. Nothing is paid and no second lease is scheduled.
func redeliverHeldRerun(ctx context.Context, client *tenantclient.Client, genesis [32]byte, wallet ed25519.PrivateKey, held heldLeaseError, pendingPath, caFile, mailboxes string, grant func(uint64) error) error {
	p, ok, err := loadPendingDelivery(pendingPath)
	if err != nil {
		return err
	}
	if !ok || p.LeaseID != held.lease {
		return held
	}
	lease, found, err := client.Lease(ctx, held.lease)
	if err != nil {
		return fmt.Errorf("read lease %d: %w", held.lease, err)
	}
	if err := checkLeaseDeliverable(lease, found, client.Account(), held.lease); err != nil {
		return err
	}
	p.signUnderKeyInForce(genesis, wallet)
	if err := savePendingDelivery(pendingPath, p); err != nil {
		return err
	}
	return redeliverHeldLease(held, pendingPath, caFile, mailboxes, grant)
}

// redeliverHeldLease delivers the saved envelope again, and only that: nothing is paid, and no second lease is
// scheduled. When nothing is pending, the lease was delivered already, so the rerun refuses as before. grant, when
// given, issues the log grant once the envelope is delivered.
func redeliverHeldLease(held heldLeaseError, pendingPath string, caFile, mailboxes string, grant func(uint64) error) error {
	p, ok, err := loadPendingDelivery(pendingPath)
	if err != nil {
		return err
	}
	if !ok || p.LeaseID != held.lease {
		return held
	}
	// The clients are built even without --mailbox-ca: an https mailbox without one is refused here, not sent to
	// with the machine's own certificates.
	clients, err := mailboxClients(mailboxes, caFile)
	if err != nil {
		return err
	}
	if err := refuseHTTPSWithoutClient(p.Locators, clients); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	results := p.redeliver(ctx, clients)
	for _, r := range results {
		if r.Err != nil {
			fmt.Printf("delivery:     %s -> FAILED (%v)\n", r.Locator, r.Err)
		} else {
			fmt.Printf("delivery:     %s -> HTTP %d\n", r.Locator, r.StatusCode)
		}
	}
	if !deliveredAll(results) {
		return fmt.Errorf("lease %d is still not delivered to every mailbox: run again with the same flags to retry; nothing is paid twice", held.lease)
	}
	if err := os.Remove(pendingPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("the envelope is delivered, but %s could not be removed: %w", pendingPath, err)
	}
	fmt.Printf("lease %d is delivered; nothing was paid again\n", held.lease)
	if grant == nil {
		return nil
	}
	return grant(held.lease)
}

// refuseHTTPSWithoutClient refuses a rerun before the first PUT when a saved https address has no client of its
// own. Such an address would be sent to with the machine's default trust, so the --mailbox-ca of the first run would
// not apply. The saved envelope is kept, and nothing is sent.
func refuseHTTPSWithoutClient(locators []string, clients map[string]*http.Client) error {
	for _, locator := range locators {
		if len(locator) < len("https://") || !strings.EqualFold(locator[:len("https://")], "https://") {
			continue
		}
		if clients[locator] == nil {
			return errors.New("pass --mailboxes and --mailbox-ca as in the first run; nothing was sent")
		}
	}
	return nil
}

// unmadeEnvelopeError says why a lease has no envelope. The cause comes first. A lease that has ended is never
// delivered, so the text names the refund and not a rerun; any other cause is named and the rerun is advised.
func unmadeEnvelopeError(leaseID uint64, workload string, cause error) error {
	if cause != nil && errors.Is(cause, tenantclient.ErrLeaseEnded) {
		return fmt.Errorf("lease %d is scheduled but has ended, so nothing was delivered and nothing is sent: ask for the refund (tenantctl escrow refund): %w", leaseID, cause)
	}
	text := "no envelope was made"
	if cause != nil {
		text = cause.Error()
	}
	return fmt.Errorf("lease %d is scheduled, but its envelope was not made (%s): nothing was delivered. Run again with the same flags and --workload-id %s to retry (nothing is paid twice)", leaseID, text, workload)
}
