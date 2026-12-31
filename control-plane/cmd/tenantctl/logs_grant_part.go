package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"os"
	"strings"
	"unicode"

	"github.com/openinfra/network/internal/envelopesig"
	"github.com/openinfra/network/internal/hybridkem"
	"github.com/openinfra/network/internal/mailbox"
	"github.com/openinfra/network/internal/storagerecord"
	"github.com/openinfra/network/pkg/tenantobjects"
)

// The log-grant part (ADR-068 Amendment 2): the tenant's write grant for a lease's logs, sealed to the
// lease's provider and carried by the lease's mailbox as its own kind. These functions build and send it.
// They do not choose the nodes or the times; the caller does, and checks them first.

// maxLogNodes is the most storage nodes one grant names (ADR-068 Amendment 2, point 1).
const maxLogNodes = 3

// logGrantSealInfo is the info the grant part is sealed under. It is its own, so a part of another kind
// never opens as this one.
func logGrantSealInfo(genesis [32]byte, lease uint64) []byte {
	var b bytes.Buffer
	b.WriteString("openinfra-log-grant-part-v1\x00")
	b.Write(genesis[:])
	var n [8]byte
	binary.LittleEndian.PutUint64(n[:], lease)
	b.Write(n[:])
	return b.Bytes()
}

// The Agent's caps on a part (agent-chain log_grant_part.rs): a part over one of them is refused there.
const (
	logGrantPartVersion = 2
	maxLogGrantField    = 4096
	maxLogGrantAddress  = 128
)

// encodeLogGrantPart is the plaintext of the part as the Agent parses it: the frame's not_after, the signed grant,
// the storage nodes with their addresses, and the tenant's observation public key, which the logs are sealed to.
// Integers are little-endian and nothing follows the last field. sdk/vectors/log-grant-part.json holds the bytes
// both sides check.
func encodeLogGrantPart(notAfter uint64, grant tenantobjects.WriteGrant, nodes []storagerecord.Record, observation *hybridkem.PublicKey) ([]byte, error) {
	if observation == nil {
		return nil, errors.New("no observation public key: the Agent would have no key to seal the logs to")
	}
	if len(nodes) == 0 || len(nodes) > maxLogNodes {
		return nil, fmt.Errorf("a log grant names 1 to %d storage nodes, not %d", maxLogNodes, len(nodes))
	}
	out := append([]byte("OILG"), logGrantPartVersion)
	out = binary.LittleEndian.AppendUint64(out, notAfter)
	field := func(name string, value []byte) error {
		if len(value) == 0 || len(value) > maxLogGrantField {
			return fmt.Errorf("the log grant's %s is %d bytes, want 1 to %d", name, len(value), maxLogGrantField)
		}
		out = binary.LittleEndian.AppendUint32(out, uint32(len(value)))
		out = append(out, value...)
		return nil
	}
	if err := errors.Join(field("body", grant.Body), field("public key", grant.PublicKey), field("signature", grant.Signature)); err != nil {
		return nil, err
	}
	out = append(out, byte(len(nodes)))
	for _, n := range nodes {
		if n.Address == "" || len(n.Address) > maxLogGrantAddress || strings.ContainsFunc(n.Address, unicode.IsSpace) {
			return nil, fmt.Errorf("the address of storage node %x is empty, too long or has whitespace", n.Account)
		}
		out = append(out, n.Account[:]...)
		out = binary.LittleEndian.AppendUint16(out, uint16(len(n.Address)))
		out = append(out, n.Address...)
	}
	if err := field("observation public key", observation.Bytes()); err != nil {
		return nil, err
	}
	return out, nil
}

// loadObservationPublicKey reads the tenant's observation public key: the hex in the .pub file of
// `tenantctl keystore observation`.
func loadObservationPublicKey(path string) (*hybridkem.PublicKey, error) {
	blob, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read the observation public key: %w; %s", err, observationKeyHelp)
	}
	raw, err := hex.DecodeString(strings.TrimSpace(string(blob)))
	if err != nil {
		return nil, fmt.Errorf("%s does not hold an observation public key in hex; %s", path, observationKeyHelp)
	}
	key, err := hybridkem.NewPublicKey(raw)
	if err != nil {
		return nil, fmt.Errorf("%s does not hold an observation public key: %w; %s", path, err, observationKeyHelp)
	}
	return key, nil
}

// sealLogGrant seals the grant bytes to the provider's published key.
func sealLogGrant(recipient *hybridkem.PublicKey, genesis [32]byte, lease uint64, grant []byte) ([]byte, error) {
	if len(grant) == 0 {
		return nil, errors.New("the grant is empty")
	}
	sealed, err := hybridkem.Seal(recipient, logGrantSealInfo(genesis, lease), grant)
	if err != nil {
		return nil, fmt.Errorf("seal the log grant: %w", err)
	}
	return sealed, nil
}

// buildLogGrantFrame signs the frame and the PUT of a sealed log-grant part as the consumer.
func buildLogGrantFrame(consumer ed25519.PrivateKey, genesis [32]byte, lease, notAfter uint64, sealed []byte) (frame, putSignature []byte) {
	frame = envelopesig.LogGrant.SignFrame(consumer, genesis, lease, notAfter, sealed)
	putSignature = envelopesig.LogGrant.SignPut(consumer, genesis, lease, frame)
	return frame, putSignature
}

// putLogGrantPart PUTs the frame to one mailbox locator and returns its status.
func putLogGrantPart(ctx context.Context, client *http.Client, locator string, lease uint64, frame, signature []byte) (int, error) {
	base := strings.TrimRight(locator, "/")
	url := fmt.Sprintf("%s/envelopes/%d%s", base, lease, mailbox.LogGrantPathSuffix)
	request, err := http.NewRequestWithContext(ctx, http.MethodPut, url, bytes.NewReader(frame))
	if err != nil {
		return 0, err
	}
	request.Header.Set("Content-Type", "application/octet-stream")
	request.Header.Set(envelopesig.SignatureHeader, hex.EncodeToString(signature))
	response, err := client.Do(request)
	if err != nil {
		return 0, err
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, response.Body)
	return response.StatusCode, nil
}

// shuffledRecords returns the records in a random order (crypto/rand), so that the nodes a grant names are
// not the first ones of the listing for every customer.
func shuffledRecords(records []storagerecord.Record) ([]storagerecord.Record, error) {
	out := append([]storagerecord.Record(nil), records...)
	for i := len(out) - 1; i > 0; i-- {
		j, err := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
		if err != nil {
			return nil, fmt.Errorf("draw the storage nodes: %w", err)
		}
		k := j.Int64()
		out[i], out[k] = out[k], out[i]
	}
	return out, nil
}

// chooseLogNodes picks the storage nodes a grant names from the records the directory verified. It takes
// distinct accounts in the order given, at most one of them the lease's own provider, and at most
// maxLogNodes in all. Fewer than two is an error: a grant with one node is not written (ADR-068 A2 point 1).
// The records must already be verified by the directory.
func chooseLogNodes(records []storagerecord.Record, provider [32]byte, want int) ([]storagerecord.Record, error) {
	if want > maxLogNodes {
		want = maxLogNodes
	}
	seen := map[[32]byte]bool{}
	var out []storagerecord.Record
	ownProvider := 0
	for _, r := range records {
		if len(out) == want {
			break
		}
		if seen[r.Account] {
			continue
		}
		if r.Account == provider {
			if ownProvider == 1 {
				continue
			}
			ownProvider++
		}
		seen[r.Account] = true
		out = append(out, r)
	}
	if len(out) < 2 {
		return nil, fmt.Errorf("the grant needs at least two storage nodes run by different operators, and %d usable node(s) were found", len(out))
	}
	return out, nil
}
