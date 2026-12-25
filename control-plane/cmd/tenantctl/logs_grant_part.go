package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/openinfra/network/internal/envelopesig"
	"github.com/openinfra/network/internal/hybridkem"
	"github.com/openinfra/network/internal/mailbox"
	"github.com/openinfra/network/internal/storagerecord"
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
	b.WriteString("openinfra-log-grant-seal-v1\x00")
	b.Write(genesis[:])
	var n [8]byte
	binary.LittleEndian.PutUint64(n[:], lease)
	b.Write(n[:])
	return b.Bytes()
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
