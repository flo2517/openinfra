package main

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/openinfra/network/internal/tenantkeystore"
	"github.com/openinfra/network/pkg/tenantclient"
	"github.com/openinfra/network/pkg/tenantobjects"
)

// publishNotice says what publishing changes about erasure (ADR-074 §4).
const publishNotice = `Publishing stores this bucket's list of objects, with their wrapped keys, on the storage nodes, sealed under
your secrets root. It lets you recover the bucket without the index file. It also means that deleting an object
is no longer final against someone who holds your root: a node that ignored the deletion and kept an old list
and the old object can serve both. Do not publish a bucket whose deletions must be final.
`

// chainWait bounds the wait for a change to reach the finalized chain.
const chainWait = 2 * time.Minute

// bucketChain is pallet-storage as the object store sees it.
type bucketChain struct {
	client  *tenantclient.Client
	account [32]byte
	signs   bool
}

// bucketChainFor builds the chain side of the bucket commands. Without a
// wallet it can only read, for the account named. With one, the genesis is the
// one the wallet is pinned to, as for every command that signs.
func bucketChainFor(ctx context.Context, endpoint string, f objectFlags, genesis genesisOptions,
	stderr io.Writer) (tenantobjects.Chain, error) {
	seed := make([]byte, tenantkeystore.SeedLen)
	defer zeroBytes(seed)
	chain := bucketChain{signs: f.wallet != ""}
	if f.wallet != "" {
		wallet, err := loadWalletSeed(f.wallet)
		if err != nil {
			return nil, err
		}
		copy(seed, wallet)
		zeroBytes(wallet)
	}
	client, err := tenantclient.NewClient(endpoint, seed, &http.Client{Timeout: 15 * time.Second})
	if err != nil {
		return nil, err
	}
	chain.client = client
	if chain.signs {
		chain.account = client.Account()
		if _, err := resolveSigningGenesis(ctx, client, f.wallet, genesis, stderr); err != nil {
			return nil, err
		}
	} else if err := checkNamedGenesis(ctx, client, genesis); err != nil {
		return nil, err
	}
	if f.account != "" {
		decoded, err := hex.DecodeString(f.account)
		if err != nil || len(decoded) != len(chain.account) {
			return nil, errors.New("--account: an account is 64 hex digits")
		}
		if chain.signs && [32]byte(decoded) != chain.account {
			return nil, errors.New("--account is not the account of --wallet")
		}
		copy(chain.account[:], decoded)
	}
	if !chain.signs && f.account == "" {
		return nil, errors.New("give --account, or --wallet to use its account")
	}
	return chain, nil
}

// checkNamedGenesis holds a command without a wallet, which only reads, to the
// genesis it names, if any.
func checkNamedGenesis(ctx context.Context, client *tenantclient.Client, genesis genesisOptions) error {
	if genesis.Accept {
		return errors.New("--accept-genesis re-pins a wallet: give --wallet")
	}
	explicit, err := genesis.explicitGenesis()
	if err != nil || explicit == nil {
		return err
	}
	node, err := client.GenesisHash(ctx)
	if err != nil {
		return fmt.Errorf("read the chain's genesis: %w", err)
	}
	if node != *explicit {
		return fmt.Errorf("the node reports genesis %x, but the command names %x", node, *explicit)
	}
	return nil
}

func (c bucketChain) Account() [32]byte { return c.account }

func (c bucketChain) Pointer(ctx context.Context, account, bucketID [32]byte) (tenantobjects.Pointer, bool, error) {
	pointer, found, err := c.client.BucketPointer(ctx, account, bucketID)
	return objectPointer(pointer), found, err
}

func (c bucketChain) Pointers(ctx context.Context, account [32]byte) (map[[32]byte]tenantobjects.Pointer, error) {
	pointers, err := c.client.BucketPointers(ctx, account)
	if err != nil {
		return nil, err
	}
	out := make(map[[32]byte]tenantobjects.Pointer, len(pointers))
	for id, pointer := range pointers {
		out[id] = objectPointer(pointer)
	}
	return out, nil
}

func (c bucketChain) SetManifest(ctx context.Context, bucketID [32]byte, pointer tenantobjects.Pointer) error {
	return c.client.SetManifest(ctx, bucketID, tenantclient.BucketPointer{
		Sequence: pointer.Sequence, ManifestID: pointer.ManifestID, BlobID: pointer.BlobID, Holders: pointer.Holders,
	}, chainWait)
}

func (c bucketChain) RemoveBucket(ctx context.Context, bucketID [32]byte) error {
	return c.client.RemoveBucket(ctx, bucketID, chainWait)
}

func objectPointer(p tenantclient.BucketPointer) tenantobjects.Pointer {
	return tenantobjects.Pointer{Sequence: p.Sequence, ManifestID: p.ManifestID, BlobID: p.BlobID, Holders: p.Holders}
}

// remindToPublish says when a published bucket has moved ahead of its list.
func remindToPublish(store *tenantobjects.Store, stderr io.Writer) {
	status, err := store.Status()
	if err == nil && status.Published && status.Unpublished {
		fmt.Fprintf(stderr, "tenantctl: bucket %q has unpublished changes; `object publish` records them\n", status.Name)
	}
}
