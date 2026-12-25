package main

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/openinfra/network/internal/observationbatch"
	"github.com/openinfra/network/internal/tenantkeystore"
	"github.com/openinfra/network/pkg/tenantclient"
	"github.com/openinfra/network/pkg/tenantlogs"
)

// The signature and chain step of `logs --lease N`. Each name that has one content is written to a
// folder under the name the batch reader expects, and the existing checks run on that folder for each
// stream: the signatures under the provider's key statement (in force, pinned, and older statements),
// the segments, the gaps and the forks. A name with more than one content is a fork: nothing under it
// is shown, and the reader says so.

// leaseKeyInputs are the files the signature step needs, as the batch reader takes them.
type leaseKeyInputs struct {
	chainRPC, statementPath, pinPath, oldStatements, keystorePath string
	trustRPC, acceptChangedKey, raw, strict                       bool
}

// providerAccount decodes the record's provider, which is written as 64 hex digits.
func providerAccount(text string) ([32]byte, error) {
	var out [32]byte
	raw, err := hex.DecodeString(strings.TrimPrefix(text, "0x"))
	if err != nil || len(raw) != len(out) {
		return out, errors.New("the lease record's provider is not a 32-byte account")
	}
	copy(out[:], raw)
	return out, nil
}

// refuseForks names every name with two contents and returns an error when there is one.
func refuseForks(out io.Writer, contents leaseContents) error {
	var forked []string
	for _, named := range contents.Names {
		if len(named.Versions) > 1 {
			forked = append(forked, named.Name)
		}
	}
	if len(forked) == 0 {
		return nil
	}
	fmt.Fprintf(out, "%d name(s) fork: nothing under them is shown\n", len(forked))
	return errors.New("the logs fork: nothing is shown as complete")
}

// writeSealedFolder writes each name's one content as a .sealed file, under a name the batch reader
// lists. Heads and other names are not written: this step reads the batches only.
func writeSealedFolder(contents leaseContents) (string, error) {
	dir, err := os.MkdirTemp("", "tenantctl-lease-logs-")
	if err != nil {
		return "", err
	}
	for _, named := range contents.Names {
		if len(named.Versions) != 1 || !strings.HasSuffix(named.Name, ".sealed") {
			continue
		}
		file := strings.ReplaceAll(named.Name, "/", "_")
		if err := os.WriteFile(filepath.Join(dir, file), named.Versions[0].Data, 0o600); err != nil {
			os.RemoveAll(dir)
			return "", fmt.Errorf("write %s: %w", file, err)
		}
	}
	return dir, nil
}

// checkLeaseLogs runs the signature and chain step on the downloaded contents, stream by stream.
func checkLeaseLogs(ctx context.Context, contents leaseContents, leaseID uint64, rec tenantlogs.Record, in leaseKeyInputs, now time.Time) error {
	if err := refuseForks(os.Stdout, contents); err != nil {
		return err
	}
	if in.statementPath == "" || in.pinPath == "" || in.keystorePath == "" {
		return errors.New("the signature check needs --statement, --pin and --observation-keystore")
	}
	provider, err := providerAccount(mustLeaseProvider(rec))
	if err != nil {
		return err
	}
	endpoints := strings.Split(in.chainRPC, ",")
	client, err := tenantclient.NewFailoverClient(endpoints, make([]byte, tenantkeystore.SeedLen), &http.Client{Timeout: 15 * time.Second})
	if err != nil {
		return fmt.Errorf("chain client: %w", err)
	}
	genesis, err := client.GenesisHash(ctx)
	if err != nil {
		return fmt.Errorf("read the chain's genesis: %w", err)
	}
	signers, counter, err := readBatchSigners(ctx, client, provider, genesis, in.statementPath, in.pinPath, in.oldStatements, in.acceptChangedKey)
	if err != nil {
		return err
	}
	observationKey, err := loadObservationKey(in.keystorePath)
	if err != nil {
		return err
	}
	dir, err := writeSealedFolder(contents)
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	for _, stream := range []observationbatch.Stream{observationbatch.StreamStdout, observationbatch.StreamStderr} {
		batches, forks, err := readSealedBatchesConsent(dir, leaseID, stream, signers, nil)
		if err != nil {
			return err
		}
		if len(forks) > 0 {
			reportForks(os.Stderr, forks)
			return errors.New("the stream forks: nothing is shown as complete")
		}
		report, err := reportSignedLogs(os.Stdout, os.Stderr, observationKey, genesis, batches, counter, now, in.raw)
		if err != nil {
			return err
		}
		if in.strict {
			if err := report.strictError(); err != nil {
				return err
			}
		}
	}
	return nil
}

// mustLeaseProvider returns the record's provider text; the record is validated before this step.
func mustLeaseProvider(rec tenantlogs.Record) string {
	lease, _ := rec.Lease()
	return lease.Provider
}
