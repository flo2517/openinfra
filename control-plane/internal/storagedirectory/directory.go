// Package storagedirectory is the reading side of ADR-068 Amendment 3: a
// tenant asks mailboxes where storage nodes are. A mailbox is believed about
// nothing: each record is checked against its signature, its date and the
// account's present key in finalized state. A mailbox can still withhold a
// record or serve an older one, so what they disagree about is reported.
package storagedirectory

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/networkvalidator"
	"github.com/openinfra/network/internal/storagerecord"
)

// Mailbox is what the directory asks; networkvalidator.Mailbox is one.
type Mailbox interface {
	Get(ctx context.Context, path string, query url.Values, limit int64) (int, []byte, error)
	String() string
}

const (
	pageSize = 256
	// maxPages bounds a listing: a mailbox holds at most 4096 records.
	maxPages = 32
	// maxPageBytes bounds one page: 256 records of 1024 bytes, in hex.
	maxPageBytes = 1 << 20
	// cacheFor keeps a lookup, so that a pass over many objects asks once.
	cacheFor = time.Minute
)

// Directory reads storage records.
type Directory struct {
	Mailboxes []Mailbox
	Genesis   [32]byte
	// Providers reads the Verified and Active providers at the finalized head,
	// with the key each signs with now.
	Providers func(context.Context) (map[[32]byte]blockchainbridge.LiveProvider, error)
	// Now is the reader's clock; time.Now if nil.
	Now func() time.Time

	mu     sync.Mutex
	cached map[[32]byte]lookup
}

type lookup struct {
	record   *storagerecord.Record
	problems []string
	at       time.Time
}

func (d *Directory) now() time.Time {
	if d.Now != nil {
		return d.Now()
	}
	return time.Now()
}

// verify accepts a wire record only from a Verified or Active provider, signed
// with its present key.
func (d *Directory) verify(wire []byte, live map[[32]byte]blockchainbridge.LiveProvider) (storagerecord.Record, bool) {
	record, err := storagerecord.Verify(wire, d.Genesis, uint64(d.now().Unix())) //nolint:gosec // after 1970
	if err != nil {
		return record, false
	}
	provider, ok := live[record.Account]
	return record, ok && provider.Key == record.PublicKey
}

// Listing is what the mailboxes know together.
type Listing struct {
	// Records hold the newest valid record of each account, in account order.
	Records []storagerecord.Record
	// Problems say why the records may not be all of them, or not the latest.
	// Empty means every mailbox answered, completely, with the same accounts
	// and addresses.
	Problems []string
}

type page struct {
	Records  []string `json:"records"`
	Next     string   `json:"next"`
	Complete bool     `json:"complete"`
}

// listOne reads every page of one mailbox.
func (d *Directory) listOne(ctx context.Context, mailbox Mailbox,
	live map[[32]byte]blockchainbridge.LiveProvider) (map[[32]byte]storagerecord.Record, []string, error) {
	held := map[[32]byte]storagerecord.Record{}
	var problems []string
	incomplete, invalid, after := false, 0, ""
	for read := 0; ; read++ {
		if read == maxPages {
			problems = append(problems, fmt.Sprintf("%s: the list does not end; only its first part was read", mailbox))
			break
		}
		query := url.Values{"limit": {strconv.Itoa(pageSize)}}
		if after != "" {
			query.Set("after", after)
		}
		status, body, err := mailbox.Get(ctx, "/storage-records", query, maxPageBytes)
		if err == nil && status != http.StatusOK {
			err = fmt.Errorf("it answered %d", status)
		}
		var answer page
		if err == nil {
			err = json.Unmarshal(body, &answer)
		}
		if err != nil {
			return nil, nil, err
		}
		incomplete = incomplete || !answer.Complete
		for _, text := range answer.Records {
			wire, err := hex.DecodeString(text)
			record, ok := storagerecord.Record{}, false
			if err == nil {
				record, ok = d.verify(wire, live)
			}
			if !ok {
				invalid++
				continue
			}
			if before, known := held[record.Account]; !known || record.SignedAt > before.SignedAt {
				held[record.Account] = record
			}
		}
		if answer.Next == "" {
			break
		}
		if answer.Next <= after {
			problems = append(problems, fmt.Sprintf("%s: the list goes backwards; only its first part was read", mailbox))
			break
		}
		after = answer.Next
	}
	if incomplete {
		problems = append(problems, fmt.Sprintf("%s: says its list is not complete yet", mailbox))
	}
	if invalid > 0 {
		problems = append(problems, fmt.Sprintf("%s: %d record(s) did not check out and were left aside", mailbox, invalid))
	}
	return held, problems, nil
}

// List asks every mailbox for every record. It fails when none answers.
func (d *Directory) List(ctx context.Context) (Listing, error) {
	var listing Listing
	if len(d.Mailboxes) == 0 {
		return listing, errors.New("storagedirectory: no mailbox to ask")
	}
	live, err := d.Providers(ctx)
	if err != nil {
		return listing, fmt.Errorf("storagedirectory: read the providers: %w", err)
	}
	type answer struct {
		held     map[[32]byte]storagerecord.Record
		problems []string
		err      error
	}
	answers := make([]answer, len(d.Mailboxes))
	var wait sync.WaitGroup
	for i, mailbox := range d.Mailboxes {
		wait.Add(1)
		go func() {
			defer wait.Done()
			a := &answers[i]
			a.held, a.problems, a.err = d.listOne(ctx, mailbox, live)
		}()
	}
	wait.Wait()

	newest := map[[32]byte]storagerecord.Record{}
	answered := 0
	for i, a := range answers {
		if a.err != nil {
			listing.Problems = append(listing.Problems, fmt.Sprintf("%s: did not answer: %v", d.Mailboxes[i], a.err))
			continue
		}
		answered++
		listing.Problems = append(listing.Problems, a.problems...)
		for account, record := range a.held {
			if before, known := newest[account]; !known || record.SignedAt > before.SignedAt {
				newest[account] = record
			}
		}
	}
	if answered == 0 {
		return listing, fmt.Errorf("storagedirectory: no mailbox answered: %v", listing.Problems)
	}
	for i, a := range answers {
		if a.err != nil {
			continue
		}
		missing, differs := 0, 0
		for account, record := range newest {
			switch held, known := a.held[account]; {
			case !known:
				missing++
			case held.Address != record.Address:
				differs++
			}
		}
		if missing > 0 {
			listing.Problems = append(listing.Problems, fmt.Sprintf("%s: lacks %d of the %d records the mailboxes hold together",
				d.Mailboxes[i], missing, len(newest)))
		}
		if differs > 0 {
			listing.Problems = append(listing.Problems, fmt.Sprintf("%s: gives an older address for %d provider(s); the newest is used",
				d.Mailboxes[i], differs))
		}
	}
	for _, record := range newest {
		listing.Records = append(listing.Records, record)
	}
	slices.SortFunc(listing.Records, func(a, b storagerecord.Record) int { return bytes.Compare(a.Account[:], b.Account[:]) })
	return listing, nil
}

// ErrNoRecord means no mailbox gave a valid record of the account.
var ErrNoRecord = errors.New("storagedirectory: no storage record")

// Locate returns the newest address a mailbox has for account and the date of
// its record. With none it returns ErrNoRecord, with what kept the mailboxes
// from answering.
func (d *Directory) Locate(ctx context.Context, account [32]byte) (string, uint64, error) {
	d.mu.Lock()
	held, ok := d.cached[account]
	d.mu.Unlock()
	if !ok || d.now().Sub(held.at) > cacheFor {
		var err error
		if held, err = d.ask(ctx, account); err != nil {
			return "", 0, err
		}
		d.mu.Lock()
		if d.cached == nil {
			d.cached = map[[32]byte]lookup{}
		}
		d.cached[account] = held
		d.mu.Unlock()
	}
	if held.record == nil {
		if len(held.problems) > 0 {
			return "", 0, fmt.Errorf("%w: %v", ErrNoRecord, held.problems)
		}
		return "", 0, ErrNoRecord
	}
	return held.record.Address, held.record.SignedAt, nil
}

func (d *Directory) ask(ctx context.Context, account [32]byte) (lookup, error) {
	out := lookup{at: d.now()}
	live, err := d.Providers(ctx)
	if err != nil {
		return out, fmt.Errorf("storagedirectory: read the providers: %w", err)
	}
	for _, mailbox := range d.Mailboxes {
		status, body, err := mailbox.Get(ctx, "/storage-records/"+hex.EncodeToString(account[:]), nil, storagerecord.MaxRecordBytes)
		switch {
		case err != nil:
			out.problems = append(out.problems, fmt.Sprintf("%s: did not answer: %v", mailbox, err))
		case status == http.StatusNotFound:
		case status != http.StatusOK:
			out.problems = append(out.problems, fmt.Sprintf("%s: answered %d", mailbox, status))
		default:
			record, ok := d.verify(body, live)
			if !ok || record.Account != account {
				out.problems = append(out.problems, fmt.Sprintf("%s: its record does not check out", mailbox))
				continue
			}
			if out.record == nil || record.SignedAt > out.record.SignedAt {
				out.record = &record
			}
		}
	}
	return out, nil
}

// Resolve applies the address rules of ADR-013 §5 to a node's host:port before
// it is dialled: the name is looked up once, every address it has must be
// public unicast, and the first is returned, to be dialled as it is.
// allowPrivate is the development switch.
func Resolve(ctx context.Context, hostPort string, allowPrivate bool) (string, error) {
	if err := networkvalidator.ValidEndpoint(hostPort, allowPrivate); err != nil {
		return "", err
	}
	host, port, err := net.SplitHostPort(hostPort)
	if err != nil {
		return "", err
	}
	var addresses []netip.Addr
	if address, err := netip.ParseAddr(host); err == nil {
		addresses = []netip.Addr{address}
	} else if addresses, err = net.DefaultResolver.LookupNetIP(ctx, "ip", host); err != nil {
		return "", fmt.Errorf("resolve %s: %w", host, err)
	}
	if len(addresses) == 0 {
		return "", fmt.Errorf("%s has no address", host)
	}
	for _, address := range addresses {
		if !networkvalidator.AddressAllowed(address, allowPrivate) {
			return "", fmt.Errorf("%s resolves to %s, which is not a public address", host, address)
		}
	}
	return net.JoinHostPort(addresses[0].String(), port), nil
}
