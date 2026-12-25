package main

import (
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/openinfra/network/internal/queuereplica"
	"github.com/openinfra/network/internal/queuetls"
)

// certReloadEvery is how often the node looks at its certificate file for a renewal.
const certReloadEvery = 30 * time.Second

// certReloader renews the node's replica certificate without a restart: when the file changes, the new
// certificate is parsed and checked with the node's own checks. A refused certificate leaves the current
// one in place, and the refusal is logged once for that version of the file.
// certRenewer is the node's check and switch for a renewed certificate (the node's RenewCertificate).
type certRenewer interface {
	RenewCertificate(c *queuereplica.Certificate) error
}

type certReloader struct {
	path   string
	signer *queuereplica.NodeSigner
	node   certRenewer
	wiring *repairWiring // nil when the node does not repair
	tls    *tlsState
	stamp  fileStamp
	// loaded is set once a certificate is in force: the first one is logged as loaded, later ones as renewed.
	loaded bool
	logf   func(format string, args ...any)
	// verify is the start's check of a certificate under the provider's present key. It must be set.
	verify func(c queuereplica.Certificate) error
}

// errKeyUnread is a verify that could not read the present key: the file is tried again on the next period.
var errKeyUnread = errors.New("the provider's present key cannot be read at the finalized head")

type fileStamp struct {
	mod  time.Time
	size int64
}

// reload checks the file once. It returns an error when the file cannot be used, and the current
// certificate stays in force. The file's stamp is kept only after a definite answer: a failed read of the file
// or of the present key is tried again on the next period.
func (r *certReloader) reload() error {
	info, err := os.Stat(r.path)
	if err != nil {
		return fmt.Errorf("certificate file: %w", err)
	}
	stamp := fileStamp{mod: info.ModTime(), size: info.Size()}
	if stamp == r.stamp {
		return nil
	}
	raw, err := os.ReadFile(r.path)
	if err != nil {
		return fmt.Errorf("certificate file: %w", err)
	}
	if r.verify == nil {
		r.stamp = stamp
		return errors.New("no check of a renewal is set: refusing")
	}
	rc, err := queuereplica.ParseCertificate(raw)
	if err != nil {
		r.stamp = stamp
		return fmt.Errorf("certificate file: %w", err)
	}
	// The same check as the start, under the provider's present key at the finalized head. A refusal here
	// depends on the key and the clock, not on the file alone, so the file is not stamped: it is checked again
	// on the next period.
	if err := r.verify(rc); err != nil {
		return err
	}
	leaf, err := queuetls.Leaf(r.signer.PrivateKey(), rc)
	if err != nil {
		r.stamp = stamp
		return err
	}
	r.stamp = stamp
	if err := r.node.RenewCertificate(&rc); err != nil {
		return err
	}
	// The node has accepted the certificate; the listener and the repair switch only now.
	r.tls.leaf.Store(&leaf)
	if r.wiring != nil {
		r.wiring.setCert(raw)
	}
	if r.loaded {
		r.logf("queuenode: replica certificate renewed, valid until %d", rc.NotAfter)
	} else {
		r.logf("queuenode: replica certificate loaded, valid until %d", rc.NotAfter)
	}
	r.loaded = true
	return nil
}

// certFileStamp is the stamp of a certificate file now. The start takes it before the first read of the
// file, so a replacement made during the start differs from the stamp and is taken at the next round (QG206).
func certFileStamp(path string) (fileStamp, error) {
	info, err := os.Stat(path)
	if err != nil {
		return fileStamp{}, fmt.Errorf("certificate file: %w", err)
	}
	return fileStamp{mod: info.ModTime(), size: info.Size()}, nil
}

// markLoadedAt records that the certificate at startup was read from the file as it was at stamp: the first
// periodic check takes the file again only when it has changed since then, and a later change is logged as a
// renewal.
func (r *certReloader) markLoadedAt(stamp fileStamp) {
	r.stamp = stamp
	r.loaded = true
}

// certReloadLoop runs reload every interval until stop closes.
func certReloadLoop(r *certReloader, every time.Duration, stop <-chan struct{}) {
	t := time.NewTicker(every)
	defer t.Stop()
	lastRefusal := ""
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			err := r.reload()
			if err == nil {
				lastRefusal = ""
				continue
			}
			// A refusal is logged when its reason changes, not on every period.
			if msg := err.Error(); msg != lastRefusal {
				lastRefusal = msg
				r.logf("queuenode: certificate renewal refused, keeping the current certificate: %v", err)
			}
		}
	}
}
