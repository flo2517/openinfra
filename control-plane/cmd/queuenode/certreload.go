package main

import (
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
	logf   func(format string, args ...any)
}

type fileStamp struct {
	mod  time.Time
	size int64
}

// reload checks the file once. It returns an error when the file cannot be used, and the current
// certificate stays in force.
func (r *certReloader) reload() error {
	info, err := os.Stat(r.path)
	if err != nil {
		return fmt.Errorf("certificate file: %w", err)
	}
	stamp := fileStamp{mod: info.ModTime(), size: info.Size()}
	if stamp == r.stamp {
		return nil
	}
	r.stamp = stamp
	raw, err := os.ReadFile(r.path)
	if err != nil {
		return fmt.Errorf("certificate file: %w", err)
	}
	rc, err := queuereplica.ParseCertificate(raw)
	if err != nil {
		return fmt.Errorf("certificate file: %w", err)
	}
	leaf, err := queuetls.Leaf(r.signer.PrivateKey(), rc)
	if err != nil {
		return err
	}
	if err := r.node.RenewCertificate(&rc); err != nil {
		return err
	}
	// The node has accepted the certificate; the listener and the repair switch only now.
	r.tls.leaf.Store(&leaf)
	if r.wiring != nil {
		r.wiring.setCert(raw)
	}
	r.logf("queuenode: replica certificate renewed, valid until %d", rc.NotAfter)
	return nil
}

// certReloadLoop runs reload every interval until stop closes.
func certReloadLoop(r *certReloader, every time.Duration, stop <-chan struct{}) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			if err := r.reload(); err != nil {
				r.logf("queuenode: certificate renewal refused, keeping the current certificate: %v", err)
			}
		}
	}
}
