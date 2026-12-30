package queuenode

import (
	"errors"
	"path/filepath"

	"github.com/openinfra/network/internal/queuereplica"
	"github.com/openinfra/network/internal/queuestore"
)

// ErrSharedStateDir is returned when a signing node's state directory is the store
// directory: an old copy of the store would bring its own tips along (QG34).
var ErrSharedStateDir = errors.New("queuenode: the state directory must be separate from the store directory")

// ErrKeyOutsideState is returned when the node key is not in the state directory.
var ErrKeyOutsideState = errors.New("queuenode: the node key must be in the state directory, beside the tips")

// InitReplica is the one-time init of a replica (QG35): the node key and the empty
// state are created together, in one step. It refuses when the node already has a key
// or the state holds anything, so a lost key is never replaced silently; a lost key
// needs a new certificate, and a new replica is set up on a new state directory.
func InitReplica(st *queuestore.Store, keyPath string) (*queuereplica.NodeSigner, error) {
	dir, state := st.Dirs()
	if dir == state {
		return nil, ErrSharedStateDir
	}
	if filepath.Dir(keyPath) != state {
		return nil, ErrKeyOutsideState
	}
	if err := st.CheckNew(); err != nil {
		return nil, err
	}
	signer, err := queuereplica.InitNodeKey(keyPath)
	if err != nil {
		return nil, err
	}
	if err := st.InitCaughtUp(); err != nil {
		return nil, err
	}
	return signer, nil
}
