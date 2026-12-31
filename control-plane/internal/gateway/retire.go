package gateway

// RemoveOwner ends every name of one account on the listener: each name is removed and its
// connections are closed. It returns the number of names removed.
func (l *SNIListener) RemoveOwner(account [32]byte) int {
	removed := 0
	for name, owner := range l.ownedNames() {
		if owner == account {
			l.RemoveRoute(name)
			removed++
		}
	}
	return removed
}

// Retire takes one consumer out of the served set, in this order, and only in this order:
// its names are removed and their connections closed, its open join entries are closed, and only
// then does it leave the caller's served set, which becomes keep. An account leaves the set only
// after its names are closed, so a name is never served for a consumer the set no longer has.
// It returns the names removed and the join entries closed.
func Retire(consumer [32]byte, l *SNIListener, declared *Declared, caller *IngressCaller, keep [][32]byte) (names, entries int) {
	names = l.RemoveOwner(consumer)
	entries = declared.CloseConsumer(consumer)
	caller.SetServedConsumers(keep)
	return names, entries
}
