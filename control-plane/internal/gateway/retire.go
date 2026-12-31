package gateway

// RemoveOwner ends every name the listener serves for one account: each name is removed and its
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

// Retire takes one consumer out, in this order, and only in this order: its names are removed and
// their connections closed, it leaves the caller's served set, and its open join entries are closed.
// The names come first, so none is served for a consumer the set no longer has. The entries come last:
// a declaration that is still being decided then finds the consumer gone and opens nothing.
// It returns the names removed and the join entries closed. Names the consumer proved as its own
// domain are not in this listener's customer names, and are not ended here.
func Retire(consumer [32]byte, l *SNIListener, declared *Declared, caller *IngressCaller) (names, entries int) {
	names = l.RemoveOwner(consumer)
	caller.StopServing(consumer)
	entries = declared.CloseConsumer(consumer)
	return names, entries
}
