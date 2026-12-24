package ownname

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"
)

// Querier asks one resolver for the TXT records of a name. A reply that comes
// back as an error other than "no such name" is silence (Answered false).
type Querier interface {
	Query(ctx context.Context, name string) Reply
}

// NetResolver asks one resolver at Addr (host:port) with the standard library.
// It is for loopback tests in slice 2; DNS over an authenticated channel is slice 3.
type NetResolver struct {
	Addr    string
	Timeout time.Duration
}

// Query returns the TXT records of name as Records (each record's pieces joined
// with nothing between them, by the resolver library), or silence on error.
func (r NetResolver) Query(ctx context.Context, name string) Reply {
	timeout := r.Timeout
	if timeout == 0 {
		timeout = 2 * time.Second
	}
	res := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "udp", r.Addr)
		},
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	txts, err := res.LookupTXT(ctx, name)
	if err != nil {
		var de *net.DNSError
		if errors.As(err, &de) && de.IsNotFound {
			return Reply{Answered: true} // no such name: a present "absent" answer
		}
		return Reply{} // silence
	}
	records := make([][]string, 0, len(txts))
	for _, t := range txts {
		records = append(records, []string{t})
	}
	return Reply{Answered: true, Records: records}
}

// CheckName asks exactly three queriers for the record name and agrees the answer for want.
// Any other number of queriers gives Unknown: the gateway is configured with three.
func CheckName(ctx context.Context, queriers []Querier, recordName string, want [32]byte) Outcome {
	if len(queriers) != Resolvers {
		return Unknown
	}
	var replies [Resolvers]Reply
	var wg sync.WaitGroup
	for i, q := range queriers {
		wg.Add(1)
		go func(i int, q Querier) {
			defer wg.Done()
			replies[i] = q.Query(ctx, recordName)
		}(i, q)
	}
	wg.Wait()
	return Agree(replies, want)
}
