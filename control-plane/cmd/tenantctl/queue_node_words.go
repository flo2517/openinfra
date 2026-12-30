package main

import (
	"context"
	"strings"

	"google.golang.org/grpc"
	"google.golang.org/grpc/status"
)

// nodeWords is a dial option for every client of a queue node. A node is another party and its error text is printed
// here, so it comes out as gatewayWords leaves it (one short line of printable characters), in quotes: it cannot move
// the cursor, and it does not read as advice from this tool. The status code is kept.
func nodeWords() grpc.DialOption {
	return grpc.WithChainUnaryInterceptor(func(ctx context.Context, method string, req, reply any, cc *grpc.ClientConn,
		invoke grpc.UnaryInvoker, opts ...grpc.CallOption) error {
		err := invoke(ctx, method, req, reply, cc, opts...)
		if err == nil {
			return nil
		}
		st := status.Convert(err)
		words := strings.ReplaceAll(gatewayWords([]byte(st.Message())), `"`, "'")
		return status.Error(st.Code(), `"`+words+`"`)
	})
}
