package blockchainbridge

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func blockServer(t *testing.T, result string) *RPCClient {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":`+result+`}`)
	}))
	t.Cleanup(server.Close)
	client, err := NewRPCClient(server.URL, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func TestBlockDecodesASignedBlock(t *testing.T) {
	client := blockServer(t, `{"block":{"header":{"parentHash":"0x01","number":"0x2a"},"extrinsics":["0xaa","0xbb"]},"justifications":null}`)
	block, err := client.Block(context.Background(), "0x02")
	if err != nil {
		t.Fatal(err)
	}
	if block.Header.Number != "0x2a" || len(block.Extrinsics) != 2 {
		t.Fatalf("unexpected block: %+v", block)
	}
}

func TestBlockRefusesAnAnswerWithoutABlock(t *testing.T) {
	client := blockServer(t, `{"header":{"number":"0x2a"},"extrinsics":[]}`)
	if _, err := client.Block(context.Background(), "0x02"); err == nil {
		t.Fatal("an answer with no block was accepted")
	}
}
