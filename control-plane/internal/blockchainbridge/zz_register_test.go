package blockchainbridge

// Temporary demo-chain check (not committed): register the measurement key as a
// provider, bond 1000, and print the live records through the console's decoders' shape.

import (
	"context"
	"encoding/hex"
	"fmt"
	"net/http"
	"os"
	"testing"
	"time"
)

func TestDemoRegisterAndBond(t *testing.T) {
	keyFile := os.Getenv("OPENINFRA_MEASURE")
	if keyFile == "" {
		t.Skip("demo only")
	}
	rpc, err := NewRPCClient("http://127.0.0.1:9944", http.DefaultClient)
	if err != nil {
		t.Fatal(err)
	}
	reg, err := NewRegistrarFromPKCS8File(rpc, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	reg.pollInterval = 500 * time.Millisecond
	pub := reg.Account()
	register := append([]byte{10, 0}, pub[:]...)
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Second)
	defer cancel()
	inc, err := reg.SubmitCallAndWait(ctx, register)
	fmt.Printf("DEMO register: %+v err=%v\n", inc, err)
	amount := make([]byte, 8)
	amount[0] = 0xe8
	amount[1] = 0x03 // 1000 LE
	inc, err = reg.SubmitCallAndWait(ctx, append([]byte{10, 3}, amount...))
	fmt.Printf("DEMO bond: %+v err=%v\n", inc, err)
	fmt.Println("DEMO account", hex.EncodeToString(pub[:]))
}
