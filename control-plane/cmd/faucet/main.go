// Command faucet serves test-token grants on the public testnet (issue #340).
//
// Environment:
//
//	SUBSTRATE_RPC_URL           the node's JSON-RPC endpoint (required)
//	SUBSTRATE_SIGNER_KEY_FILE   PKCS#8 key of the faucet's own funded account (required)
//	FAUCET_LISTEN               listen address (default 127.0.0.1:8090)
//	FAUCET_PER_REQUEST          amount per grant (default 1000)
//	FAUCET_DAILY_LIMIT          per-address amount per UTC day (default 1000)
//	FAUCET_GLOBAL_DAILY_CAP     faucet-wide amount per UTC day (default 100000)
//
// The defaults keep a script that creates accounts from emptying the reserve.
// The faucet never signs with sudo: it submits a plain balance transfer.
package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/faucet"
)

func main() {
	if err := run(); err != nil {
		log.Fatalf("faucet: %v", err)
	}
}

func run() error {
	rpcURL := os.Getenv("SUBSTRATE_RPC_URL")
	if rpcURL == "" {
		return errors.New("SUBSTRATE_RPC_URL is required")
	}
	keyFile := os.Getenv("SUBSTRATE_SIGNER_KEY_FILE")
	if keyFile == "" {
		return errors.New("SUBSTRATE_SIGNER_KEY_FILE is required (the faucet's own funded account)")
	}
	perRequest, err := uintEnv("FAUCET_PER_REQUEST", 1000)
	if err != nil {
		return err
	}
	dailyLimit, err := uintEnv("FAUCET_DAILY_LIMIT", 1000)
	if err != nil {
		return err
	}
	globalCap, err := uintEnv("FAUCET_GLOBAL_DAILY_CAP", 100000)
	if err != nil {
		return err
	}
	listen := os.Getenv("FAUCET_LISTEN")
	if listen == "" {
		listen = "127.0.0.1:8090"
	}

	chain, err := blockchainbridge.NewRPCClient(rpcURL, &http.Client{Timeout: 30 * time.Second})
	if err != nil {
		return fmt.Errorf("configure Substrate RPC client: %w", err)
	}
	registrar, err := blockchainbridge.NewRegistrarFromPKCS8File(chain, keyFile)
	if err != nil {
		return fmt.Errorf("configure faucet signer: %w", err)
	}
	f, err := faucet.New(registrar, faucet.Config{
		PerRequest:       perRequest,
		DailyLimit:       dailyLimit,
		GlobalDailyLimit: globalCap,
	}, time.Now)
	if err != nil {
		return err
	}

	mux := http.NewServeMux()
	mux.Handle("/faucet", faucet.Handler(f))
	mux.Handle("/", faucet.Page())

	srv := &http.Server{
		Addr:              listen,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      60 * time.Second,
	}
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-stop
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()
	log.Printf("faucet listening on %s: %d per request, %d per address per day, %d total per day",
		listen, perRequest, dailyLimit, globalCap)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// uintEnv reads an unsigned amount from the environment, or returns the default
// when the variable is unset. A set but malformed value is an error.
func uintEnv(name string, def uint64) (uint64, error) {
	text := os.Getenv(name)
	if text == "" {
		return def, nil
	}
	value, err := strconv.ParseUint(text, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", name, err)
	}
	return value, nil
}
