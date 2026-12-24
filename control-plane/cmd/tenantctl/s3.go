package main

// `tenantctl s3` runs the S3 gateway of ADR-068 §8 on the tenant's machine.
//
//	tenantctl s3 credentials --out s3.credentials   a new access key, in the AWS shared credentials format
//	tenantctl s3 serve --credentials s3.credentials --buckets <dir> --root <file> --key <file> --chain <json-rpc> --nodes ...
//
// It binds a loopback address only: whoever reaches it reads plaintext.

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base32"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/s3gateway"
	"github.com/openinfra/network/internal/tenantsecrets"
	"github.com/openinfra/network/pkg/tenantclient"
	"github.com/openinfra/network/pkg/tenantobjects"
)

const s3Usage = `usage: tenantctl s3 credentials --out <file>
   or: tenantctl s3 serve --credentials <file> --buckets <dir> --root <file> --key <file> --chain <json-rpc> --nodes <account>@<host>:<port>,... [--listen 127.0.0.1:9000] [--trust-rpc]`

const s3Profile = "openinfra"

func runS3(args []string, stdout, stderr io.Writer) error {
	if len(args) > 0 {
		switch args[0] {
		case "credentials":
			return runS3Credentials(args[1:], stdout, stderr)
		case "serve":
			return runS3Serve(args[1:], stderr)
		}
	}
	fmt.Fprintln(stderr, s3Usage)
	return errors.New("an `s3` command is required")
}

func runS3Credentials(args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("tenantctl s3 credentials", flag.ContinueOnError)
	flags.SetOutput(stderr)
	out := flags.String("out", "", "the credentials file to create")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *out == "" {
		return errors.New("--out is required")
	}
	id, secret := make([]byte, 10), make([]byte, 30)
	if _, err := rand.Read(id); err != nil {
		return err
	}
	if _, err := rand.Read(secret); err != nil {
		return err
	}
	file, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("create the credentials file: %w", err)
	}
	_, err = fmt.Fprintf(file, "[%s]\naws_access_key_id = OI%s\naws_secret_access_key = %s\n",
		s3Profile, base32.StdEncoding.EncodeToString(id), base64.RawURLEncoding.EncodeToString(secret))
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "wrote %s\nFor an AWS client: AWS_SHARED_CREDENTIALS_FILE=%s AWS_PROFILE=%s\n", *out, *out, s3Profile)
	return nil
}

// loadS3Credentials reads the file `s3 credentials` writes.
func loadS3Credentials(path string) (s3gateway.Credentials, error) {
	var credentials s3gateway.Credentials
	info, err := os.Stat(path)
	if err != nil {
		return credentials, fmt.Errorf("read the S3 credentials: %w", err)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return credentials, fmt.Errorf("%s has mode %04o; it must not be readable by group or others (chmod 600)",
			path, info.Mode().Perm())
	}
	file, err := os.Open(path)
	if err != nil {
		return credentials, fmt.Errorf("read the S3 credentials: %w", err)
	}
	defer func() { _ = file.Close() }()
	lines := bufio.NewScanner(file)
	for lines.Scan() {
		name, value, _ := strings.Cut(lines.Text(), "=")
		switch strings.TrimSpace(name) {
		case "aws_access_key_id":
			credentials.AccessKeyID = strings.TrimSpace(value)
		case "aws_secret_access_key":
			credentials.SecretAccessKey = strings.TrimSpace(value)
		}
	}
	if err := lines.Err(); err != nil {
		return credentials, fmt.Errorf("read the S3 credentials: %w", err)
	}
	if credentials.AccessKeyID == "" || len(credentials.SecretAccessKey) < 32 {
		return credentials, fmt.Errorf("%s holds no access key; make one with `tenantctl s3 credentials`", path)
	}
	return credentials, nil
}

// listenLoopback refuses any address another machine could reach.
func listenLoopback(address string) (net.Listener, error) {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("--listen: %w", err)
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		return nil, fmt.Errorf("--listen %s: the gateway binds a loopback IP address only (for example 127.0.0.1:9000)", address)
	}
	return net.Listen("tcp", address)
}

func runS3Serve(args []string, stderr io.Writer) error {
	flags := flag.NewFlagSet("tenantctl s3 serve", flag.ContinueOnError)
	flags.SetOutput(stderr)
	credentialsPath := flags.String("credentials", "", "the file `tenantctl s3 credentials` wrote")
	buckets := flags.String("buckets", "", "the directory of bucket indexes; losing it loses the objects")
	rootPath := flags.String("root", "", "the tenant secrets root seed file")
	keyPath := flags.String("key", "", "the storage client key")
	chain := flags.String("chain", "", "the chain's JSON-RPC endpoint (loopback, or remote with --trust-rpc)")
	trustRPC := flags.Bool("trust-rpc", false, "accept a non-loopback --chain endpoint (prints a warning)")
	nodeList := flags.String("nodes", "", "storage nodes as <account>@<host>:<port>, comma separated")
	listen := flags.String("listen", "127.0.0.1:9000", "the loopback address to serve S3 on")
	if err := flags.Parse(args); err != nil {
		return err
	}
	for name, value := range map[string]string{
		"credentials": *credentialsPath, "buckets": *buckets, "root": *rootPath,
		"key": *keyPath, "chain": *chain, "nodes": *nodeList,
	} {
		if value == "" {
			fmt.Fprintln(stderr, s3Usage)
			return fmt.Errorf("--%s is required", name)
		}
	}
	credentials, err := loadS3Credentials(*credentialsPath)
	if err != nil {
		return err
	}
	seed, err := loadWalletSeed(*keyPath)
	if err != nil {
		return err
	}
	key := ed25519.NewKeyFromSeed(seed)
	zeroBytes(seed)
	root, err := tenantsecrets.LoadRoot(*rootPath)
	if err != nil {
		return err
	}
	endpoints, err := tenantclient.ParseEndpoints(*chain)
	if err != nil {
		return fmt.Errorf("--chain: %w", err)
	}
	if len(endpoints) != 1 {
		return errors.New("--chain: `s3 serve` takes one endpoint")
	}
	if err := checkChainTrust(endpoints, *trustRPC, stderr); err != nil {
		return err
	}
	rpc, err := blockchainbridge.NewRPCClient(endpoints[0], &http.Client{Timeout: 15 * time.Second})
	if err != nil {
		return err
	}
	var nodes []tenantobjects.NodeAddress
	accounts := map[[32]byte]bool{}
	for _, value := range splitLocators(*nodeList) {
		address, err := tenantobjects.ParseNodeAddress(value)
		if err != nil {
			return err
		}
		nodes = append(nodes, address)
		accounts[address.Account] = true
	}
	if len(accounts) < tenantobjects.Replicas {
		return tenantobjects.ErrNodes
	}
	if err := os.MkdirAll(*buckets, 0o700); err != nil {
		return fmt.Errorf("--buckets: %w", err)
	}
	if err := s3gateway.RemoveLeftovers(*buckets); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("--buckets: %w", err)
	}
	gateway, err := s3gateway.New(s3gateway.Config{
		Credentials: credentials,
		Directory:   *buckets,
		Root:        root,
		Nodes:       nodes,
		Log:         log.New(stderr, "tenantctl s3: ", log.LstdFlags),
		Open: func(index string) (s3gateway.Bucket, error) {
			return tenantobjects.Open(tenantobjects.Config{
				IndexPath: index, Root: root, Key: key, Keys: tenantobjects.Registry{RPC: rpc},
			})
		},
	})
	if err != nil {
		return err
	}
	listener, err := listenLoopback(*listen)
	if err != nil {
		return err
	}
	server := &http.Server{Handler: gateway, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		grace, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_ = server.Shutdown(grace)
	}()
	fmt.Fprintf(stderr, "tenantctl s3: serving http://%s. Back up %s: it holds the only copy of each object's wrapped key.\n",
		listener.Addr(), *buckets)
	// The gateway holds no wallet: what S3 clients write is published by the
	// tenant (ADR-074 §1).
	reportUnpublished(*buckets, stderr)
	if err := server.Serve(listener); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	reportUnpublished(*buckets, stderr)
	return nil
}

// reportUnpublished names the published buckets that have moved ahead of
// their list.
func reportUnpublished(directory string, stderr io.Writer) {
	indexes, err := filepath.Glob(filepath.Join(directory, "*.json"))
	if err != nil {
		return
	}
	for _, index := range indexes {
		store, err := tenantobjects.Open(tenantobjects.Config{IndexPath: index})
		if err != nil {
			continue
		}
		remindToPublish(store, stderr)
	}
}
