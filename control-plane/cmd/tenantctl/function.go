package main

import (
	"errors"
	"fmt"
	"io"
)

// runFunction is the tenant's whole path for one function, under one name: deploy, call, logs and
// delete. Each verb takes the flags of the command it runs, and the checks stay where they were
// (submit refuses a tag, the slots rule, a missing flag; invoke checks the signed call). The
// function's image is a digest-pinned reference (name@sha256:<hex>), published first with the
// images commands (see docs/guides/functions.md).
func runFunction(args []string, out io.Writer) error {
	if len(args) == 0 {
		return functionUsage()
	}
	verb, rest := args[0], args[1:]
	switch verb {
	case "deploy":
		// The function's flags are submit's: --function-image, --function-memory-mb and the lease's
		// --ram-mb (at least 4 x the memory, FC2), plus the usual wallet, chain and mailbox flags.
		return run(append([]string{"submit"}, rest...))
	case "call":
		return run(append([]string{"functions", "invoke"}, rest...))
	case "logs":
		return runLogs(rest)
	case "delete":
		// A function's lease is stopped like any lease: stop releases it and removes the function.
		return runStop(rest)
	default:
		return fmt.Errorf("tenantctl function: unknown verb %q\n%w", verb, functionUsage())
	}
}

func functionUsage() error {
	return errors.New(`usage: tenantctl function <verb> [flags]
  deploy  --wallet <seed> --chain <json-rpc> --mailboxes <url> --function-image <name@sha256:hex>
          --function-memory-mb <n> --ram-mb <4 x n or more> --cpu-millicores <n> --storage-gb <n>
          --duration-blocks <n>
  call    --wallet <seed> --agent <host:port> --agent-key-hex <hex> --genesis-hex <hex>
          --provider-hex <hex> --lease-id <n> --input <text>
  logs    (see: tenantctl logs -h)
  delete  --wallet <seed> --chain <json-rpc> --lease-id <n>
the image must be digest-pinned; see docs/guides/functions.md`)
}
