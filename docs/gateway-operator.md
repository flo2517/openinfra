# Running an ADR-069 gateway (operator notes)

Status: the gateway command runs only on loopback. Nothing here opens a public port yet. A public listener is a later slice with its own security review, and a public gateway must not be started until that slice is merged and cleared. This page covers starting the command for development and for a private test, and reading its logs.

## Start

The command is `cmd/gateway`. It does nothing unless `--enable` is passed.

| Flag | Required | Meaning |
|---|---|---|
| `--enable` | yes | Start the gateway. Without it the command prints "gateway: off" and exits. |
| `--chain` | yes | The chain node's JSON-RPC endpoint. The gateway reads its genesis hash from it at start (30 s limit), so the node must be reachable. |
| `--account` | yes | The gateway's account, 32 bytes of hex. |
| `--transport-key` | yes | A file holding the gateway's transport key seed: 32 bytes of hex. Keep it 0600. |
| `--consumer` | yes | The route's replica group: the consumer account, 32 bytes of hex. |
| `--commitment` | yes | The route's replica group: the commitment, 32 bytes of hex. |
| `--mailbox` | yes, repeatable | A mailbox's public base URL for the signed reads. https is required unless `--dev-loopback` is set. At least one is needed. |
| `--intake` | no | Declaration intake address. Default `127.0.0.1:8090`. Loopback only. |
| `--listen` | no | Route listener address. Default `127.0.0.1:8443`. Loopback only. |
| `--sni-listen` | no | Optional SNI listener address. Loopback only. |
| `--sni-name` | with `--sni-listen` | The one host name routed to this gateway's route. |
| `--revisions` | no | Revision store file. Default `gateway-revisions.log`. Keep it: it holds the highest revision seen per declaration. |
| `--statement-pins` | no | Pin file for each provider's composite key, written atomically. Default `gateway-statement-pins.json`. Keep it: deleting it makes every provider a first sight again (trust on first use). |
| `--dev-loopback` | no | Development only. Allows loopback endpoints and plain http reads to loopback. Never on a real network. |

Every listener is refused in code unless its address is loopback. A non-loopback `--intake`, `--listen` or `--sni-listen` fails at start.

Example, development only, on one machine with a local chain node:

```
go run ./cmd/gateway --enable --chain http://127.0.0.1:9944 --account <32-byte hex> \
  --transport-key ./gateway-transport.seed --consumer <hex> --commitment <hex> \
  --mailbox http://127.0.0.1:8095 --dev-loopback
```

## The synchronised clock

The gateway measures the age of its chain view by the chain's own clock (`Timestamp.Now` at the pinned finalized head) against its own system clock. It therefore needs a synchronised clock: run NTP or chrony on the host and check it with `timedatectl` (the line "System clock synchronized" must say yes).

- A view older than 90 s by the gateway's clock closes the routes of the group. 90 s is 60 s (20 blocks at 3 s) plus a 30 s allowance.
- A view dated more than 30 s after the gateway's clock also closes the routes.
- So a gateway whose clock is wrong by more than 30 s refuses its tenants until the clock is corrected. It fails closed in both directions and never opens a route the chain would not.

## What the route log lines mean

| Log line | Meaning | What to do |
|---|---|---|
| `routes closed by the view-age rule: block N is X old by the gateway's clock (limit 90s)` | The view is too old by the gateway's clock. | Check the chain node is finalizing (`system_health`, and the head number advancing) and that the gateway's clock is synchronised. |
| `routes closed by the clock rule: block N is dated X after the gateway's clock (allowance 30s); check the gateway's clock` | The gateway's clock is behind the chain's by more than 30 s. | Fix the gateway's clock (NTP). The routes return at the next refresh once the view is in range. |
| `routes closed by the head-stall rule: block N has not advanced for X (limit 60s)` | The finalized head has not moved for 60 s. | Check the chain node and its finality. |
| `routes closed: no finalized head for X (limit 60s)` | The chain could not be read for 60 s. | Check the `--chain` endpoint is reachable from the gateway. |
| `statement pin replaced for provider ...: old fingerprint ..., new fingerprint ...` | A provider's composite key changed and was proved. Expected after a reinstall of the Agent. | Confirm the reinstall with the provider. The old and new fingerprints are logged so you can compare them. |
| `ALERT: a changed statement key for provider ... was proved, but its pin was replaced within the last 10m0s; the lease stays closed` | A second key change came within 10 minutes of the last one. The gateway refuses the replacement. | Treat it as a possible attack until the provider confirms. The lease stays closed; the replacement is allowed again after the 10-minute window. |
| `lease N skipped, proof refused` | The lease's Agent did not prove its key. | Check the Agent is running and reachable. |
| `refresh failed` | A refresh of the route view failed. Routes already closed by a rule above stay closed. | Read the error with it. |

Connections of a closed route close with it, at once.

## Not ready for a public gateway

- The public listener does not exist. Every listener is loopback only in code.
- The SNI listener is not supported for public traffic yet.
- Mailbox https must be verified for every mailbox before a real network.
- A tenant that wants protection from a dishonest gateway needs its own domain with a CAA record (see `gateway-public-names.md`). Without it the gateway can obtain a certificate for the name.
- Gateway pins and revisions are local files. A gateway that loses them starts from first sight again. Back them up with the gateway.

## The take-down list

`--take-down-file` (with `--sni-listen`) names a file of what this gateway must not serve, one entry per line, `#` for comments:

```
shop.example.com        # this exact host name, not the names under it
account <32-byte hex>   # every name of this customer
```

- The list is read before the gateway serves anything. A file that is missing or has a wrong line stops the start; an empty file takes nothing down.
- It is read again every 30 seconds, without a restart. What is on a new list is refused, and its live connections close at once. What comes off the list is served again. The log says how many names and accounts are in force each time the list changes.
- If the file is missing or has a wrong line while the gateway runs, the log says so and the list in force stays. Look at the log after each edit.
- Write a new list beside the old one and rename it over it, so a half-written file is never read.
- It covers the listener that routes by name only. The plain route (`--listen`) serves one group and reads no name: to take that group down, stop the gateway.

## Proposed: the visitor's address on a public listener

Status: proposed, not in code. Today every listener refuses an address that is not loopback. These are rules the public listener must keep.

- **The visitor's address is the socket's.** The listener takes it from the connection, never from a header or a PROXY line. Every limit is keyed on it.
- **No public listener inside a bridged container.** Behind Docker's bridge, a NAT or a proxy, every visitor can arrive from one address, so one visitor's limit locks everyone out. Listen on the host's own address, or run on the host network. The code of the public listener must refuse, at start, a public address inside a bridged container.
- **The site behind the gateway sees the gateway's address, not the visitor's.** The connection is passed on still encrypted, so the gateway can add no header. A customer who limits or logs by visitor address must know this.
