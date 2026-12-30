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

## Proposed: the visitor's address and the take-down list

Status: proposed, not in force. It describes the rules the public listener must keep, and the take-down list that exists now in code.

- **The visitor's address is the socket's.** The listener takes a visitor's address from the connection, never from a header or a PROXY line. Every limit is keyed on it.
- **Do not listen publicly inside a bridged container.** Behind Docker's bridge, a NAT or a proxy, every visitor arrives from one address, so one visitor's limit locks everyone out, or no limit applies. Listen on the host's own address, or run on the host network. A listener inside a bridged container refuses a public address at start.
- **Take a name down at once.** `--take-down-file` names a list of host names, one per line, with `#` for comments. The list is read again every 30 seconds. A name on it gets no route, and its live connections close at once. A line that is not a plain lower-case host name keeps the list in force, so the typo takes nothing down silently. Restart is not needed.
