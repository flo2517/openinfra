# Endpoint records: operator runbook

The Agent publishes a signed record of its network endpoint (ADR-013 amendment
§2). Validators read it from configured mailboxes. This page covers what an
operator sets, what the record does and does not guarantee, and what to do when
the clock or the saved state misbehaves.

## Configuration

On a network whose chain spec publishes a mailbox list, nothing names the mailboxes:
the Agent publishes to every one of them (see "The published mailbox list"). It needs
`AGENT_TLS_CERT_FILE` (the serving certificate) and an advertised endpoint. To use
other mailboxes, set `AGENT_ENDPOINT_MAILBOXES` to a comma-separated list of base
URLs. Optional: `AGENT_ENDPOINT_INGRESS_KBPS` and `AGENT_ENDPOINT_EGRESS_KBPS`
(declared bandwidth, kilobits per second).

- A mailbox URL is `https://host[:port][/prefix]`, for the Agent and for the
  validator (`VALIDATOR_ENDPOINT_MAILBOXES`). IPv6 literals go in brackets.
  Credentials in the URL are refused. See "TLS to the mailboxes" for the
  certificates.
- Publication needs a chain (`chain_mode` on). Without one the Agent logs an
  error and does not publish.
- A mailbox whose name does not resolve is retried on each publication tick; it
  does not stop the Agent from starting.
- Each mailbox has its own schedule. After an accepted PUT (204) the next is due
  in five minutes. After a refused or failed one it is retried after 30 s, then
  60 s, 120 s and 240 s, and five minutes at most, so a first PUT that a mailbox
  refuses while it reads its provider list lands within a minute or so. One
  mailbox that is down does not hold back the others. The name is resolved inside
  the attempt, every address it resolves to is tried in turn, and an attempt that
  runs past 10 seconds is given up and retried after its backoff.
- A mailbox limits PUTs to 30 per minute per source address. The source is the
  remote address the mailbox sees: behind a reverse proxy, every Agent shares the
  proxy's address and so one budget. Expose the mailbox directly, or set the limit
  at the proxy. Reads and idle connections on the mailbox time out (30 s and 60 s).

## The published mailbox list

The chain spec's `endpointMailboxes` property lists the network's mailboxes, each with
its operator and its own CA certificate (ADR-013 Amendment 2). Providers and validators
must use common mailboxes: a provider the validators find no record of is scored zero.

- **Agent:** it reads the list from `chain_spec_path`.
- **Validator:** set `VALIDATOR_CHAIN_SPEC_FILE` to the spec file published with the
  network. The list is never asked of the node.
- Both log the list's hash at start. Compare it with the one the network published.
  `networkvalidator mailboxes <chain-spec.json>` checks a file and prints its hash.
- A malformed list stops both at start. So does a spec file that cannot be read or
  does not match `chain_spec_sha256`.
- The Agent publishes its `advertised_endpoint` without any other setting, and says at
  start that the address is public: anyone who knows the provider's key can read it from
  a mailbox. To opt out, leave `advertised_endpoint` empty. The Agent then publishes
  nothing and logs an error, and validators score it zero.
- `AGENT_ENDPOINT_MAILBOXES` and `VALIDATOR_ENDPOINT_MAILBOXES` replace the list, with a
  warning. If none of your mailboxes is on the list, the Agent logs an error every hour:
  add one of the list, or unset the variable.
- A new list is a new spec file and a restart. Update the Agents first, then the
  validators, and update `chain_spec_sha256` where it is set.
- **Upgrade note:** an Agent whose chain spec file was replaced without updating
  `chain_spec_sha256` no longer starts. Before the list existed it could start.

To publish or change the list, write the entries in a JSON file (`url`, `operator`,
`ca`), put them in the spec, and check the result before you publish it:

```bash
jq --slurpfile list mailboxes.json '.properties.endpointMailboxes = $list[0]' \
  chain-spec.json > chain-spec-new.json
networkvalidator mailboxes chain-spec-new.json
```

This does not change the genesis. Keep entries of at least two operators in common
between the old and the new list until every operator has moved.

## TLS to the mailboxes

A record is signed, so nobody on the path can forge one. "No record for this
provider" is not signed, and it lowers the provider's score. Only the connection
to the mailbox shows who gave that answer, so both sides use `https://`.

- The published list carries each mailbox's CA certificate. With your own list,
  `AGENT_ENDPOINT_MAILBOX_CA_FILE` (Agent) and `VALIDATOR_ENDPOINT_MAILBOX_CA_FILE`
  (validator) name the PEM files: comma-separated, one per mailbox, in the same order.
  They are required as soon as one mailbox is `https://`; without them the Agent and
  the validator do not start.
- The system's public authorities are not used. ADR-048 allows Ed25519 certificates
  only, which they do not issue. Get each operator's CA certificate from the
  operator over a channel you trust.
- Each mailbox is verified with its own file only. A single file for several mailboxes
  is accepted, but the validator then counts them as one (see "The dashboard fallback").
- The connection is TLS 1.3 with X25519MLKEM768 or X25519. The certificate must name
  the host or the IP address in the URL.
- `http://` is refused unless `AGENT_ALLOW_HTTP_MAILBOXES=true` (Agent) or
  `VALIDATOR_ALLOW_HTTP_MAILBOXES=true` (validator). Both are for a dev run on one
  machine, and both log a warning at start.

A mailbox operator serves TLS with `-tls-listen 0.0.0.0:8443 -tls-cert <pem>
-tls-key <pem>`, next to the plain address in `-listen`, which can stay on
loopback. Both serve the same routes. Tenants' deliveries (`/envelopes/`) still use
the plain address: the Agent's delivery polling takes `http://` only. A renewed
certificate is read at the next start of the mailbox, which then answers 503 for
unknown providers during its warm-up.

## The endpoint form

`advertised_endpoint` is written as `https://host:port` in every configuration.
The record carries the same address without the scheme, as `host:port` (or
`[ipv6]:port`), with no path. The Agent converts that form when it starts. A
value it cannot convert (`http://`, a path, a user part, a port of 0 or above
65535, a short numeric host such as `127.1`) stops the Agent at start, when
mailboxes are set, instead of signing an address the validator cannot dial.

The validator dials only public addresses. A name is resolved once and every
address it resolves to must be public; the dev option
`VALIDATOR_ALLOW_PRIVATE_ENDPOINTS` exists for local stacks only.

An IPv6 literal is written in its canonical text (RFC 5952: lower case,
compressed), `[2001:db8::1]:7443`, whatever the configuration wrote. The
validator reads only that form.

The validator reads a provider's record again at most once in five minutes,
counted from the last read that returned a valid record. Between those reads it
uses the record it holds.

## The dashboard fallback (validators)

Today the validator takes a provider's address from the Control Plane dashboard
(`GET /api/v1/agent-endpoint/{provider_id}`). That is the fallback, and it is used
only for a provider whose signed record the validator has never held. Its
connection is not pinned to a signed key, and it does not count for K6.
`VALIDATOR_DASHBOARD_FALLBACK=off` turns it off. A provider with no signed record
is then not dialed. It is scored failed only when the counted mailboxes answered 404 for it (see
below), and it has been in the live set for more than ten minutes.
In every other case (a mailbox down, timing out, failing, or serving a record that
does not verify; a provider that only just became live) nothing is submitted and
the provider is retried after a backoff. A mailbox that is unreachable must never
turn an honest provider into a failed one. Off needs
mailboxes, and the K6 suite runs with it off.

Two rules settle a read with no record held (RR9c, RR9d, RR9e):

- A record the provider itself signed that verifies but fails the endpoint rule
  (for example a private address) is the provider's answer. It is scored failed at
  once, with no grace period. It is not dialed, and the dashboard is not asked.
- A "no record" verdict, or a refused verdict, needs counted mailboxes of at least two
  parties. Mailboxes with the same host, a CA key in common or the same operator in the
  published list are one party. Every counted mailbox must answer
  404 for "no record", and no counted mailbox may fail in the same read. Fewer
  than two counted parties give no verdict: nothing is scored.
- A mailbox that has given no usable answer for ten minutes is left out of the
  count, with an error log that names its address. Its silence blocks the verdict
  until then, so the validator waits up to ten minutes per mailbox outage. Leaving
  it out may shrink the count, but never below two.
- Every read records every mailbox's outcome, including reads that end with a
  held record, so a mailbox that serves records is not treated as silent.

- A mailbox answers 404 for a provider only once it could accept that provider's
  record for six minutes (`-endpoint-warmup`, default 6m). Before that it answers 503,
  so a validator waits instead of scoring the provider as having no record. The time
  counts, for each key, from the first good read of the provider list that has it as
  Verified or Active: a provider that just joined or just changed its key has the whole
  window. It starts again for everyone after a start or after the list went stale (no
  good read for five minutes), because the mailbox refuses every record in that state.
  A key that is not live, and any key while the store is full, get 503. Agents send
  again every 300 s, or sooner after a refusal. `-endpoint-warmup 0` is a dev setting.
- A single party gives no "no record" or refused verdict unless the
  validator sets `VALIDATOR_SINGLE_MAILBOX_VERDICTS=true`, a test setting. The
  validator warns at start when it is not set.

A real network needs at least two mailboxes, and three of different operators
are better: with two, one long outage stops "no record" verdicts until it ends
(providers without a record go unscored by this validator meanwhile; providers
with a held record are dialed as before). With three, one outage neither blocks
nor decides. One mailbox deciding alone (`VALIDATOR_SINGLE_MAILBOX_VERDICTS=true`) is
a test setting.

A provider the chain does not list as Verified or Active is not attempted at all.
If the validator cannot read the live list, it keeps the last list it read
successfully, and before any successful read it attempts no provider.

## What the record guarantees

The record is public and signed by the provider's identity key. It is a link,
kept by anyone who reads it, between that key and the address the provider
serves. A mailbox can read it, delay it or drop it, but
cannot change it. With `https://`, nobody on the path can read it or answer in the
mailbox's place either. A mailbox can keep serving an older record that is still valid
for up to a day, so a validator should read at least two mailboxes run by
different parties.
A private network or a tunnel between sites still limits who can delay the
records.

## The clock

The Agent signs each record with a `signed_at` that strictly increases, and it
saves the last one it used. If the machine's clock steps back by more than a
minute, the saved `signed_at` is ahead of the clock.

- **How to spot it:** the Agent logs `the saved signed_at is ahead of the clock;
  not signing until it catches up`, once per tick, and no record is published.
  The mailbox shows no PUT from the Agent's key.
- **What happens:** a running Agent keeps re-sending the record it already holds
  until that record expires (a day after its `signed_at`). A restart in this
  state has no held record, so nothing is published until the clock catches up.
- **What to do:** correct the clock (NTP or chrony). No restart is needed; the
  Agent resumes on its own.

## Deleting the saved `signed_at` file

The file is the Agent's state path with the suffix `-endpoint-signed-at`. Delete
it only when **both** hold:

1. No mailbox still holds a record with the future `signed_at`. This is true
   after the mailboxes restart, or once that record has expired. Otherwise the
   new record is refused as stale (409).
2. The endpoint, the TLS key and the declared bandwidth are the same as when that
   record was signed, or the future `signed_at` plus one day has passed.

Do not delete the file unless both hold.

## Published ports (the ingress range)

When the relay serves leases, each lease gets one published port from
`OPENINFRA_AGENT_INGRESS_PORT_RANGE` (`low-high`, inclusive). A port stays reserved for
one hour after its lease ends (`FREED_HOLD_SECS = 3600`), so a re-used port cannot reach
the next customer while the old record can still be served.

Size the range to at least the number of leases that start within any one hour, plus
the ones still running: each keeps its port while it runs, and for one hour after it
ends. For example, 30 leases started in one hour need at least 30 ports.

When the range is full, the lease gets no endpoint. The Agent logs a warning once per
lease, names the range, and the lease record names "no free port is left in the
published range" as its skip reason. Widen the range and restart the Agent to fix it.
