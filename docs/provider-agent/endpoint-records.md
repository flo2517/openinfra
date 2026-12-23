# Endpoint records: operator runbook

The Agent publishes a signed record of its network endpoint (ADR-013 amendment
§2). Validators read it from configured mailboxes. This page covers what an
operator sets, what the record does and does not guarantee, and what to do when
the clock or the saved state misbehaves.

## Configuration

Set `AGENT_ENDPOINT_MAILBOXES` to a comma-separated list of mailbox base URLs,
together with `AGENT_TLS_CERT_FILE` (the serving certificate) and an advertised
endpoint. Optional: `AGENT_ENDPOINT_INGRESS_KBPS` and `AGENT_ENDPOINT_EGRESS_KBPS`
(declared bandwidth, kilobits per second).

- A mailbox URL is `http://host[:port][/prefix]`. IPv6 literals go in brackets.
  `https://` is refused: the transport is not part of the record's security.
- Publication needs a chain (`chain_mode` on). Without one the Agent logs an
  error and does not publish.
- A mailbox whose name does not resolve is retried on each publication tick; it
  does not stop the Agent from starting.

## What the record guarantees

The record is public and signed by the provider's identity key. A mailbox, or
anyone on the path, can read it, delay it or drop it, but cannot change it.
Because of that, the transport does not need to be secret. A private network or
a tunnel between sites is still the recommended route, since it limits who can
see and delay the records.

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

Deleting the file while either condition fails does not restore publication.
