# ADR-053 Amendment 3: the sink is decentralized storage (ADR-068)

## Status

Accepted as the sink choice, by the repository owner, 2026-12-21, via the project's decision card
("Stockage décentralisé (ADR-068)"). This amendment records that choice and changes nothing else in
ADR-053. It does not authorize implementation. Refs #343.

**What it does not settle.** The owner chose the storage layer. It did not change the retention rule.
ADR-068 slices 1 to 3 promise no retention (ADR-068 §7), so a sink built only on those slices cannot
hold observation output for a retention window. Until ADR-068 slice 4 (replicated encrypted manifest and
on-chain pointer, its own ADR) or slice 5 is accepted, the first sink remains the ADR-045 §4 mailbox
shape, which holds envelopes only transiently.

## Context

ADR-053 §2 lets a tenant choose its sink and requires that any sink which retains observation output
for a retention window be a storage layer with its own ADR under ADR-012 §6. ADR-053 open question 2
asked which sink ships first, and open question 8 asked who hosts a hosted log store. Both were left to
the accepting reviewer.

ADR-068 is that storage layer for encrypted objects. It is accepted for slices 1 to 3 (2026-12-21).

## Amendment

1. **Sink storage.** A sink that retains observation output may be the decentralized storage of ADR-068,
   addressed through the tenant's index (ADR-068 §5). The batches stay the ADR-053 §2 ciphertext: HPKE
   under the tenant's observation key, with the same `info` and the same signed digest (ADR-053 §5 and
   Amendment 1). ADR-068 stores the bytes and does not see the plaintext.
2. **Retention.** Retention is a property of ADR-068 that has not been accepted yet. No observation
   retention window may be promised to a tenant until ADR-068 slice 4 or 5 supplies it. Until then the
   tenant-facing text must say that the sink holds output only as long as the storage slices provide.
3. **Open question 2 (which sink ships first)** is answered as: the ADR-045 mailbox first, for transient
   delivery, then ADR-068 once its retention slice is accepted. This is an ordering, not a new mechanism.
4. **Open question 8 (who hosts a hosted store)** is answered as: no hosted store operated by the Portal.
   The storage layer is the decentralized nodes of ADR-068, and the tenant holds the key.
5. **Unchanged.** Encryption, the ciphertext-only rule (ADR-053 §2), the threat model, the caps (§8), and
   the Agent's refusal to log decrypted values all stay as written.

## Consequences

- Log and metric retention depends on ADR-068 slices 4 and 5. The observation work that does not need
  retention (sealing, batches, tenant-side reads of live output) can proceed without it.
- The accepted ADR-068 slices do not hold observation output. Tests that check retention must wait for
  the retention slice.

## Verification

- ADR-053 (`docs/adr/053-tenant-observability.md`, §2 and open questions 2 and 8) and ADR-068
  (`docs/adr/068-storage-nodes-and-encrypted-objects.md`, §5, §7 and §9) on `origin/main`.
- Owner's decision recorded in the project thread, 2026-12-21.
