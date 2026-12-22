# ADR-053 Amendment 1: the batch digest is taken over the ciphertext

## Status

Accepted by the repository owner, 2026-12-21, via a decision card: option 1 (digest of the ciphertext). It amends ADR-053 §5 and §7 only.

## Problem

ADR-053 §5 signs `sha256(encoded batch || lease_id || stream || sequence range)`, a digest of the plaintext. Its premise is that the digest "contains no tenant payload and no personal data".

That premise fails for guessable content. A sink holds the digest and the signature, but not the key. It can hash a guessed log line in the same encoding and compare. A match confirms the guess. Known text such as a standard error message, a version banner or a common secret format is enough. So a sink learns something about the plaintext, which contradicts the ciphertext-only promise in ADR-053 §2 and test 2.

## Options

1. **Digest of the ciphertext (recommended).** The Agent signs `sha256(envelope || header)`, where `envelope` is the HPKE encapsulation plus ciphertext, and `header` is the same tail as today.
2. Digest of the plaintext, as now. A sink can confirm guessed content. Not recommended.
3. No digest; sign the header only. A signature over `(lease, stream, range)` alone does not commit to the content, so a sink could swap the payload under a valid signature. The AEAD would catch that only at the tenant, not for validator sampling. Not recommended.

## Recommendation: option 1

- **Confidentiality.** A ciphertext digest reveals nothing about the plaintext. HPKE uses a fresh encapsulation per batch, so the same plaintext gives a different envelope each time, and a sink cannot test guesses.
- **Integrity.** The ChaCha20-Poly1305 tag already authenticates the plaintext to the holder of the observation key. The signed digest adds what the sink and validators need: a binding of the bytes they hold to the Agent identity and the lease range, checkable without the key.
- **Validator sampling (ADR-029)** still works. A validator asks for a batch, computes `sha256(envelope || header)` on the bytes it receives, and compares it to the signed digest. It never needs the key or the plaintext.
- **Cost.** The signature check moves ahead of the HPKE open, which is the order we already use. The Agent hashes the envelope rather than the plaintext, which costs about the same.
- **Known limit, unchanged.** An Agent that signs a fabricated batch still gets a valid signature. This is the attribution ADR-029 and ADR-011 cover, and this amendment does not change it.

## Changes this amendment requires

- ADR-053 §5: "digest" means `sha256(envelope || lease_id || stream || first || last)`.
- ADR-053 §7: the client checks the signature, then the digest over the received envelope, then the AEAD tag, in that order.
- Test 2 keeps its current form and gains one case: two seals of the same plaintext produce different digests.
- The `observation_seal` v1 code (`claude/tenant-observation-seal`) needs a change to `digest_of` and `open_batch` before its PR is opened. No format is released, so there are no stored batches to migrate.
