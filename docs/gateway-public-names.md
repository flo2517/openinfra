# Public names for a workload

A workload can be reached from the internet through a gateway (ADR-069). Its public name is `<label>-<suffix>.<domain>`, where the label is chosen by the tenant and the suffix is derived from the tenant's key (ADR-069 Amendment 2 §5).

## Two kinds of name

**Your own domain (recommended for anything sensitive).** The name sits in a domain you control. It protects your traffic from a dishonest gateway only when a CAA record limits certificate issuance for the name to your own ACME account and to DNS validation. Without that record a gateway operator who controls the zone could get a certificate, so the protection is not in force. Setup steps:

1. Keep the zone under DNS that the gateway's operator does not run.
2. Create an ACME account with your certificate authority, and note its account URI.
3. Publish, at the zone apex, your account URI and DNS validation only (RFC 8657), with your own URI in place of the example one:

```
example.com.  IN CAA 0 issue "letsencrypt.org; accounturi=https://acme-v02.api.letsencrypt.org/acme/acct/123456789; validationmethods=dns-01"
example.com.  IN CAA 0 issuewild ";"
```

4. Check with `dig +short CAA example.com`, and confirm that your certificate authority enforces the RFC 8657 parameters before you rely on it.

This needs no decentralized DNS, but it needs a zone you control. See ADR-069 GR7b.

**A name we provide (trials only).** The name sits in a domain the platform controls. A gateway that is dishonest and controls that domain could obtain a valid certificate for the name and read the content of the traffic. An honest gateway sees only the name, never the content.

> **Warning.** A site on a provided name is not protected from a dishonest gateway. Do not put real customer data, credentials or secrets behind a provided name. Use it to try the platform, and move to your own domain before anything sensitive goes live.

## What the platform checks

- The gateway sees the name and the port, never the content, when TLS ends in your workload. A dishonest gateway is kept from the content only when the name is in a domain you control and the CAA record above is in place.
- The tool that declares a public name shows the warning above whenever a provided name is chosen, and asks you to confirm it.
- The platform's own SDK and CLI clients will check that your TLS key matches the name's suffix. Nothing does this check yet. Browsers do not do it, so a browser connection keeps the gap described above.

## Status

The declaration (ADR-069 Amendment 2) and the gateway routes are being built. The tenant tool command that declares a public name is not available yet, so this page describes what it will do. The warning text here is the one the tool will show.
