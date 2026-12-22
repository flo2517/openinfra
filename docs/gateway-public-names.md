# Public names for a workload

A workload can be reached from the internet through a gateway (ADR-069). Its public name is `<label>-<suffix>.<domain>`, where the label is chosen by the tenant and the suffix is derived from the tenant's key (ADR-069 Amendment 2 §5).

## Two kinds of name

**Your own domain (recommended for anything sensitive).** The name sits in a domain you control. A gateway cannot obtain a certificate for it without your cooperation, so the gateway cannot read the content of your traffic, even if it is dishonest. This needs decentralized DNS, which is not available yet (ADR-069 GR7, Option A).

**A name we provide (trials only).** The name sits in a domain the platform controls. A gateway that is dishonest and controls that domain could obtain a valid certificate for the name and read the content of the traffic. An honest gateway sees only the name, never the content.

> **Warning.** A site on a provided name is not protected from a dishonest gateway. Do not put real customer data, credentials or secrets behind a provided name. Use it to try the platform, and move to your own domain before anything sensitive goes live.

## What the platform checks

- The gateway sees the name and the port, never the content, when TLS ends in your workload and the name is in a domain you control.
- The tool that declares a public name shows the warning above whenever a provided name is chosen, and asks you to confirm it.
- The platform's own SDK and CLI clients check that your TLS key matches the name's suffix. Browsers do not do this check, so a browser connection keeps the gap described above.

## Status

The declaration (ADR-069 Amendment 2) and the gateway routes are being built. The tenant tool command that declares a public name is not available yet, so this page describes what it will do. The warning text here is the one the tool will show.
