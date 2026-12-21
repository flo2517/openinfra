# Security Policy

## Reporting

Do not open a public issue for a suspected vulnerability. Report it privately with GitHub's "Report a vulnerability" button, on the repository's Security tab. If that button is not there, open an issue that only asks for a private contact, with no detail about the problem.

Include the affected revision, the impact, the steps to reproduce and any mitigation you suggest.

## What to expect

These are targets of a small project, not guarantees:

- an acknowledgement within 3 working days;
- a first assessment, with a severity, within 10 working days;
- a fix or a mitigation plan before the details are published. Please give us up to 90 days, and tell us first if you intend to publish sooner.

We credit reporters in the fix unless they prefer not to be named. There is no bug bounty at present.

## Testing rules

Test on your own deployment (`make dev-up` starts one). On a deployment run by someone else, including a public testnet, do not test without that operator's permission, do not degrade the service, do not read, change or delete other people's data, and stop at the first proof of the problem. We will not take action against good-faith research that follows these rules; we cannot authorise testing of other operators' machines.

## Scope

Security-sensitive areas include Provider identity and keys, mTLS, gRPC authorization, Docker isolation, workload input, PostgreSQL/Redis access, Substrate origins and arithmetic, proof validation, dependency supply chain, and logs/telemetry.

## Repository Rules

Never commit private keys, certificates, tokens, passwords, populated `.env` files, or production data. Use `.env.example` for names and safe defaults only. Generated keys must use owner-only permissions and must not be logged. Rotate any credential that enters Git history; deletion from the latest tree is insufficient.

Use established cryptographic libraries and protocols. Do not design custom cryptography or weaken verification for tests. Pin production images and lock dependencies when buildable; review security advisories and generated lockfile changes. Apply least privilege to containers, databases, CI, and blockchain origins.

This prototype has not undergone an external security audit and must not be treated as production-ready.
