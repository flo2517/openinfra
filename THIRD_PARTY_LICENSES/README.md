# Third-party licences shipped with the OpenInfra Provider Agent

The Provider Agent (`provider-agent/`) links two GPL-licensed crates through
`agent-chain` (ADR-044 §1's embedded light client):

| Crate           | Version (exact) | Licence                                        |
| --------------- | --------------- | ---------------------------------------------- |
| `smoldot`       | 0.19.4          | GPL-3.0-or-later WITH Classpath-exception-2.0  |
| `smoldot-light` | 0.17.2          | GPL-3.0-or-later WITH Classpath-exception-2.0  |

The repository owner accepted this licence for the Agent's dependency graph in
the ADR-044 Status-section licence amendment (2026-12-08, « Yes, accept
GPL+CE »): both crates stay **unmodified crates.io dependencies**, exactly
pinned, and every distributed Agent binary or image ships the licence text and
source information alongside (GPL-3.0 §6). See the root `NOTICE` for the
versions, the Corresponding Source pointers, and the obligations this
directory discharges. The CI's `cargo tree` assertion (issue #276 item 2)
fails loudly if either crate leaves the exact version, the crates.io
registry, or gains a `[patch]`/git source.

## Files and provenance

- `GPL-3.0.txt` — the GNU General Public License Version 3, the verbatim
  canonical text from the GNU project:
  <https://www.gnu.org/licenses/gpl-3.0.txt> (retrieved 2026-12-09).
- `Classpath-exception-2.0.txt` — the "Classpath" exception to the GPL,
  verbatim from the license file the smoldot project itself ships (the
  upstream copyright holders' wording of the exception named by the SPDX
  identifier `GPL-3.0-or-later WITH Classpath-exception-2.0`):
  <https://github.com/paritytech/smoldot-archive/blob/main/LICENSE>
  (retrieved 2026-12-09; the crates.io metadata of both crates names
  `https://github.com/smol-dot/smoldot` as their repository, which redirects
  there). The crates.io package itself does not carry a licence file, so the
  upstream repository's `LICENSE` is the authoritative source for the
  exception's exact wording.

The exact versions and their crates.io checksums (the Corresponding Source
pointers required by GPL-3.0 §6) are in the root `NOTICE`.
