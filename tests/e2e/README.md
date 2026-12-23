# E2E suites

The suites in `tests/e2e/suites/` run against the full Compose dev stack.
`tests/e2e/run.sh` runs them in order and stops at the first failure. The
suites are documented in each file's header; `tests/e2e/AGENTS.md` holds the
rules every suite follows.

## Where they run

| Where | What | How |
|---|---|---|
| Florian's machine (WSL) | All suites, batched | Local `make dev-up`, then `tests/e2e/run.sh <suites>` |
| CI, every PR | Suite 30 (migrations rollback, Postgres only) | `e2e-migrations` job in `ci.yml` |
| CI, nightly | Suite 90 (K1-K9 kill-Control-Plane) | `nightly-kill-control-plane.yml`; manual only while its schedule is commented out |
| CI, manual | Any chosen subset: 60, 70, 75, 80, 90, 95, 97 | `e2e-suites.yml`, Actions tab, "Run workflow" |

The manual workflow builds the images once (BuildKit cache, shared with the
nightly run through `.github/actions/dev-stack`), checks that the node serves
the runtime `spec_version` the source declares, runs the chosen suites in the
order given on one stack, uploads the reports and compose log tail (7 days),
and tears the stack down. Before upload, only *.log, *.md, *.err, *.out and
*.json files are copied, and `tests/e2e/tools/scan_artifact.sh` scans the
contents for private keys, labelled passwords, tokens and seeds; it prints file
and rule names, never the matched text, and a match refuses the upload. The
suite list is checked against the allowlist before any shell runs. The token has read-only `contents` permission. One run at a time per
branch; a second run waits.

The on-chain scheduling flag (`OPENINFRA_ORCHESTRATOR_ONCHAIN_SCHEDULING_ENABLED`)
is set to `true` in `.env` when suite 60, 70, 86, 90, 91 or 99 is requested, and
`false` otherwise. Suite 90 also gets the Compose Agent in `pull` mode: the chain
can only place a workload on an Agent with an offer, and an Agent in `off` mode
publishes none. Locally, `make dev-up` already starts it in `pull`.

## Disk on the runner

The images build from source (the Substrate node is the largest). The run
prints `df` and `docker system df` before and after, and lists the openinfra
image sizes at the end. The workflow frees nothing beyond its own stack
(`down -v`); it doesn't prune the runner's Docker cache, which the BuildKit
cache depends on.

## What still needs a real machine

Nothing here has been run on a hosted runner yet except the suite 30 job and
the nightly suite 90 run on demand. Until the manual workflow has a green run:

- Suites 60, 70 and 75 have never been run on a hosted runner; their timing
  under a hosted runner's load is unknown, and their waits are real finality
  waits.
- Suites 95 and 97 have not run in CI; check each file's header for its setup.
- The batched E2E queue (several PRs on one stack, with the owner's own dev
  stack stopped and restarted around it) still runs on Florian's WSL.

Checked by hand before the PR: the YAML parses, and the suite-list step gives
the expected result for valid lists and refuses unknown or hostile input. The
workflow has not run on a runner; the first run is from the Actions tab once
the PR is merged to main.
