# Extra compose files for CI only (e.g. -f deployments/docker-compose.ci-cache.yml).
COMPOSE_EXTRA ?=
# The Compose Provider Agent's chain mode (ADR-044 Amendment 2): off, verify or
# pull. `pull` is the default: the Agent finds its work on the finalized chain
# and is paid through its own statements. `off` is an explicit rollback
# (`make dev-up AGENT_CHAIN_MODE=off`): that provider is not paid, and it
# publishes no offer and refuses new workloads (ADR-044 Amendment 8).
AGENT_CHAIN_MODE ?= pull
# Resolve the Go toolchain from PATH first: hosted runners (and some dev
# machines) do not install Go under /usr/local/go, which made dev-up's
# bootstrap fail with "go: No such file" (nightly kill test, #338).
GO ?= $(shell command -v go 2>/dev/null || echo /usr/local/go/bin/go)
GOFMT ?= $(shell command -v gofmt 2>/dev/null || echo /usr/local/go/bin/gofmt)
BUF_VERSION ?= v1.72.0
PROTO_TOOL_BIN := $(CURDIR)/protocol/.tools/bin

RUNTIME_REFERENCE_OUT ?= out/runtime-reference
RUNTIME_RECOVERY_OUT ?= out/runtime-recovery

.PHONY: help runtime-reference runtime-recovery fmt lint test test-agent test-control-plane test-blockchain proto proto-tools sdk-sync sdk-dump dev-up dev-down dev-clean e2e e2e-happy-path e2e-multi-provider e2e-chaos e2e-migrations
# One port offset moves every host-published port of the dev stack and the
# suites together (a second stack on the same host: OPENINFRA_PORT_OFFSET=100
# make dev-up). Default 0 exports nothing, so the stack's own defaults in
# docker-compose.yml apply unchanged. An explicit value in the environment or
# .env wins over the offset (?=).
OPENINFRA_PORT_OFFSET ?= 0
ifneq ($(OPENINFRA_PORT_OFFSET),0)
export BLOCKCHAIN_RPC_PORT ?= $(shell echo $$((9944 + $(OPENINFRA_PORT_OFFSET))))
export BLOCKCHAIN_P2P_PORT ?= $(shell echo $$((30333 + $(OPENINFRA_PORT_OFFSET))))
export BLOCKCHAIN_P2P_PORT_2 ?= $(shell echo $$((30335 + $(OPENINFRA_PORT_OFFSET))))
export CONTROL_PLANE_GRPC_PORT ?= $(shell echo $$((50051 + $(OPENINFRA_PORT_OFFSET))))
export CONTROL_PLANE_HTTP_PORT ?= $(shell echo $$((8080 + $(OPENINFRA_PORT_OFFSET))))
export OPENSTACK_HTTP_PORT ?= $(shell echo $$((8087 + $(OPENINFRA_PORT_OFFSET))))
export REDIS_PORT ?= $(shell echo $$((6379 + $(OPENINFRA_PORT_OFFSET))))
export POSTGRES_PORT ?= $(shell echo $$((5432 + $(OPENINFRA_PORT_OFFSET))))
export IPFS_API_PORT ?= $(shell echo $$((5001 + $(OPENINFRA_PORT_OFFSET))))
export IPFS_GATEWAY_PORT ?= $(shell echo $$((8081 + $(OPENINFRA_PORT_OFFSET))))
export TOXIPROXY_ADMIN_PORT ?= $(shell echo $$((8474 + $(OPENINFRA_PORT_OFFSET))))
export TOXIPROXY_POSTGRES_PORT ?= $(shell echo $$((15432 + $(OPENINFRA_PORT_OFFSET))))
export PROVIDER_AGENT_PORT ?= $(shell echo $$((50052 + $(OPENINFRA_PORT_OFFSET))))
export PROVIDER_AGENT_2_PORT ?= $(shell echo $$((50053 + $(OPENINFRA_PORT_OFFSET))))
export PROVIDER_AGENT_3_PORT ?= $(shell echo $$((50054 + $(OPENINFRA_PORT_OFFSET))))
# A second stack needs its own Compose project, so its containers and volumes
# never share names with the default stack (openinfra).
export COMPOSE_PROJECT_NAME ?= openinfra-$(OPENINFRA_PORT_OFFSET)
# Per-offset Agent state directories (deployments/local/agent<suffix>), so an
# offset stack never shares the default stack's Agent identity or config.
export OPENINFRA_AGENT_STATE_SUFFIX ?= -$(OPENINFRA_PORT_OFFSET)
endif


help:
	@echo "fmt lint test test-agent test-control-plane test-blockchain proto sdk-sync sdk-dump dev-up dev-down dev-clean e2e e2e-happy-path e2e-multi-provider e2e-chaos e2e-migrations runtime-reference runtime-recovery"

fmt:
	cd provider-agent && cargo fmt --all -- --check
	cd control-plane && test -f go.mod && test -z "$$($(GOFMT) -l .)"
	cd blockchain && test -f Cargo.toml && cargo fmt --all -- --check

lint: proto-tools
	cd provider-agent && cargo clippy --workspace --all-targets -- -D warnings
	cd control-plane && $(GO) vet ./...
	cd blockchain && cargo clippy --workspace --all-targets -- -D warnings
	cd protocol && .tools/bin/buf lint

test: test-agent test-control-plane test-blockchain

test-agent:
	cd provider-agent && cargo test --workspace

test-control-plane:
	# -count=1 disables the test result cache for this package tree: at
	# least one test here (blockchainbridge's spec_version drift check)
	# reads a file outside the Go module (blockchain/runtime/src/lib.rs)
	# that go test's cache has no visibility into, so a stale PASS can be
	# replayed after that file changes with no Go source touched at all --
	# defeating exactly the drift detector it was written to be. The whole
	# suite runs in a couple of seconds, so disabling caching here has no
	# meaningful cost.
	cd control-plane && $(GO) test -count=1 ./...

test-blockchain:
	cd blockchain && cargo test --workspace

# The runtime wasm a runtime upgrade is authorized by, and its hashes. Needs Docker with BuildKit.
runtime-reference:
	docker build -f deployments/runtime-reference/Dockerfile --target export --output type=local,dest=$(RUNTIME_REFERENCE_OUT) blockchain
	cat $(RUNTIME_REFERENCE_OUT)/openinfra_runtime.hashes

# The emergency runtime of a finality recovery
# (docs/blockchain/finality-recovery.md). The same commit and values give the
# same file. AURA_KEYS also replaces the block authors.
runtime-recovery:
	@test -n "$(SPEC_VERSION)" && test -n "$(GRANDPA_KEYS)" && test -n "$(FINALIZED)" || \
	  { echo "usage: make runtime-recovery SPEC_VERSION=<running+1> GRANDPA_KEYS=<hex,...> FINALIZED=<block> [AURA_KEYS=<hex,...>]"; exit 1; }
	docker build -f deployments/runtime-reference/Dockerfile --target export \
	  --output type=local,dest=$(RUNTIME_RECOVERY_OUT) \
	  --build-arg RUNTIME_FEATURES=finality-recovery \
	  --build-arg SPEC_VERSION="$(SPEC_VERSION)" \
	  --build-arg OPENINFRA_RECOVERY_GRANDPA_KEYS="$(GRANDPA_KEYS)" \
	  --build-arg OPENINFRA_RECOVERY_AURA_KEYS="$(AURA_KEYS)" \
	  --build-arg OPENINFRA_RECOVERY_FINALIZED="$(FINALIZED)" \
	  blockchain
	cat $(RUNTIME_RECOVERY_OUT)/openinfra_runtime.hashes

proto-tools:
	mkdir -p $(PROTO_TOOL_BIN)
	GOBIN=$(PROTO_TOOL_BIN) $(GO) install github.com/bufbuild/buf/cmd/buf@$(BUF_VERSION)

proto: proto-tools
	cd protocol && .tools/bin/buf lint && .tools/bin/buf generate
	cd protocol/generated/go && $(GOFMT) -w . && $(GO) vet ./... && $(GO) test ./...

dev-up:
	test -f .env
	@case "$(AGENT_CHAIN_MODE)" in off|verify|pull) ;; *) echo "dev-up: AGENT_CHAIN_MODE must be off, verify or pull, got $(AGENT_CHAIN_MODE)" >&2; exit 1 ;; esac
	test -x deployments/scripts/generate-dev-certs.sh
	deployments/scripts/generate-dev-certs.sh
	docker compose --env-file .env -f deployments/docker-compose.yml $(COMPOSE_EXTRA) config --quiet
	# Two-phase start (issue #305): the core services are waited on; the
	# Provider Agent(s) start afterwards, WITHOUT --wait. On a fresh stack
	# the Agent's first join can only end in ADR-036 §1's activation bond
	# precondition -- a fresh chain carries no bond and only the Agent's own
	# key places one (ADR-044 Amendment 1) -- so the Agent's healthcheck
	# (its gRPC port, open only once a join succeeded) cannot pass until the
	# funding + chain-source steps below run. Waiting on it here would fail
	# `up --wait` (docker marks the container unhealthy) and deadlock dev-up
	# before the funding step ever runs. The Agent starts anyway: it writes
	# deployments/local/agent/{identity.key,config.yaml} on first start and
	# crash-loops its bounded join retries in the background (harmless); the
	# steps below fund it, give it a chain source, and wait for the stack's
	# promise -- an ACTIVE provider, no manual step (issue #305's test 8).
	@core_services=$$(docker compose --env-file .env -f deployments/docker-compose.yml $(COMPOSE_EXTRA) config --services | grep -v '^provider-agent' | tr '\n' ' '); \
	agent_services=$$(docker compose --env-file .env -f deployments/docker-compose.yml $(COMPOSE_EXTRA) config --services | grep '^provider-agent' | tr '\n' ' ' || true); \
	docker compose --env-file .env -f deployments/docker-compose.yml $(COMPOSE_EXTRA) up -d --build --wait $$core_services; \
	if [ -n "$$agent_services" ]; then \
		docker compose --env-file .env -f deployments/docker-compose.yml $(COMPOSE_EXTRA) up -d --build $$agent_services; \
	fi
	# A join reads the Provider Agent's own chain in every chain mode, so the chain spec is
	# exported now, before any Agent config is written. The Agent's first start exits without the
	# spec (its entrypoint writes config.yaml only with one), so it is restarted here: from now on
	# its config carries the chain section, with chain_mode off until the switch below moves it.
	deployments/scripts/export-dev-agent-chain-spec.sh || { \
		echo "dev-up: could not export the Provider Agent's chain spec (see above): a join cannot read its chain without it. Rerun make dev-up once the cause is addressed." >&2; \
		exit 1; \
	}
	agents=$$(docker compose --env-file .env -f deployments/docker-compose.yml $(COMPOSE_EXTRA) config --services | grep '^provider-agent' | tr '\n' ' ' || true); \
	docker compose --env-file .env -f deployments/docker-compose.yml $(COMPOSE_EXTRA) restart $$agents || exit 1
	test -x deployments/scripts/bootstrap-network-validators.sh
	# Runs after the core services are up and healthy, so a failure here is
	# not "nothing came up" -- postgres/redis/blockchain-node/control-plane
	# are healthy and usable (the Provider Agent(s) start unwaited on
	# purpose, see above). It means a Network Validator didn't finish
	# registering in time, which only matters for round-closing/quorum, not
	# for the rest of the stack. Said explicitly on failure (found in
	# review: a bare `make: *** Error 1` here reads as total failure,
	# prompting an unnecessary `make dev-clean`) --
	# bootstrap-network-validators.sh is itself idempotent
	# (is_registered short-circuits already-registered validators), so
	# `make dev-up` again retries only what's left.
	GO=$(GO) deployments/scripts/bootstrap-network-validators.sh || { \
		echo "dev-up: the core stack is up and healthy -- this failure is only in Network Validator bootstrap (see the errors above)." >&2; \
		echo "dev-up: rerun \`make dev-up\` to retry just the unregistered validator(s); no need to \`make dev-clean\` first." >&2; \
		exit 1; \
	}
	# Dev funding (issue #305, ADR-044 Amendment 1 rule 5's dev funding
	# path, wired in after the validator bootstrap per the owner's
	# directive): fund the compose Provider Agent's chain account --
	# obtained with `agent-cli account` run INSIDE the Agent's own
	# container, so the address is byte-identical to the identity key the
	# container bonds with (the exec retries cover the Agent's crash-loop
	# restart gaps until the steps below settle it) -- and the dev
	# tenant's wallet (--tenant: the seed is generated once under
	# deployments/local/tenant/, funded ahead of ADR-046 fees +
	# SchedulingDeposit, #230/#298). The script's chain-spec guard
	# (openinfra-dev / openinfra-local only) applies unchanged. Idempotent:
	# a rerun costs the genesis account one more transfer per account
	# (negligible against its 1,000,000-unit balance).
	@agent_account=""; \
	for _ in 1 2 3 4 5 6 7 8 9 10; do \
		agent_account=$$(docker compose --env-file .env -f deployments/docker-compose.yml $(COMPOSE_EXTRA) exec -T provider-agent /usr/local/bin/openinfra-agent account 2>/dev/null | tr -d '[:space:]'); \
		if [ -n "$$agent_account" ]; then break; fi; \
		sleep 3; \
	done; \
	if [ -z "$$agent_account" ]; then \
		echo "dev-up: could not read the compose Provider Agent's chain account with 'agent-cli account' (run inside its container) -- is the provider-agent service running?" >&2; \
		echo "dev-up: the core stack is up and healthy -- this failure is only in dev account funding (see the errors above)." >&2; \
		exit 1; \
	fi; \
	GO=$(GO) FEE_FLOAT=$${FEE_FLOAT:-1000} deployments/scripts/fund-dev-providers.sh "$$agent_account:compose-provider-agent" --tenant || { \
		echo "dev-up: the core stack is up and healthy -- this failure is only in dev account funding (see the errors above)." >&2; \
		echo "dev-up: rerun \`make dev-up\` to retry funding; no need to \`make dev-clean\` first." >&2; \
		exit 1; \
	}
	# On-chain scheduling flag (issue #281, owner decision 2026-12-10):
	# enable OnChainSchedulingEnabled AFTER the dev validators are registered --
	# the flip is a governance act (ADR-049 §8): the three dev validators
	# propose set_on_chain_scheduling(true), vote it, wait out the node image's
	# `fast-governance` timelock and execute it. The tool is idempotent (the
	# flag already ON in finalized storage => nothing submitted), waits for
	# finalization and reports the READ-BACK value. It refuses any chain that is
	# not a dev spec; this stack's chain is openinfra-dev. A failure here does
	# NOT mean the stack is down: rerun `make dev-up` to retry just the flag.
	@echo "dev-up: enabling the on-chain scheduling flag (issue #281, idempotent)..." && \
	cd control-plane && \
	SUBSTRATE_RPC_URL="$${SUBSTRATE_RPC_URL:-http://127.0.0.1:$${BLOCKCHAIN_RPC_PORT:-9944}}" \
	$(GO) run ./cmd/controlplane-admin set-on-chain-scheduling --enable \
		--validator-key "$(CURDIR)/deployments/local/validators/validator-key.pem" \
		--validator-key "$(CURDIR)/deployments/local/validators/validator-2-key.pem" \
		--validator-key "$(CURDIR)/deployments/local/validators/validator-3-key.pem" || { \
		echo "dev-up: the core stack is up and healthy -- this failure is only in the on-chain scheduling flag (issue #281)." >&2; \
		echo "dev-up: rerun \`make dev-up\` to retry the flag; no need to \`make dev-clean\` first." >&2; \
		exit 1; \
	}
	# The compose Provider Agent's bond + activation wait (issue #305's test 8
	# -- a fresh `make dev-up` reaches an ACTIVE provider with no manual step):
	# the Agent's own bond step inside the container is currently blocked by an
	# upstream bug -- the light-client source passes the account as hex to
	# `system_accountNextIndex`, but smoldot 0.19's JSON-RPC accepts ONLY SS58
	# (smoldot's json_rpc AccountId deserializer), so every light-client nonce
	# read fails ("Invalid method parameter(s)") and the Agent's bond step
	# stays DEGRADED (named, bounded retries). Until that is fixed upstream,
	# dev-up places the bond the way the Agent's own degraded message and the
	# README prescribe: `agent-cli bond` -- the Agent's ONE-SHOT bond (ADR-044
	# Amendment 1 rule 3) -- run here with the compose Agent's OWN identity
	# (deployments/local/agent/identity.key: self-service holds -- the Agent's
	# key places the bond, the funds are the Agent's, no Control Plane code
	# path touches collateral, rule 5), over the operator_node source on the
	# host's loopback (the node's published port; the service container cannot
	# reach it -- the operator_node fence accepts only literal loopback --
	# hence a one-shot container of the Agent's OWN image on the host network,
	# the README's documented Provider Join development convention). The
	# registration comes first (ADR-049 stage D, issue #337): the Control Plane
	# no longer registers a provider on its behalf, so `agent-cli register`
	# submits the Agent's own register_provider before the bond (bond_stake
	# requires Providers[self]). ADR-049 Amendment 3 (issue #337): the Control
	# Plane verifies and activates NOTHING (EnsureActive is read-only, it signs
	# no Sudo call), so after the bond `controlplane-admin verify-provider` plays
	# the three dev validators (deployments/local/validators/, all three
	# registered Active by bootstrap-network-validators.sh even though one
	# daemon runs): propose set_status(Verified), vote to two thirds, wait out
	# the node image's `fast-governance` timelock on the finalized head,
	# execute, and read the status back from finalized storage. Then the
	# Agent's OWN `activate` one-shot (same container, same operator_node
	# source -- the compose Agent has no chain source to self-activate with)
	# makes the provider Active; the Control Plane only observes it. The bond
	# rides the mortal submitter (#298) under the runtime's CheckMortalEra and
	# pays its ADR-046 fee from the funded float. Idempotent: a re-run finds
	# AlreadyBonded and places nothing. The Control Plane's Reconciler (#303)
	# completes activation from the outbox row the Agent's earlier CompleteJoin
	# committed; a restart (only when the Agent is not already healthy) makes
	# its next join land on Active -- persisting the provider id and opening
	# its gRPC port (the healthcheck) -- and the bounded wait proves the
	# promise: the Agent healthy AND a provider ACTIVE in Postgres (the
	# authoritative store -- NODE_STATUS_ACTIVE = 2).
	@identity_file="$(CURDIR)/deployments/local/agent$${OPENINFRA_AGENT_STATE_SUFFIX:-}/identity.key"; \
	i=0; \
	while [ ! -s "$$identity_file" ] && [ $$i -lt 30 ]; do sleep 2; i=$$((i + 1)); done; \
	if [ ! -s "$$identity_file" ]; then \
		echo "dev-up: $$identity_file was never written -- the provider-agent entrypoint did not run (is the service up?)." >&2; \
		exit 1; \
	fi; \
	bond_work="$$(mktemp -d)"; \
	trap 'rm -rf "$$bond_work"' EXIT; \
	printf 'agent:\n  id: null\n  protocol_version: "1"\n  agent_version: "0.1.0"\nsecurity:\n  key_path: /work/identity.key\ncontrol_plane:\n  endpoint: https://control-plane:50051\nexecutor:\n  state_path: /work/state\n  max_workloads: 8\n  max_cpu_cores: 8.0\n  max_memory_mb: 16384\n  pids_limit: 128\n  max_egress_mbps: 10000\nchain:\n  source: operator_node\n  operator_node_endpoint: %s\n' \
		"$${SUBSTRATE_RPC_URL:-http://127.0.0.1:$${BLOCKCHAIN_RPC_PORT:-9944}}" \
		>"$$bond_work/config.yaml"; \
	agent_image=$$(docker inspect --format '{{.Image}}' "$$(docker compose --env-file .env -f deployments/docker-compose.yml $(COMPOSE_EXTRA) ps -q provider-agent)"); \
	run_agent_step() { \
		step="$$1"; \
		echo "dev-up: placing the compose Provider Agent's own $$step (one-shot container of the Agent's own image: agent-cli $$step, the Agent's identity, operator_node on the host loopback)..."; \
		step_output=$$(docker run --rm --network host --user "$$(id -u):$$(id -g)" \
			-v "$$bond_work:/work" \
			-v "$$identity_file:/work/identity.key:ro" \
			-v "$(CURDIR)/deployments/local/agent$${OPENINFRA_AGENT_STATE_SUFFIX:-}/.openinfra-state:/work/state" \
			-w /work \
			--entrypoint /usr/local/bin/openinfra-agent \
			"$$agent_image" $$step 2>&1); \
		step_rc=$$?; \
		printf '%s\n' "$$step_output"; \
		if [ "$$step_rc" -ne 0 ]; then \
			echo "dev-up: the one-shot $$step failed (see the output above)." >&2; \
			echo "dev-up: the core stack is up and healthy -- this failure is only in the compose Provider Agent's activation." >&2; \
			echo "dev-up: rerun \`make dev-up\` once the cause is addressed; no need to \`make dev-clean\` first." >&2; \
			exit 1; \
		fi; \
	}; \
	( run_agent_step register ) || { echo "dev-up: the register step failed once; the Agent's own join may have placed it, so it is checked again after 20 s." >&2; sleep 20; run_agent_step register; }; \
	( run_agent_step bond ) || { echo "dev-up: the bond step failed once; the Agent's own join may have placed it, so it is checked again after 20 s." >&2; sleep 20; run_agent_step bond; }; \
	agent_account=$$(docker compose --env-file .env -f deployments/docker-compose.yml $(COMPOSE_EXTRA) exec -T provider-agent /usr/local/bin/openinfra-agent account 2>/dev/null | tr -d '[:space:]'); \
	if [ -z "$$agent_account" ]; then \
		echo "dev-up: could not read the compose Provider Agent's chain account ('agent-cli account', run inside its container)." >&2; \
		exit 1; \
	fi; \
	echo "dev-up: verifying the compose Provider Agent's provider through a validator governance proposal (ADR-049 Amendment 3, idempotent)..."; \
	( cd control-plane && \
		SUBSTRATE_RPC_URL="$${SUBSTRATE_RPC_URL:-http://127.0.0.1:$${BLOCKCHAIN_RPC_PORT:-9944}}" \
		$(GO) run ./cmd/controlplane-admin verify-provider "$$agent_account" \
			--validator-key "$(CURDIR)/deployments/local/validators/validator-key.pem" \
			--validator-key "$(CURDIR)/deployments/local/validators/validator-2-key.pem" \
			--validator-key "$(CURDIR)/deployments/local/validators/validator-3-key.pem" \
	) || { \
		echo "dev-up: the core stack is up and healthy -- this failure is only in the governance verification of the compose Provider Agent (ADR-049 Amendment 3)." >&2; \
		echo "dev-up: it needs >= 3 Active dev validators (bootstrap-network-validators.sh) and a node image built with the fast-governance feature (blockchain-node's NODE_FEATURES build arg)." >&2; \
		echo "dev-up: rerun \`make dev-up\` once the cause is addressed; no need to \`make dev-clean\` first." >&2; \
		exit 1; \
	}; \
	( run_agent_step activate ) || { echo "dev-up: the activate step failed once; the Agent may have activated itself, so it is checked again after 20 s." >&2; sleep 20; run_agent_step activate; }; \
	chain_mode_changed=0; \
	if [ "$(AGENT_CHAIN_MODE)" != "off" ]; then \
		echo "dev-up: stopping provider-agent while its config changes..."; \
		docker compose --env-file .env -f deployments/docker-compose.yml $(COMPOSE_EXTRA) stop provider-agent || exit 1; \
		echo "dev-up: moving the compose Provider Agent to chain_mode $(AGENT_CHAIN_MODE) (ADR-044 Amendment 2; its bond and activation are already on chain)..."; \
		deployments/scripts/enable-agent-chain-verify.sh --mode $(AGENT_CHAIN_MODE) || { \
			echo "dev-up: the core stack is up and healthy -- this failure is only in the Agent's chain mode switch." >&2; \
			echo "dev-up: rerun make dev-up AGENT_CHAIN_MODE=$(AGENT_CHAIN_MODE) once the cause is addressed." >&2; \
			exit 1; \
		}; \
		chain_mode_changed=1; \
	fi; \
	container_id=$$(docker compose --env-file .env -f deployments/docker-compose.yml $(COMPOSE_EXTRA) ps -q provider-agent); \
	health=$$(docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "$$container_id" 2>/dev/null || true); \
	if [ "$$health" != "healthy" ] || [ "$$chain_mode_changed" = "1" ]; then \
		echo "dev-up: restarting provider-agent so its join completes against the placed bond (and its chain mode applies)..."; \
		docker compose --env-file .env -f deployments/docker-compose.yml $(COMPOSE_EXTRA) restart provider-agent || { \
			echo "dev-up: could not restart provider-agent (see above)." >&2; \
			exit 1; \
		}; \
	fi; \
	echo "dev-up: waiting for the compose Provider Agent to reach an ACTIVE provider (bounded, 300s)..."; \
	i=0; \
	active=0; \
	while [ $$i -lt 60 ]; do \
		container_id=$$(docker compose --env-file .env -f deployments/docker-compose.yml $(COMPOSE_EXTRA) ps -q provider-agent); \
		health=$$(docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "$$container_id" 2>/dev/null || true); \
		active_count=$$(docker compose --env-file .env -f deployments/docker-compose.yml $(COMPOSE_EXTRA) exec -T postgres sh -c 'psql -U "$$POSTGRES_USER" -d "$$POSTGRES_DB" -tAc "SELECT count(*) FROM providers WHERE status=2"' 2>/dev/null || true); \
		if [ "$$health" = "healthy" ] && [ "$$active_count" -ge 1 ] 2>/dev/null; then active=1; break; fi; \
		sleep 5; \
		i=$$((i + 1)); \
	done; \
	if [ "$$active" -ne 1 ]; then \
		echo "dev-up: the compose Provider Agent did not reach an ACTIVE provider within 300s." >&2; \
		echo "dev-up: the core stack is up and healthy -- check \`docker compose logs provider-agent\` (the join's bond step names every degraded state)." >&2; \
		echo "dev-up: rerun \`make dev-up\` once the cause is addressed; no need to \`make dev-clean\` first." >&2; \
		exit 1; \
	fi; \
	if [ "$(AGENT_CHAIN_MODE)" != "off" ] && ! grep -q '^  chain_mode: $(AGENT_CHAIN_MODE)$$' "$(CURDIR)/deployments/local/agent$${OPENINFRA_AGENT_STATE_SUFFIX:-}/config.yaml"; then \
		echo "dev-up: the compose Provider Agent is ACTIVE, but its config does not read chain_mode $(AGENT_CHAIN_MODE) (deployments/local/agent/config.yaml)." >&2; \
		exit 1; \
	fi; \
	echo "dev-up: the compose Provider Agent is ACTIVE -- a fresh stack reached it with no manual step (issue #305's test 8)"

dev-down:
	docker compose --env-file .env -f deployments/docker-compose.yml $(COMPOSE_EXTRA) down

dev-clean:
	docker compose --env-file .env -f deployments/docker-compose.yml $(COMPOSE_EXTRA) down --volumes --remove-orphans
	# issue #316 (the stale-agent-id wall): the Agent state directories
	# (deployments/local/agent{,-2,-3}/) are bind mounts -- `down
	# --volumes` removes the named volumes (Postgres, Redis, chain data)
	# but never a host directory, so the config.yaml the Agent's
	# entrypoint generated on the previous stack's FIRST start -- carrying
	# that stack's provider id -- survived every dev-clean. The
	# entrypoint only runs `join` while the id is null, so the next fresh
	# stack's Agent skipped join, heartbeat-looped "provider not found"
	# against the fresh Control Plane, and dev-up's bond step failed
	# ("this account is not a registered provider on chain" --
	# registration only ever happens through CompleteJoin, which never
	# ran). Reset the generated config(s) here so the next dev-up joins
	# fresh: the IDENTITY is durable (identity.key is kept -- the same
	# key re-registers the same chain account, ADR-044 §1.2), the
	# REGISTRATION is per-stack. The script's --self-test proves the
	# contract in both directions (stale config removed; identity.key and
	# the rest of the state directory never touched).
	deployments/scripts/reset-generated-agent-config.sh
	# The next dev-up makes a new funder. Its account is in the genesis state,
	# so the new chain has a genesis hash of its own: with the old one, signed
	# messages and the Agent's records of the old chain would still fit it.
	@if [ "$(OPENINFRA_PORT_OFFSET)" = "0" ]; then \
		rm -f deployments/local/certs/funder-key.pem deployments/local/certs/funder-public.hex; \
	else \
		echo "dev-clean: offset $(OPENINFRA_PORT_OFFSET): the funder key is shared with the default stack and is kept."; \
	fi

e2e:
	test -x tests/e2e/run.sh
	tests/e2e/run.sh

# Individual suites (tests/e2e/AGENTS.md documents each), for faster local
# iteration than the full `e2e` matrix.
e2e-happy-path:
	tests/e2e/run.sh 00-happy-path

e2e-multi-provider:
	tests/e2e/run.sh 10-multi-provider-concurrency

e2e-chaos:
	tests/e2e/run.sh 20-chaos-injection

e2e-migrations:
	tests/e2e/run.sh 30-migrations-rollback

# SDK sync (ADR-062 §5): sdk-sync regenerates every copy of the runtime version and the call
# manifests from sdk/metadata/runtime-metadata.hex. sdk-dump refreshes that dump from the runtime
# build first, so run it only after a runtime change.
sdk-sync:
	sdk/tools/sync-runtime.sh

sdk-dump:
	cd blockchain && OPENINFRA_METADATA_OUT="$(CURDIR)/sdk/metadata/runtime-metadata.hex" cargo test -p openinfra-runtime dump_runtime_metadata
