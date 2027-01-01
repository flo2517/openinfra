# syntax=docker/dockerfile:1
FROM rust:1.101-bookworm@sha256:2c873f08f668851095c2df73442a1a3097ba696d5a3ad46b05b52b69cf6b2e19 AS builder

RUN apt-get update \
    && apt-get install -y --no-install-recommends clang libclang-dev llvm-dev cmake pkg-config libssl-dev protobuf-compiler \
    && rm -rf /var/lib/apt/lists/*
RUN rustup target add wasm32v1-none && rustup component add rust-src

# Cargo features for the node build. Empty by default (release and the public
# testnet). The LOCAL dev stack passes `fast-governance` (ADR-049 Amendment 3)
# so a provider can be verified through a governance proposal in about a
# minute; deployments/docker-compose.yml sets it, nothing else does.
ARG NODE_FEATURES=""

# The build has three stages, so that a change to the workspace's Rust sources
# does not recompile the dependencies (about 40 minutes cold on a CI runner):
#   skeleton  manifests, lock, build scripts and empty stub sources. It changes
#             only when a manifest, the lock or a build script changes.
#   deps      cargo builds every dependency of openinfra-node against the stubs.
#             There is no cache mount here: the result is a plain layer, which
#             the workflow's BuildKit cache keeps and restores.
#   final     the real sources replace the stubs; cargo builds the workspace
#             crates and the wasm runtime, then the binary is copied out and
#             the target directory is deleted inside the same RUN, so no
#             build output is left in a layer.
#
# Neither stage sets SKIP_WASM_BUILD. Crates whose build script runs the wasm
# builder (the runtime, and some test runtimes in the dependency graph) would
# see a different environment in the two stages and be rebuilt, with their
# dependents. The runtime's own build script is left out of the skeleton instead.
FROM builder AS skeleton
COPY . /full
RUN bash /full/docker/make-deps-skeleton.sh /full /skeleton

FROM builder AS deps
ARG NODE_FEATURES=""
COPY --from=skeleton /skeleton /src
WORKDIR /src
RUN cargo build --locked --release -p openinfra-node ${NODE_FEATURES:+--features "$NODE_FEATURES"}

FROM deps AS final
ARG NODE_FEATURES=""
# The commit the image is built from, as the full or short hash. Without it the node reports
# 00000000000 in its version, because a build context without .git has no hash to read. With it
# the build script uses this value (substrate-build-script-utils reads SUBSTRATE_CLI_GIT_COMMIT_HASH),
# and the check below refuses an image whose binary does not show it.
ARG SUBSTRATE_CLI_GIT_COMMIT_HASH
RUN cd /src && xargs -r -a .deps-stubs rm -f && rm -f .deps-stubs
COPY . /src
# Touching the workspace sources to "now" before cargo runs forces the
# workspace crates to rebuild. Cargo decides freshness by mtime, and the
# dependency layer already holds artifacts from another checkout's build. The
# check after the build fails the image if the node still reports a runtime
# version other than the source's.
RUN find /src -path /src/target -prune -o -type f -exec touch {} + \
    && cargo build --locked --release -p openinfra-node ${NODE_FEATURES:+--features "$NODE_FEATURES"} \
    && cp /src/target/release/openinfra-node /tmp/openinfra-node \
    && bash /src/docker/check-runtime-version.sh /tmp/openinfra-node \
    && bash -c 'if [ -n "$SUBSTRATE_CLI_GIT_COMMIT_HASH" ]; then /tmp/openinfra-node --version | grep -qF -- "-${SUBSTRATE_CLI_GIT_COMMIT_HASH:0:11}" || { echo "the binary does not show the commit $SUBSTRATE_CLI_GIT_COMMIT_HASH" >&2; exit 1; }; fi' \
    && rm -rf /src/target

FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl libssl3 \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --create-home --home-dir /var/lib/openinfra openinfra
COPY --from=final /tmp/openinfra-node /usr/local/bin/openinfra-node
COPY docker/authority-entrypoint.sh /usr/local/bin/openinfra-authority-entrypoint
RUN chmod 0755 /usr/local/bin/openinfra-authority-entrypoint

USER 10001:10001
EXPOSE 9944 30333
# docker/authority-entrypoint.sh inserts this authority's Aura/GRANDPA
# keys (via OPENINFRA_DEV_AUTHORITY_SEED) before exec'ing openinfra-node
# with whatever CLI args docker-compose/CMD supplies -- without this, an
# authority's keystore stays empty and it can never author a block or
# vote in GRANDPA, no matter what CLI flags (--alice, etc.) are passed to
# openinfra-node directly. This was previously dead code: the script was
# copied into the image but never made the entrypoint.
ENTRYPOINT ["/usr/local/bin/openinfra-authority-entrypoint"]
