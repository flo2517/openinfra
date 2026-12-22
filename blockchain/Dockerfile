# syntax=docker/dockerfile:1
FROM rust:1.97-bookworm@sha256:705e294093973d7c10e83400393dce7b3611f8e03e55a80af7fff6d02ae1affb AS builder

RUN apt-get update \
    && apt-get install -y --no-install-recommends clang libclang-dev llvm-dev cmake pkg-config libssl-dev protobuf-compiler \
    && rm -rf /var/lib/apt/lists/*
RUN rustup target add wasm32v1-none && rustup component add rust-src

# Cargo features for the node build. Empty by default (release and the public
# testnet). The LOCAL dev stack passes `fast-governance` (ADR-049 Amendment 3)
# so a provider can be verified through a governance proposal in about a
# minute; deployments/docker-compose.yml sets it, nothing else does.
ARG NODE_FEATURES=""

WORKDIR /src
COPY . .
# The target dir is a cache mount shared by every build of this image. Cargo
# decides freshness by comparing file mtimes, and a source file whose mtime
# predates an artifact built from another checkout looks already compiled:
# the image then ships that other build's runtime (seen as spec 25 built from
# a 26 source). Touching the workspace sources to "now" before cargo runs
# forces the workspace crates to rebuild; registry dependencies are unaffected.
# The check after the build fails the image if the node still reports a
# runtime version other than the source's.
RUN --mount=type=cache,id=openinfra-cargo-registry,target=/usr/local/cargo/registry \
    --mount=type=cache,id=openinfra-blockchain-target,target=/src/target \
    find /src -path /src/target -prune -o -type f -exec touch {} + \
    && cargo build --locked --release -p openinfra-node ${NODE_FEATURES:+--features "$NODE_FEATURES"} \
    && cp /src/target/release/openinfra-node /tmp/openinfra-node \
    && bash /src/docker/check-runtime-version.sh /tmp/openinfra-node

FROM debian:bookworm-slim@sha256:abd67ffcfa541b485a3dff59865ab629aa048a6c613e639d36e7456b0b229241

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl libssl3 \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --create-home --home-dir /var/lib/openinfra openinfra
COPY --from=builder /tmp/openinfra-node /usr/local/bin/openinfra-node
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
