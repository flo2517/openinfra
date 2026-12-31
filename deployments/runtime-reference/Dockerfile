# syntax=docker/dockerfile:1
# The reference build of the runtime wasm: the blob whose hash a runtime upgrade
# is authorized by (ADR-049 §7).
#
# The blob depends on the directory it is built in: the same sources and lock give
# different hashes from two checkouts. So the hash that counts comes from here,
# where the source path, CARGO_HOME, the toolchain image and the lock are fixed
# and no target directory is carried over from an earlier build.
#
# From the repository root:
#   make runtime-reference
#   make runtime-recovery SPEC_VERSION=... GRANDPA_KEYS=... FINALIZED=... [AURA_KEYS=...]
# The second builds the emergency runtime of a finality recovery
# (docs/blockchain/finality-recovery.md): the same file for the same commit and
# the same values, which is what lets each voter check what it approves.
FROM rust:1.100-bookworm@sha256:ee8a3230f0354f37138a93947f3e75893448215e160623e125340aa2da114b1d AS build

RUN apt-get update \
    && apt-get install -y --no-install-recommends clang libclang-dev llvm-dev cmake pkg-config libssl-dev protobuf-compiler \
    && rm -rf /var/lib/apt/lists/*
RUN rustup target add wasm32v1-none && rustup component add rust-src

# The context is blockchain/.
WORKDIR /src
COPY . .
# Unset for the ordinary runtime: an ARG without a value is not in the build's
# environment.
ARG RUNTIME_FEATURES
# The fast-* features shorten the chain's clocks for test stacks. A reference
# runtime is what an upgrade is made from, so it never carries one.
RUN case "${RUNTIME_FEATURES:-}" in *fast-*) echo "RUNTIME_FEATURES=$RUNTIME_FEATURES: fast-* features are for test stacks only" >&2; exit 1 ;; esac
# The argument is not the whole of it: a manifest can enable a feature too.
RUN ./tools/check-no-test-clocks.sh -p openinfra-runtime ${RUNTIME_FEATURES:+--features "$RUNTIME_FEATURES"}
ARG SPEC_VERSION
ARG OPENINFRA_RECOVERY_GRANDPA_KEYS
ARG OPENINFRA_RECOVERY_AURA_KEYS
ARG OPENINFRA_RECOVERY_FINALIZED
# The emergency runtime needs a higher spec_version than the running one. No
# commit holds it: it is one of the values the build is given.
RUN set -eu; \
    if [ "${RUNTIME_FEATURES:-}" = finality-recovery ] && [ -z "${SPEC_VERSION:-}" ]; then \
        echo "the finality recovery build needs SPEC_VERSION" >&2; exit 1; \
    fi; \
    if [ -n "${SPEC_VERSION:-}" ]; then \
        line='^( +spec_version: )[0-9]+,'; \
        [ "$(grep -cE "$line" runtime/src/lib.rs)" = 1 ]; \
        current="$(sed -nE 's/^ +spec_version: ([0-9]+),.*/\1/p' runtime/src/lib.rs)"; \
        [ "$SPEC_VERSION" -gt "$current" ] || { echo "SPEC_VERSION=$SPEC_VERSION is not higher than the commit's $current" >&2; exit 1; }; \
        sed -i -E "s/$line/\\1${SPEC_VERSION},/" runtime/src/lib.rs; \
        grep -qE "^ +spec_version: ${SPEC_VERSION}," runtime/src/lib.rs; \
    fi
# The on-chain code hash is BLAKE2b-256 (`b2sum -l 256`), not SHA-256.
RUN cargo build --locked --release -p openinfra-runtime ${RUNTIME_FEATURES:+--features "$RUNTIME_FEATURES"} \
    && mkdir /out \
    && cp target/release/wbuild/openinfra-runtime/openinfra_runtime.compact.compressed.wasm /out/ \
    && cd /out \
    && { printf 'spec_version %s\n' "$(sed -nE 's/^ +spec_version: ([0-9]+),.*/\1/p' /src/runtime/src/lib.rs)"; \
         printf 'blake2b-256 0x%s\n' "$(b2sum -l 256 openinfra_runtime.compact.compressed.wasm | cut -d' ' -f1)"; \
         printf 'sha256      %s\n' "$(sha256sum openinfra_runtime.compact.compressed.wasm | cut -d' ' -f1)"; } > openinfra_runtime.hashes

FROM scratch AS export
COPY --from=build /out/ /
