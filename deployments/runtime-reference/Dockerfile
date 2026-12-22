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
FROM rust:1.97-bookworm@sha256:705e294093973d7c10e83400393dce7b3611f8e03e55a80af7fff6d02ae1affb AS build

RUN apt-get update \
    && apt-get install -y --no-install-recommends clang libclang-dev llvm-dev cmake pkg-config libssl-dev protobuf-compiler \
    && rm -rf /var/lib/apt/lists/*
RUN rustup target add wasm32v1-none && rustup component add rust-src

# The context is blockchain/.
WORKDIR /src
COPY . .
# The on-chain code hash is BLAKE2b-256 (`b2sum -l 256`), not SHA-256.
RUN cargo build --locked --release -p openinfra-runtime \
    && mkdir /out \
    && cp target/release/wbuild/openinfra-runtime/openinfra_runtime.compact.compressed.wasm /out/ \
    && cd /out \
    && { printf 'blake2b-256 0x%s\n' "$(b2sum -l 256 openinfra_runtime.compact.compressed.wasm | cut -d' ' -f1)"; \
         printf 'sha256      %s\n' "$(sha256sum openinfra_runtime.compact.compressed.wasm | cut -d' ' -f1)"; } > openinfra_runtime.hashes

FROM scratch AS export
COPY --from=build /out/ /
