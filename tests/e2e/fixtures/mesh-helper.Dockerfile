# openinfra-mesh-helper for suite 99. Build context: the repository root.
FROM rust:1.97-bookworm@sha256:705e294093973d7c10e83400393dce7b3611f8e03e55a80af7fff6d02ae1affb AS builder
WORKDIR /src
COPY provider-agent/ ./provider-agent/
WORKDIR /src/provider-agent
RUN cargo build --locked --release --package agent-mesh

FROM debian:bookworm-slim@sha256:362e64223cc0da95422b3b13c045186fc0a81250e765d31c025fbddf257f6143
RUN apt-get update \
    && apt-get install -y --no-install-recommends iproute2 wireguard-tools util-linux iptables nftables tcpdump \
    && rm -rf /var/lib/apt/lists/*
COPY --from=builder /src/provider-agent/target/release/openinfra-mesh-helper /usr/local/bin/
ENTRYPOINT ["/usr/local/bin/openinfra-mesh-helper"]
