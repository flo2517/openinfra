//! ADR-048 §3 (issue #242 step 4): the chain node listens, advertises and
//! dials on TCP and WebSocket with Noise only.
//!
//! # What the backends actually enable at runtime
//!
//! Issue #242 step 4 requires checking what each backend enables before
//! restricting anything. Findings for the pinned dependency set
//! (polkadot-sdk 2606.0.0, sc-network 0.58.0, sc-cli 0.61.0, litep2p 0.14.3,
//! multiaddr 0.18.2):
//!
//! - The default backend is **litep2p**: sc-cli's `NetworkParams::network_backend`
//!   defaults to `NetworkBackendType::Litep2p`; `--network-backend libp2p`
//!   selects the other one (both matched in `command.rs`).
//! - sc-network wires the litep2p transport from `.with_tcp()` and
//!   `.with_websocket()` only (`src/litep2p/mod.rs`, `configure_transport`),
//!   and depends on litep2p with the `rsa` and `websocket` features only.
//!   litep2p's `quic` (quinn) and `webrtc` (str0m) features stay off, so
//!   neither transport is compiled into the node at all.
//! - The libp2p backend wires `DNS(TCP)` plus `WebSocket`/`WSS` and
//!   authenticates with Noise only (`src/transport.rs`, `build_transport`).
//!   sc-network's libp2p dependency enables `dns`, `identify`, `kad`,
//!   `macros`, `mdns`, `noise`, `ping`, `request-response`, `tcp`, `tokio`,
//!   `websocket` and `yamux` -- no `quic`, no `webrtc`, no `tls`. For this
//!   node, `cargo tree -i libp2p-quic` and `cargo tree -i libp2p-tls` are
//!   empty: those crates sit in `Cargo.lock` only as unactivated optional
//!   dependencies.
//!
//! Neither backend compiles a QUIC or WebRTC transport, so there is no
//! transport feature to disable -- the policy already holds at the transport
//! layer. What remains is the address layer. Without enforcement here, a
//! `/quic-v1` or `/webrtc-direct` address in `--listen-addr`, `--public-addr`,
//! `--bootnodes`, `--reserved-nodes`, `--ipfs-bootnodes` or a chain spec's
//! `bootNodes` finds no transport under litep2p (listen addresses are logged
//! and dropped at startup; bootnode dials simply fail), and would become
//! dialable the moment a backend re-enables those transports.
//! [`validate_network_config`] refuses such addresses at startup, before any
//! network I/O, on either backend.

use polkadot_sdk::sc_network::{config::NetworkConfiguration, multiaddr::Multiaddr};

/// Protocol components that carry a QUIC or WebRTC transport. ADR-048 §1
/// prohibits their authentication layer (ECDSA P-256 certificates), and §3
/// refuses every address that names one. The list includes the deprecated
/// aliases and the legacy `quic` name, so no spelling of a refused transport
/// gets through.
const FORBIDDEN_PROTOCOLS: [&str; 6] = [
    "quic",
    "quic-v1",
    "webrtc",
    "webrtc-direct",
    "p2p-webrtc-direct",
    "p2p-webrtc-star",
];

/// Refuses `address` when any of its protocol components is a QUIC or WebRTC
/// transport (ADR-048 §3). `role` names the address's purpose in the error
/// message (e.g. `listen`, `boot-node`).
///
/// Detection works on the canonical multiaddr string -- one `/name` segment
/// per protocol component -- deliberately: sc-network-types' libp2p-to-Substrate
/// `Protocol` conversion has no arm for `webrtc-direct`/`webrtc` and rewrites
/// them to `dccp` (logging an error, but still converting), so matching on the
/// typed protocol iterator would miss them. The canonical form
/// percent-encodes the `ws`/`wss` path component, so a path can neither pose
/// as nor hide a protocol segment. (A ws path that is itself exactly
/// `quic-v1`-like, without slashes, would be refused as well; that is the
/// fail-closed direction.)
pub fn check_address(role: &str, address: &Multiaddr) -> Result<(), String> {
    let rendered = address.to_string();
    if let Some(protocol) = rendered
        .split('/')
        .skip(1)
        .find(|segment| FORBIDDEN_PROTOCOLS.contains(segment))
    {
        return Err(format!(
            "{role} address {rendered} uses the forbidden `{protocol}` protocol: ADR-048 §3 allows TCP and WebSocket with Noise only"
        ));
    }
    Ok(())
}

/// Refuses QUIC/WebRTC multiaddrs in every place the node listens, advertises
/// or dials (ADR-048 §3, issue #242 step 4): listen addresses, public
/// addresses, boot nodes (from `--bootnodes` and from the chain spec's
/// `bootNodes`, which sc-cli merges into the same list), reserved nodes and
/// IPFS boot nodes. Called at startup before the network service is built, so
/// a forbidden address fails the node immediately with a message naming it,
/// instead of being silently dropped by the transport layer.
pub fn validate_network_config(network: &NetworkConfiguration) -> Result<(), String> {
    let mut refused: Vec<String> = Vec::new();

    for address in &network.listen_addresses {
        if let Err(error) = check_address("listen", address) {
            refused.push(error);
        }
    }
    for address in &network.public_addresses {
        if let Err(error) = check_address("public", address) {
            refused.push(error);
        }
    }
    for node in &network.boot_nodes {
        if let Err(error) = check_address("boot-node", &node.concat()) {
            refused.push(error);
        }
    }
    for node in &network.default_peers_set.reserved_nodes {
        if let Err(error) = check_address("reserved-node", &node.concat()) {
            refused.push(error);
        }
    }
    for node in &network.ipfs_bootnodes {
        if let Err(error) = check_address("ipfs-boot-node", &node.concat()) {
            refused.push(error);
        }
    }

    if refused.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "network configuration violates ADR-048 §3 (TCP and WebSocket with Noise only); refusing {} address(s):\n{}",
            refused.len(),
            refused
                .iter()
                .map(|error| format!("  - {error}"))
                .collect::<Vec<_>>()
                .join("\n"),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::{check_address, validate_network_config, FORBIDDEN_PROTOCOLS};
    use polkadot_sdk::sc_network::{
        config::{MultiaddrWithPeerId, NetworkConfiguration},
        multiaddr::Multiaddr,
    };

    /// A real peer id, taken from the repo's own devnet bootnodes
    /// (`deployments/local/blockchain-testnet/docker-compose.yml`).
    const DEVNET_PEER: &str = "12D3KooWEyoppNCUx8Yx66oV9fJnriXwCcXwDDUA2kj6vnc6iDEp";

    #[test]
    fn refuses_quic_and_webrtc_addresses() {
        let refused = [
            // QUIC listen/dial addresses, current name.
            "/ip4/127.0.0.1/udp/4001/quic-v1",
            &format!("/ip4/127.0.0.1/udp/4001/quic-v1/p2p/{DEVNET_PEER}"),
            "/ip6/::1/udp/4001/quic-v1",
            "/dns4/example.com/udp/4001/quic-v1",
            // QUIC, legacy name.
            "/ip4/127.0.0.1/udp/4001/quic",
            // WebRTC(-direct), current and deprecated spellings.
            "/ip4/127.0.0.1/udp/4001/webrtc-direct",
            &format!("/ip4/127.0.0.1/udp/4001/webrtc-direct/p2p/{DEVNET_PEER}"),
            "/ip4/127.0.0.1/udp/4001/webrtc",
            "/ip4/127.0.0.1/udp/4001/p2p-webrtc-direct",
            "/ip4/127.0.0.1/udp/4001/p2p-webrtc-star",
        ];
        for address in refused {
            let parsed: Multiaddr = address.parse().expect("test address must parse");
            let error =
                check_address("test", &parsed).expect_err("QUIC/WebRTC addresses must be refused");
            assert!(
                error.contains(address),
                "error must name the refused address, got: {error}"
            );
        }
    }

    #[test]
    fn accepts_tcp_and_websocket_addresses() {
        let accepted = [
            // The default listen addresses sc-cli builds for validators/dev.
            "/ip4/0.0.0.0/tcp/30333",
            "/ip6/::/tcp/30333",
            // ...and for full nodes (WebSocket on top of TCP).
            "/ip4/0.0.0.0/tcp/30333/ws",
            "/ip4/0.0.0.0/tcp/30333/wss",
            "/dns4/example.com/tcp/443/wss",
            // Boot-node and reserved-node forms: transport plus peer id.
            &format!("/ip4/127.0.0.1/tcp/30333/p2p/{DEVNET_PEER}"),
            // The devnet's own bootnode address.
            &format!("/dns4/alice/tcp/30333/p2p/{DEVNET_PEER}"),
        ];
        for address in accepted {
            let parsed: Multiaddr = address.parse().expect("test address must parse");
            check_address("test", &parsed)
                .unwrap_or_else(|error| panic!("{address} must be accepted: {error}"));
        }
    }

    #[test]
    fn every_forbidden_spelling_is_listed() {
        // Guard against a spelling drifting out of both the list and the tests.
        for protocol in FORBIDDEN_PROTOCOLS {
            let address = format!("/ip4/127.0.0.1/udp/4001/{protocol}");
            let parsed: Multiaddr = address.parse().expect("test address must parse");
            assert!(
                check_address("test", &parsed).is_err(),
                "{protocol} must be refused"
            );
        }
    }

    #[test]
    fn startup_refuses_a_quic_bootnode_and_accepts_the_devnet_one() {
        // The wiring `command.rs` uses at startup: the NetworkConfiguration
        // sc-cli builds from the CLI flags and the chain spec.
        let mut network = NetworkConfiguration::new_local();

        network.listen_addresses = vec!["/ip4/0.0.0.0/tcp/30333".parse().expect("valid multiaddr")];
        network.public_addresses = vec!["/dns4/node.example/tcp/30333/ws"
            .parse()
            .expect("valid multiaddr")];
        network.boot_nodes = vec![format!("/dns4/alice/tcp/30333/p2p/{DEVNET_PEER}")
            .parse::<MultiaddrWithPeerId>()
            .expect("valid bootnode")];
        validate_network_config(&network).expect("a TCP/WebSocket configuration must pass");

        // A QUIC bootnode (the issue's "node refuses a quic address" case).
        network.boot_nodes = vec![format!("/ip4/10.0.0.2/udp/4001/quic-v1/p2p/{DEVNET_PEER}")
            .parse::<MultiaddrWithPeerId>()
            .expect("valid bootnode")];
        let error = validate_network_config(&network).expect_err("a QUIC bootnode must be refused");
        assert!(
            error.contains("boot-node"),
            "error must name the role: {error}"
        );
        assert!(
            error.contains("/ip4/10.0.0.2/udp/4001/quic-v1"),
            "error must name the refused address: {error}"
        );

        // A WebRTC-direct reserved node is refused the same way.
        network.boot_nodes = Vec::new();
        network.default_peers_set.reserved_nodes =
            vec![
                format!("/ip4/10.0.0.3/udp/4001/webrtc-direct/p2p/{DEVNET_PEER}")
                    .parse::<MultiaddrWithPeerId>()
                    .expect("valid reserved node"),
            ];
        let error =
            validate_network_config(&network).expect_err("a WebRTC reserved node must be refused");
        assert!(
            error.contains("reserved-node"),
            "error must name the role: {error}"
        );

        // So is a QUIC listen address, reported together with the others.
        network.default_peers_set.reserved_nodes = Vec::new();
        network.listen_addresses = vec!["/ip4/0.0.0.0/udp/4001/quic-v1"
            .parse()
            .expect("valid multiaddr")];
        network.public_addresses = vec!["/dns4/node.example/udp/4001/webrtc-direct"
            .parse()
            .expect("valid multiaddr")];
        let error = validate_network_config(&network)
            .expect_err("QUIC listen and WebRTC public must be refused");
        assert!(
            error.contains("listen"),
            "error must name the role: {error}"
        );
        assert!(
            error.contains("public"),
            "error must name the role: {error}"
        );
        assert!(
            error.contains("2 address(s)"),
            "error must report every refused address: {error}"
        );
    }
}
