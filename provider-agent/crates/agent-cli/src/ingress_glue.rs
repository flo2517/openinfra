//! The Agent's ingress switch (ADR-069 Amendment 5, section 3a). Off unless
//! `OPENINFRA_AGENT_INGRESS_PORT_RANGE` is set (for example "20000-20999"). With it set, the other
//! ingress settings are required: the Agent's public IP literal, the relay's socket and the uid
//! that owns it. Partial settings are refused at start-up, never guessed.

use std::path::{Path, PathBuf};

use agent_chain::published_ports::PortRange;

pub const PORT_RANGE_ENV: &str = "OPENINFRA_AGENT_INGRESS_PORT_RANGE";
pub const PUBLIC_IP_ENV: &str = "OPENINFRA_AGENT_INGRESS_PUBLIC_IP";
pub const RELAY_SOCKET_ENV: &str = "OPENINFRA_AGENT_INGRESS_RELAY_SOCKET";
pub const RELAY_UID_ENV: &str = "OPENINFRA_AGENT_INGRESS_RELAY_UID";

/// The ingress settings once the switch is on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IngressConfig {
    pub range: PortRange,
    pub public_ip: String,
    pub relay_socket: PathBuf,
    pub relay_uid: u32,
    /// The slot floors, kept in the state folder.
    pub floors_path: PathBuf,
    /// The published port choices, kept in the state folder.
    pub ports_path: PathBuf,
}

/// Reads the switch from `get` (the environment in production). None when the range is unset.
pub fn from_env(
    get: impl Fn(&str) -> Option<String>,
    state_dir: &Path,
) -> Result<Option<IngressConfig>, String> {
    let Some(range) = get(PORT_RANGE_ENV) else {
        return Ok(None);
    };
    let range = PortRange::parse(range.trim()).map_err(|e| format!("{PORT_RANGE_ENV}: {e}"))?;
    let public_ip = get(PUBLIC_IP_ENV)
        .ok_or_else(|| format!("{PORT_RANGE_ENV} is set, so {PUBLIC_IP_ENV} is required"))?;
    let public_ip = public_ip.trim().to_string();
    if public_ip.parse::<std::net::IpAddr>().is_err() {
        return Err(format!("{PUBLIC_IP_ENV} must be a literal IP address"));
    }
    let relay_socket = get(RELAY_SOCKET_ENV)
        .ok_or_else(|| format!("{PORT_RANGE_ENV} is set, so {RELAY_SOCKET_ENV} is required"))?;
    let relay_uid = get(RELAY_UID_ENV)
        .ok_or_else(|| format!("{PORT_RANGE_ENV} is set, so {RELAY_UID_ENV} is required"))?
        .trim()
        .parse::<u32>()
        .map_err(|_| format!("{RELAY_UID_ENV} must be a number"))?;
    Ok(Some(IngressConfig {
        range,
        public_ip,
        relay_socket: PathBuf::from(relay_socket.trim()),
        relay_uid,
        floors_path: state_dir.join("ingress-floors.json"),
        ports_path: state_dir.join("ingress-ports.json"),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        move |k: &str| map.get(k).cloned()
    }

    #[test]
    fn the_switch_is_off_when_the_range_is_unset() {
        let got = from_env(env(&[(PUBLIC_IP_ENV, "203.0.113.7")]), Path::new("/state")).unwrap();
        assert_eq!(got, None, "no range means nothing is turned on");
    }

    #[test]
    fn a_full_setting_gives_the_paths_under_the_state_folder() {
        let got = from_env(
            env(&[
                (PORT_RANGE_ENV, "20000-20999"),
                (PUBLIC_IP_ENV, "203.0.113.7"),
                (RELAY_SOCKET_ENV, "/run/relay.sock"),
                (RELAY_UID_ENV, "990"),
            ]),
            Path::new("/state"),
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            got.range,
            PortRange {
                low: 20000,
                high: 20999
            }
        );
        assert_eq!(got.relay_uid, 990);
        assert_eq!(got.floors_path, Path::new("/state/ingress-floors.json"));
        assert_eq!(got.ports_path, Path::new("/state/ingress-ports.json"));
    }

    #[test]
    fn a_partial_setting_is_refused_not_guessed() {
        let state = Path::new("/state");
        assert!(from_env(env(&[(PORT_RANGE_ENV, "20000-20999")]), state).is_err());
        assert!(from_env(
            env(&[
                (PORT_RANGE_ENV, "20000-20999"),
                (PUBLIC_IP_ENV, "not-an-ip"),
                (RELAY_SOCKET_ENV, "/run/relay.sock"),
                (RELAY_UID_ENV, "990"),
            ]),
            state,
        )
        .is_err());
        assert!(from_env(
            env(&[
                (PORT_RANGE_ENV, "20000-20999"),
                (PUBLIC_IP_ENV, "203.0.113.7"),
                (RELAY_SOCKET_ENV, "/run/relay.sock"),
                (RELAY_UID_ENV, "root"),
            ]),
            state,
        )
        .is_err());
    }
}
