//! One explicit status for a lease's gateway route. A lease with no gateway in service is an error
//! with its reason, never a healthy deployment (issue #54). Pure: the caller reads the slots, the
//! registry, the container and the relay's lines, and passes them in.

/// What the lease's slots say (after the slot reader and the plan).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeclarationState {
    None,
    Withdrawn,
    Declared { gateway: [u8; 32] },
}

/// The registry read for the declared gateway.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegistryState {
    Found,
    Absent,
    Unreadable,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusInput {
    pub declaration: DeclarationState,
    pub container_running: bool,
    pub registry: RegistryState,
    /// The gateways the relay holds a line for on this lease.
    pub relay_lines: Vec<[u8; 32]>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoGatewayReason {
    NoDeclaration,
    Withdrawn,
    ContainerNotRunning,
    GatewayNotInRegistry,
    RegistryUnreadable,
    LineNotInstalled,
}

impl NoGatewayReason {
    pub fn text(self) -> &'static str {
        match self {
            Self::NoDeclaration => "no gateway: the tenant has not declared an ingress",
            Self::Withdrawn => "no gateway: the tenant withdrew its ingress declaration",
            Self::ContainerNotRunning => "no gateway: the container is not running",
            Self::GatewayNotInRegistry => "no gateway: the declared gateway is not in the registry",
            Self::RegistryUnreadable => {
                "no gateway: the registry could not be read, so the route is unconfirmed"
            }
            Self::LineNotInstalled => {
                "no gateway: the declaration is accepted but the relay has no line yet"
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GatewayStatus {
    Serving { gateway: [u8; 32] },
    NoGateway(NoGatewayReason),
}

pub fn gateway_status(input: &StatusInput) -> GatewayStatus {
    if !input.container_running {
        return GatewayStatus::NoGateway(NoGatewayReason::ContainerNotRunning);
    }
    match input.declaration {
        DeclarationState::None => GatewayStatus::NoGateway(NoGatewayReason::NoDeclaration),
        DeclarationState::Withdrawn => GatewayStatus::NoGateway(NoGatewayReason::Withdrawn),
        DeclarationState::Declared { gateway } => match input.registry {
            RegistryState::Unreadable => {
                GatewayStatus::NoGateway(NoGatewayReason::RegistryUnreadable)
            }
            RegistryState::Absent => {
                GatewayStatus::NoGateway(NoGatewayReason::GatewayNotInRegistry)
            }
            RegistryState::Found if input.relay_lines.contains(&gateway) => {
                GatewayStatus::Serving { gateway }
            }
            RegistryState::Found => GatewayStatus::NoGateway(NoGatewayReason::LineNotInstalled),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GW: [u8; 32] = [7; 32];

    fn input(declaration: DeclarationState) -> StatusInput {
        StatusInput {
            declaration,
            container_running: true,
            registry: RegistryState::Found,
            relay_lines: vec![GW],
        }
    }

    #[test]
    fn a_declared_gateway_with_its_line_serves() {
        assert_eq!(
            gateway_status(&input(DeclarationState::Declared { gateway: GW })),
            GatewayStatus::Serving { gateway: GW }
        );
    }

    #[test]
    fn every_way_without_a_gateway_names_its_reason() {
        let cases = [
            (
                input(DeclarationState::None),
                NoGatewayReason::NoDeclaration,
            ),
            (
                input(DeclarationState::Withdrawn),
                NoGatewayReason::Withdrawn,
            ),
            (
                StatusInput {
                    container_running: false,
                    ..input(DeclarationState::Declared { gateway: GW })
                },
                NoGatewayReason::ContainerNotRunning,
            ),
            (
                StatusInput {
                    registry: RegistryState::Absent,
                    ..input(DeclarationState::Declared { gateway: GW })
                },
                NoGatewayReason::GatewayNotInRegistry,
            ),
            (
                StatusInput {
                    registry: RegistryState::Unreadable,
                    ..input(DeclarationState::Declared { gateway: GW })
                },
                NoGatewayReason::RegistryUnreadable,
            ),
            (
                StatusInput {
                    relay_lines: vec![],
                    ..input(DeclarationState::Declared { gateway: GW })
                },
                NoGatewayReason::LineNotInstalled,
            ),
        ];
        for (case, want) in cases {
            assert_eq!(
                gateway_status(&case),
                GatewayStatus::NoGateway(want),
                "{case:?}"
            );
            assert!(want.text().starts_with("no gateway"), "{}", want.text());
        }
    }

    #[test]
    fn a_missing_container_wins_over_a_healthy_declaration() {
        let s = StatusInput {
            container_running: false,
            ..input(DeclarationState::Declared { gateway: GW })
        };
        assert_eq!(
            gateway_status(&s),
            GatewayStatus::NoGateway(NoGatewayReason::ContainerNotRunning)
        );
    }

    #[test]
    fn an_unreadable_registry_is_never_reported_as_serving() {
        let s = StatusInput {
            registry: RegistryState::Unreadable,
            ..input(DeclarationState::Declared { gateway: GW })
        };
        assert!(matches!(gateway_status(&s), GatewayStatus::NoGateway(_)));
    }
}
