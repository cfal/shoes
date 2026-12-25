//! Destination names that select a protocol mode instead of an outbound target.

use crate::address::{Address, NetLocation};
use crate::h2mux::{MUX_DESTINATION_HOST, MUX_DESTINATION_PORT};
use crate::uot::{UOT_V1_MAGIC_ADDRESS, UOT_V2_MAGIC_ADDRESS};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SpecialDestination {
    H2Mux,
    UotV1,
    UotV2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SpecialDestinationProtocol {
    AnyTls,
    Naive,
    Shadowsocks,
    Snell,
    Socks,
    Trojan,
    Vless,
    VlessNativeVision,
    Vmess,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SpecialDestinationAction {
    Forward,
    H2Mux,
    RejectH2Mux,
    UotV1,
    UotV2,
}

#[derive(Clone, Copy)]
enum H2MuxRule {
    Forward,
    Session,
    Reject,
}

#[derive(Clone, Copy)]
struct SpecialDestinationRule {
    protocol: SpecialDestinationProtocol,
    h2mux: H2MuxRule,
    uot_v1: bool,
    uot_v2: bool,
}

const SPECIAL_DESTINATION_RULES: [SpecialDestinationRule; 9] = [
    SpecialDestinationRule {
        protocol: SpecialDestinationProtocol::AnyTls,
        h2mux: H2MuxRule::Forward,
        uot_v1: true,
        uot_v2: true,
    },
    SpecialDestinationRule {
        protocol: SpecialDestinationProtocol::Naive,
        h2mux: H2MuxRule::Forward,
        uot_v1: true,
        uot_v2: true,
    },
    SpecialDestinationRule {
        protocol: SpecialDestinationProtocol::Shadowsocks,
        h2mux: H2MuxRule::Session,
        uot_v1: true,
        uot_v2: true,
    },
    SpecialDestinationRule {
        protocol: SpecialDestinationProtocol::Snell,
        h2mux: H2MuxRule::Session,
        uot_v1: false,
        uot_v2: false,
    },
    SpecialDestinationRule {
        protocol: SpecialDestinationProtocol::Socks,
        h2mux: H2MuxRule::Forward,
        uot_v1: true,
        uot_v2: true,
    },
    SpecialDestinationRule {
        protocol: SpecialDestinationProtocol::Trojan,
        h2mux: H2MuxRule::Session,
        uot_v1: false,
        uot_v2: false,
    },
    SpecialDestinationRule {
        protocol: SpecialDestinationProtocol::Vless,
        h2mux: H2MuxRule::Session,
        uot_v1: false,
        uot_v2: false,
    },
    SpecialDestinationRule {
        protocol: SpecialDestinationProtocol::VlessNativeVision,
        h2mux: H2MuxRule::Reject,
        uot_v1: false,
        uot_v2: false,
    },
    SpecialDestinationRule {
        protocol: SpecialDestinationProtocol::Vmess,
        h2mux: H2MuxRule::Session,
        uot_v1: false,
        uot_v2: false,
    },
];

/// Returns the protocol mode that `location` names, or `None` for an outbound target.
/// The mux name counts only on port 444, as in sing-mux. The UDP-over-TCP names count on
/// every port, as in sing-box's UoT router.
fn special_destination(location: &NetLocation) -> Option<SpecialDestination> {
    let Address::Hostname(host) = location.address() else {
        return None;
    };
    match host.as_str() {
        MUX_DESTINATION_HOST if location.port() == MUX_DESTINATION_PORT => {
            Some(SpecialDestination::H2Mux)
        }
        UOT_V1_MAGIC_ADDRESS => Some(SpecialDestination::UotV1),
        UOT_V2_MAGIC_ADDRESS => Some(SpecialDestination::UotV2),
        _ => None,
    }
}

pub(crate) fn special_destination_action(
    protocol: SpecialDestinationProtocol,
    location: &NetLocation,
) -> SpecialDestinationAction {
    let rule = &SPECIAL_DESTINATION_RULES[protocol as usize];
    debug_assert_eq!(rule.protocol, protocol);
    match special_destination(location) {
        Some(SpecialDestination::H2Mux) => match rule.h2mux {
            H2MuxRule::Forward => SpecialDestinationAction::Forward,
            H2MuxRule::Session => SpecialDestinationAction::H2Mux,
            H2MuxRule::Reject => SpecialDestinationAction::RejectH2Mux,
        },
        Some(SpecialDestination::UotV1) if rule.uot_v1 => SpecialDestinationAction::UotV1,
        Some(SpecialDestination::UotV2) if rule.uot_v2 => SpecialDestinationAction::UotV2,
        _ => SpecialDestinationAction::Forward,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hostname(host: &str, port: u16) -> NetLocation {
        NetLocation::new(Address::Hostname(host.to_owned()), port)
    }

    #[test]
    fn recognizes_only_the_special_names_and_mux_port() {
        for (location, expected) in [
            (
                hostname(MUX_DESTINATION_HOST, MUX_DESTINATION_PORT),
                Some(SpecialDestination::H2Mux),
            ),
            (hostname(MUX_DESTINATION_HOST, 443), None),
            (
                hostname(UOT_V1_MAGIC_ADDRESS, 0),
                Some(SpecialDestination::UotV1),
            ),
            (
                hostname(UOT_V1_MAGIC_ADDRESS, 65535),
                Some(SpecialDestination::UotV1),
            ),
            (
                hostname(UOT_V2_MAGIC_ADDRESS, 443),
                Some(SpecialDestination::UotV2),
            ),
            (hostname("example.com", 443), None),
            (NetLocation::from_str("192.0.2.1:443", None).unwrap(), None),
        ] {
            assert_eq!(special_destination(&location), expected, "{location:?}");
        }
    }

    #[test]
    fn applies_the_protocol_rules() {
        use SpecialDestinationAction::{Forward, H2Mux, RejectH2Mux, UotV1, UotV2};
        use SpecialDestinationProtocol::*;

        let cases = [
            (AnyTls, Forward, UotV1, UotV2),
            (Naive, Forward, UotV1, UotV2),
            (Shadowsocks, H2Mux, UotV1, UotV2),
            (Snell, H2Mux, Forward, Forward),
            (Socks, Forward, UotV1, UotV2),
            (Trojan, H2Mux, Forward, Forward),
            (Vless, H2Mux, Forward, Forward),
            (VlessNativeVision, RejectH2Mux, Forward, Forward),
            (Vmess, H2Mux, Forward, Forward),
        ];
        let mux = hostname(MUX_DESTINATION_HOST, MUX_DESTINATION_PORT);
        let uot_v1 = hostname(UOT_V1_MAGIC_ADDRESS, 0);
        let uot_v2 = hostname(UOT_V2_MAGIC_ADDRESS, 0);
        let ordinary = hostname("example.com", 443);
        for (protocol, expected_mux, expected_v1, expected_v2) in cases {
            assert_eq!(
                special_destination_action(protocol, &mux),
                expected_mux,
                "{protocol:?} H2MUX"
            );
            assert_eq!(
                special_destination_action(protocol, &uot_v1),
                expected_v1,
                "{protocol:?} UoT V1"
            );
            assert_eq!(
                special_destination_action(protocol, &uot_v2),
                expected_v2,
                "{protocol:?} UoT V2"
            );
            assert_eq!(
                special_destination_action(protocol, &ordinary),
                Forward,
                "{protocol:?} ordinary destination"
            );
        }
    }
}
