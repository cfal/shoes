//! Destination names that select a protocol mode instead of an outbound target.

use crate::address::{Address, NetLocation};
use crate::h2mux::{MUX_DESTINATION_HOST, MUX_DESTINATION_PORT};
use crate::uot::{UOT_V1_MAGIC_ADDRESS, UOT_V2_MAGIC_ADDRESS};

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

/// Returns how `protocol` handles `location`.
/// The mux name counts only on port 444, as in sing-mux. The UDP-over-TCP names count on
/// every port, as in sing-box's UoT router.
pub(crate) fn special_destination_action(
    protocol: SpecialDestinationProtocol,
    location: &NetLocation,
) -> SpecialDestinationAction {
    use SpecialDestinationAction::{Forward, H2Mux, RejectH2Mux, UotV1, UotV2};
    use SpecialDestinationProtocol::*;

    let Address::Hostname(host) = location.address() else {
        return Forward;
    };
    let uot = match host.as_str() {
        MUX_DESTINATION_HOST if location.port() == MUX_DESTINATION_PORT => {
            return match protocol {
                AnyTls | Naive | Socks => Forward,
                Shadowsocks | Snell | Trojan | Vless | Vmess => H2Mux,
                VlessNativeVision => RejectH2Mux,
            };
        }
        UOT_V1_MAGIC_ADDRESS => UotV1,
        UOT_V2_MAGIC_ADDRESS => UotV2,
        _ => return Forward,
    };
    match protocol {
        AnyTls | Naive | Shadowsocks | Socks => uot,
        // Snell, VLESS and VMess carry UDP in their own command, and Trojan has no UDP-over-TCP.
        Snell | Trojan | Vless | VlessNativeVision | Vmess => Forward,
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
        use SpecialDestinationAction::{Forward, H2Mux, UotV1, UotV2};
        for (location, expected) in [
            (hostname(MUX_DESTINATION_HOST, MUX_DESTINATION_PORT), H2Mux),
            (hostname(MUX_DESTINATION_HOST, 443), Forward),
            (hostname(UOT_V1_MAGIC_ADDRESS, 0), UotV1),
            (hostname(UOT_V1_MAGIC_ADDRESS, 65535), UotV1),
            (hostname(UOT_V2_MAGIC_ADDRESS, 443), UotV2),
            (hostname("example.com", 443), Forward),
            (
                NetLocation::from_str("192.0.2.1:443", None).unwrap(),
                Forward,
            ),
        ] {
            let action =
                special_destination_action(SpecialDestinationProtocol::Shadowsocks, &location);
            assert_eq!(action, expected, "{location:?}");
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
