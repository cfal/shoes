use super::{socks_addr::*, uot_common::*};
#[test]
fn packet_addresses() {
    for (tags, parse, write) in [
        (
            [1, 3, 4],
            parse_socks_packet_address
                as fn(&[u8]) -> std::io::Result<Option<(crate::address::NetLocation, usize)>>,
            write_socks_packet_address
                as fn(&mut [u8], &crate::address::NetLocation) -> std::io::Result<usize>,
        ),
        ([0, 2, 1], parse_uot_address, write_uot_address),
    ] {
        for (target, mut wire) in crate::wire_vectors::addresses(tags) {
            let mut out = [0; 260];
            // sing rejects empty destinations on write but reads zero-length strings.
            if wire.len() == 4 {
                assert!(write(&mut out, &target).is_err());
            } else {
                let len = write(&mut out, &target).unwrap();
                assert_eq!(&out[..len], wire);
            }
            for end in 0..wire.len() {
                assert_eq!(parse(&wire[..end]).unwrap(), None);
            }
            let expected = Some((target, wire.len()));
            assert_eq!(parse(&wire).unwrap(), expected);
            wire.push(42);
            assert_eq!(parse(&wire).unwrap(), expected);
        }
        assert!(parse(&[9, 0, 0, 53]).is_err());
        assert!(parse(&[tags[1], 1, 255, 0, 53]).is_err());
    }
}
