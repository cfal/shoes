use super::PacketAddress;
use crate::address::{Address, NetLocation};

#[test]
fn packet_addresses() {
    for (tags, format, foreign_tags) in [
        ([1, 3, 4], PacketAddress::SOCKS, [0, 2]),
        ([0, 2, 1], PacketAddress::UOT, [3, 4]),
    ] {
        for (target, mut wire) in crate::wire_vectors::addresses(tags) {
            let mut out = [0; 260];
            // sing rejects empty destinations on write but reads zero-length strings.
            if wire.len() == 4 {
                assert!(format.write(&mut out, &target).is_err());
            } else {
                let len = format.write(&mut out, &target).unwrap();
                assert_eq!(&out[..len], wire);
                assert!(format.write(&mut out[..len - 1], &target).is_err());
            }
            for end in 0..wire.len() {
                assert_eq!(format.parse(&wire[..end]).unwrap(), None);
            }
            let expected = Some((target, wire.len()));
            assert_eq!(format.parse(&wire).unwrap(), expected);
            wire.push(42);
            assert_eq!(format.parse(&wire).unwrap(), expected);
        }
        let too_long = NetLocation::new(Address::Hostname("x".repeat(256)), 53);
        assert!(format.write(&mut [0; 300], &too_long).is_err());
        for tag in foreign_tags.into_iter().chain([9]) {
            assert!(format.parse(&[tag, 1, 2, 3, 4, 5, 6, 7]).is_err());
        }
        assert!(format.parse(&[tags[1], 1, 255, 0, 53]).is_err());
    }
}
