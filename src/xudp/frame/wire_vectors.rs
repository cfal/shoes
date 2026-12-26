use super::*;
#[test]
fn vmess_addresses() {
    // XUDP uses the address portion of vmess.AddressSerializer without its leading port.
    for (target, mut wire) in crate::wire_vectors::addresses([1, 2, 3]) {
        wire.truncate(wire.len() - 2);
        let mut out = BytesMut::new();
        encode_address(&mut out, target.address()).unwrap();
        assert_eq!(&out[..], wire);
        for end in 0..wire.len() {
            assert!(decode_address(&mut BytesMut::from(&wire[..end])).is_err());
        }
        out.extend_from_slice(b"*");
        assert_eq!(&decode_address(&mut out).unwrap(), target.address());
        assert_eq!(&out[..], b"*");
    }
    for bad in [&[9][..], &[2, 1, 255]] {
        assert!(decode_address(&mut BytesMut::from(bad)).is_err());
    }
}
