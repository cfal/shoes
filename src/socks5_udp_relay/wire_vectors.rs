use super::*;
#[test]
fn udp_packets() {
    for (target, address) in crate::wire_vectors::addresses([1, 3, 4]) {
        let expected = [&[0, 0, 0][..], &address, b"abc"].concat();
        let mut out = Vec::new();
        encode_socks5_udp_packet(&target, b"abc", &mut out);
        assert_eq!(out, expected);
        for end in 0..expected.len() - 3 {
            assert!(parse_socks5_udp_packet(&expected[..end]).is_err());
        }
        assert_eq!(
            parse_socks5_udp_packet(&expected).unwrap(),
            (target, &b"abc"[..])
        );
        for offset in [0, 1, 2, 3] {
            let mut bad = expected.clone();
            bad[offset] = 9;
            assert!(parse_socks5_udp_packet(&bad).is_err());
        }
    }
    assert!(parse_socks5_udp_packet(&[0, 0, 0, 3, 1, 255, 0, 53, 1, 2]).is_err());
}
