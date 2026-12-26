use super::*;
use crate::wire_vectors::DATAGRAMS;
#[test]
fn datagrams() {
    for (name, wire, _) in DATAGRAMS {
        let target = NetLocation::from_str(name, None).unwrap();
        let encoded = encode(258, 772, &target, b"abc", 1200).unwrap();
        assert_eq!(encoded.len(), 1);
        assert_eq!(&encoded[0][..], wire);
    }
}

#[test]
fn split_boundary() {
    let target = NetLocation::from_str("192.0.2.53:853", None).unwrap();
    let (payload, expected) = crate::wire_vectors::fragments(true, false);
    let actual = encode(258, 772, &target, &payload, 1200).unwrap();
    assert_eq!(actual.len(), expected.len());
    for (part, wire) in actual.iter().zip(expected) {
        assert_eq!(&part[..], wire);
    }
    let (payload, packets) = crate::wire_vectors::fragments(true, true);
    let mut received = Vec::new();
    for (i, wire) in packets.iter().enumerate() {
        let part = decode(wire).unwrap();
        assert_eq!((part.session, part.packet), (258, 772));
        assert_eq!(part.index as usize, i);
        assert_eq!(part.count as usize, packets.len());
        assert_eq!(part.location.as_ref(), (i == 0).then_some(&target));
        received.extend_from_slice(part.payload);
    }
    assert_eq!(received, payload);
}

// sing-quic accepts the empty address marker independently of the fragment index.
#[test]
fn address_boundaries() {
    for (target, wire) in crate::wire_vectors::addresses([1, 0, 2]) {
        for end in 0..wire.len() {
            assert!(wire::decode_address(&mut &wire[..end], wire::Side::Client).is_err());
        }
        let input = [wire.as_slice(), b"*"].concat();
        let mut rest = input.as_slice();
        let mut out = BytesMut::new();
        if wire.len() == 4 {
            assert!(encode_address(&mut out, &target).is_err());
            assert!(wire::decode_address(&mut wire.as_slice(), wire::Side::Client).is_err());
            continue;
        }
        encode_address(&mut out, &target).unwrap();
        assert_eq!(&out[..], wire);
        assert_eq!(
            wire::decode_address(&mut rest, wire::Side::Client).unwrap(),
            Some(target)
        );
        assert_eq!(rest, b"*");
    }
    for bad in [&[9, 0, 53][..], &[0, 1, 255, 0, 53]] {
        assert!(wire::decode_address(&mut &bad[..], wire::Side::Client).is_err());
    }
    assert_eq!(
        wire::decode_address(&mut &[255u8][..], wire::Side::Client).unwrap(),
        None
    );
}
