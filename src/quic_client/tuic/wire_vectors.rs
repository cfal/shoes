use super::*;
use crate::wire_vectors::DATAGRAMS;
#[test]
fn datagrams() {
    for (name, wire, _) in DATAGRAMS {
        let target = NetLocation::from_str(name, None).unwrap();
        let encoded = encode(258, 772, &target, b"abc", 1200).unwrap();
        assert_eq!(encoded.len(), 1);
        assert_eq!(&encoded[0][..], wire);
        let msg = decode(wire).unwrap();
        assert_eq!(
            (msg.session, msg.packet, msg.count, msg.index),
            (258, 772, 1, 0)
        );
        assert_eq!(msg.location, Some(target));
        assert_eq!(msg.payload, b"abc");
        for end in 0..wire.len() {
            assert!(decode(&wire[..end]).is_err());
        }
        // sing-quic requires an exact datagram length. Shoes server reads only the declared prefix.
        let mut extra = wire.to_vec();
        extra.push(42);
        assert!(decode(&extra).is_err());
        let mut invalid = wire.to_vec();
        invalid[9] = 4;
        assert!(decode(&invalid).is_err());
        invalid[9] = 3;
        invalid[10] = 9;
        assert!(decode(&invalid).is_err());
    }
    let mut invalid = DATAGRAMS[0].1.to_vec();
    invalid[12] = 255;
    assert!(decode(&invalid).is_err());
    invalid[12] = b'e';
    invalid[7] = 1;
    // sing-quic bypasses reassembly for single packets. The Shoes server checks the index eagerly.
    assert_eq!(decode(&invalid).unwrap().index, 1);
    let mut missing = vec![5, 2, 1, 2, 3, 4, 2, 1, 0, 1, 255, 42];
    assert_eq!(decode(&missing).unwrap().location, None);
    // sing-quic decodes the absent address even on the first fragment.
    missing[7] = 0;
    assert!(decode(&missing).is_err());
}
#[test]
fn addresses() {
    for (target, wire) in crate::wire_vectors::addresses([1, 0, 2]) {
        let mut out = BytesMut::new();
        // sing reads zero-length strings. Only the Shoes server accepts them.
        if wire.len() == 4 {
            assert!(encode_address(&mut out, &target).is_err());
            assert!(decode_address(&mut wire.as_slice()).is_err());
            continue;
        }
        encode_address(&mut out, &target).unwrap();
        assert_eq!(&out[..], wire);
        assert_eq!(decode_address(&mut wire.as_slice()).unwrap(), Some(target));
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
        assert_eq!(part.index as usize, i);
        assert_eq!(part.count as usize, packets.len());
        assert_eq!(part.location.as_ref(), (i == 0).then_some(&target));
        received.extend_from_slice(part.payload);
    }
    assert_eq!(received, payload);
    // sing-quic skips reassembly for counts below two and drops invalid indices during reassembly.
    for (count, index) in [(0, 0), (2, 2)] {
        let mut wire = packets[0].clone();
        wire[6] = count;
        wire[7] = index;
        let part = decode(&wire).unwrap();
        assert_eq!((part.count, part.index), (count, index));
    }
}

// sing-quic accepts the empty address marker independently of the fragment index.
#[tokio::test]
async fn address_boundaries() {
    for (target, wire) in crate::wire_vectors::addresses([1, 0, 2]) {
        for end in 0..wire.len() {
            assert!(decode_address(&mut &wire[..end]).is_err());
        }
        let input = [wire.as_slice(), b"*"].concat();
        let mut rest = input.as_slice();
        if wire.len() == 4 {
            continue;
        }
        assert_eq!(decode_address(&mut rest).unwrap(), Some(target));
        assert_eq!(rest, b"*");
    }
    for bad in [&[9, 0, 53][..], &[0, 1, 255, 0, 53]] {
        assert!(decode_address(&mut &bad[..]).is_err());
    }
    assert_eq!(decode_address(&mut &[255u8][..]).unwrap(), None);
}
