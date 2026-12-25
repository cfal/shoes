use super::*;
use crate::wire_vectors::DATAGRAMS;
#[test]
fn datagrams() {
    for (name, _, wire) in DATAGRAMS {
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
        let header = wire.len() - 3;
        for end in 0..header {
            assert!(decode(&wire[..end]).is_err());
        }
        for end in header..wire.len() {
            assert_eq!(decode(&wire[..end]).unwrap().payload, &wire[header..end]);
        }
        let mut extra = wire.to_vec();
        extra.push(42);
        assert_eq!(decode(&extra).unwrap().payload, b"abc*");
        for (offset, value) in [(8, 0), (8, 63), (9, 255)] {
            let mut invalid = wire.to_vec();
            invalid[offset] = value;
            assert!(decode(&invalid).is_err());
        }
        // sing-quic bypasses defragmentation when count is one, regardless of the index.
        let mut single = wire.to_vec();
        single[6] = 1;
        assert_eq!(decode(&single).unwrap().index, 0);
    }
}

#[test]
fn authority_boundaries() {
    // sing-quic reads the destination as a length-prefixed string before parsing the host.
    let empty = b"\0\0\x01\x02\x03\x04\0\x01\x03:53abc";
    assert_eq!(decode(empty).unwrap().location.unwrap().to_string(), ":53");
    let name = "n".repeat(255);
    let target = NetLocation::from_str(&format!("{name}:53"), None).unwrap();
    let mut long = b"\0\0\x01\x02\x03\x04\0\x01\x41\x02".to_vec();
    long.extend(name.as_bytes());
    long.extend(b":53abc");
    assert_eq!(
        &encode(258, 772, &target, b"abc", 1200).unwrap()[0][..],
        long
    );
    assert_eq!(decode(&long).unwrap().location, Some(target));
}

#[test]
fn split_boundary() {
    let target = NetLocation::from_str("192.0.2.53:853", None).unwrap();
    let (payload, expected) = crate::wire_vectors::fragments(false, false);
    let actual = encode(258, 772, &target, &payload, 1200).unwrap();
    assert_eq!(actual.len(), expected.len());
    for (part, wire) in actual.iter().zip(expected) {
        assert_eq!(&part[..], wire);
    }
    let (payload, packets) = crate::wire_vectors::fragments(false, false);
    let mut received = Vec::new();
    for (i, wire) in packets.iter().enumerate() {
        let part = decode(wire).unwrap();
        assert_eq!(part.index as usize, i);
        assert_eq!(part.count as usize, packets.len());
        assert_eq!(part.location.as_ref(), Some(&target));
        received.extend_from_slice(part.payload);
    }
    assert_eq!(received, payload);
    // sing-quic skips reassembly for counts below two and drops invalid indices during reassembly.
    for (count, index) in [(0, 0), (2, 2)] {
        let mut wire = packets[0].clone();
        wire[7] = count;
        wire[6] = index;
        let part = decode(&wire).unwrap();
        assert_eq!((part.count, part.index), (count, index));
    }
}

// sing-quic internal/protocol.WriteTCPRequest uses QUIC varints for the frame and strings.
#[tokio::test]
async fn tcp_headers() {
    let target = NetLocation::from_str("example.com:853", None).unwrap();
    let wire = request(&target).unwrap();
    assert_eq!(&wire[..18], b"\x44\x01\x0fexample.com:853");
    let size = u16::from_be_bytes([wire[18], wire[19]]);
    assert!((0x4040..=0x4200).contains(&size));
    assert_eq!(wire.len(), 20 + usize::from(size - 0x4000));
    for len in [2048, 2049] {
        let target = NetLocation::new(Address::Hostname("n".repeat(len - 3)), 53);
        assert_eq!(request(&target).is_ok(), len == 2048);
    }
    let reply = b"\0\x02ok\x03pad*";
    for end in 0..reply.len() - 1 {
        assert!(response(&mut &reply[..end]).await.is_err());
    }
    let mut rest = &reply[..];
    response(&mut rest).await.unwrap();
    assert_eq!(rest, b"*");
    assert!(response(&mut &b"\x01\x02no\0"[..]).await.is_err());
    for (message, pad) in [(2048u16, 4096u16), (2049, 0), (64, 4097)] {
        let mut wire = vec![0];
        wire.extend((0x4000 | message).to_be_bytes());
        wire.resize(3 + message as usize, 97);
        wire.extend((0x4000 | pad).to_be_bytes());
        wire.resize(wire.len() + pad as usize, 98);
        assert_eq!(
            response(&mut wire.as_slice()).await.is_ok(),
            message <= 2048 && pad <= 4096
        );
    }
}
