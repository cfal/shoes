use super::*;
use crate::wire_vectors::DATAGRAMS;
#[test]
fn datagrams() {
    for (name, _, wire) in DATAGRAMS {
        let target = NetLocation::from_str(name, None).unwrap();
        let encoded = encode(258, 772, &target, b"abc", 1200).unwrap();
        assert_eq!(encoded.len(), 1);
        assert_eq!(&encoded[0][..], wire);
    }
}

#[test]
fn split_boundary() {
    let target = NetLocation::from_str("192.0.2.53:853", None).unwrap();
    let (payload, expected) = crate::wire_vectors::fragments(false, false);
    let actual = encode(258, 772, &target, &payload, 1200).unwrap();
    assert_eq!(actual.len(), expected.len());
    for (part, wire) in actual.iter().zip(&expected) {
        assert_eq!(&part[..], wire);
    }
    let mut received = Vec::new();
    for (i, wire) in expected.iter().enumerate() {
        let part = decode(wire).unwrap();
        assert_eq!((part.session, part.packet), (258, 772));
        assert_eq!(part.index as usize, i);
        assert_eq!(part.count as usize, expected.len());
        assert_eq!(part.location.as_ref(), Some(&target));
        received.extend_from_slice(part.payload);
    }
    assert_eq!(received, payload);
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
