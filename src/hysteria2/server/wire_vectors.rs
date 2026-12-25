use super::*;
use crate::wire_vectors::DATAGRAMS;
#[test]
fn datagrams() {
    for (name, _, wire) in DATAGRAMS {
        let target = NetLocation::from_str(name, None).unwrap();
        let msg = parse_udp_packet(wire).unwrap();
        assert_eq!(
            (
                msg.session_id,
                msg.packet_id,
                msg.fragment_count,
                msg.fragment_id
            ),
            (258, 772, 1, 0)
        );
        assert_eq!(msg.location, target);
        assert_eq!(msg.payload, b"abc");
        let header = wire.len() - 3;
        for end in 0..header {
            assert!(parse_udp_packet(&wire[..end]).is_err());
        }
        for end in header..wire.len() {
            assert_eq!(
                parse_udp_packet(&wire[..end]).unwrap().payload,
                &wire[header..end]
            );
        }
        let mut extra = wire.to_vec();
        extra.push(42);
        assert_eq!(parse_udp_packet(&extra).unwrap().payload, b"abc*");
        for (offset, value) in [(8, 0), (8, 63), (9, 255)] {
            let mut invalid = wire.to_vec();
            invalid[offset] = value;
            assert!(parse_udp_packet(&invalid).is_err());
        }
        // sing-quic bypasses defragmentation when count is one, regardless of the index.
        let mut single = wire.to_vec();
        single[6] = 1;
        assert!(parse_udp_packet(&single).is_err());
    }
}

#[test]
fn authority_boundaries() {
    // sing-quic reads the destination as a length-prefixed string before parsing the host.
    let empty = b"\0\0\x01\x02\x03\x04\0\x01\x03:53abc";
    assert!(parse_udp_packet(empty).is_err());
    let name = "n".repeat(255);
    let target = NetLocation::from_str(&format!("{name}:53"), None).unwrap();
    let mut long = b"\0\0\x01\x02\x03\x04\0\x01\x41\x02".to_vec();
    long.extend(name.as_bytes());
    long.extend(b":53abc");
    assert_eq!(parse_udp_packet(&long).unwrap().location, target);
}

#[test]
fn split_boundary() {
    let target = NetLocation::from_str("192.0.2.53:853", None).unwrap();
    let (payload, packets) = crate::wire_vectors::fragments(false, false);
    let mut received = Vec::new();
    for (i, wire) in packets.iter().enumerate() {
        let part = parse_udp_packet(wire).unwrap();
        assert_eq!(part.fragment_id as usize, i);
        assert_eq!(part.fragment_count as usize, packets.len());
        assert_eq!(part.location, target);
        received.extend_from_slice(part.payload);
    }
    assert_eq!(received, payload);
    // sing-quic skips reassembly for counts below two and drops invalid indices during reassembly.
    for (count, index) in [(0, 0), (2, 2)] {
        let mut wire = packets[0].clone();
        wire[7] = count;
        wire[6] = index;
        assert!(parse_udp_packet(&wire).is_err());
    }
}

// Uses sing-quic internal/protocol.WriteTCPRequest with fixed padding.
#[tokio::test]
async fn tcp_headers() {
    let wire = b"\x44\x01\x0fexample.com:853\x03pad*";
    for end in 0..wire.len() - 1 {
        assert!(handle_tcp_header(&mut &wire[..end]).await.is_err());
    }
    let (target, reader) = handle_tcp_header(&mut &wire[..]).await.unwrap();
    assert_eq!(target.to_string(), "example.com:853");
    assert_eq!(reader.unparsed_data(), b"*");
    for (address, pad) in [(2048u16, 4096u16), (2049, 64), (64, 4097)] {
        let mut wire = vec![0x44, 1];
        wire.extend((0x4000 | address).to_be_bytes());
        wire.resize(1 + address as usize, 97);
        wire.extend(b":53");
        wire.extend((0x4000 | pad).to_be_bytes());
        wire.resize(wire.len() + pad as usize, 98);
        assert_eq!(
            handle_tcp_header(&mut wire.as_slice()).await.is_ok(),
            address <= 2048 && pad <= 4096
        );
    }
    for (ok, status) in [(true, 0), (false, 1)] {
        let reply = tcp_response(ok, "ok");
        assert_eq!(&reply[..4], &[status, 2, b'o', b'k']);
        assert!(reply[4] <= 63);
        assert_eq!(reply.len(), 5 + reply[4] as usize);
    }
}

#[tokio::test]
async fn server_fragment_bytes() {
    crate::wire_vectors::server_datagrams(false, |conn, relay, cancel| {
        run_udp_remote_to_local_loop(258, conn, relay, cancel)
    })
    .await;
}
