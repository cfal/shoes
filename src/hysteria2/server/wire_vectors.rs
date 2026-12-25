use super::*;
// Uses sing-quic internal/protocol.WriteTCPRequest with fixed padding.
#[tokio::test]
async fn tcp_headers() {
    let wire = b"\x44\x01\x0fexample.com:853\x03pad*";
    for end in 0..wire.len() - 1 {
        assert!(read_tcp_request(&mut &wire[..end]).await.is_err());
    }
    let (target, reader) = read_tcp_request(&mut &wire[..]).await.unwrap();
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
            read_tcp_request(&mut wire.as_slice()).await.is_ok(),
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
