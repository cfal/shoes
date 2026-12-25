use super::*;
use std::future::poll_fn;
use tokio::net::UdpSocket;

// mihomo 94b13aed snell.WritePacket takes SOCKS addresses. The 255-byte
// boundary uses the full name because mihomo's byte-sized slice end wraps.
#[tokio::test]
async fn udp_addresses() {
    let (peer, socket) = sockets().await;
    let mut client = SnellUdpClientStream::new(Box::new(socket), 16383);
    let mut server = SnellUdpStream::new(Box::new(peer), 16383);
    for (target, address) in crate::wire_vectors::addresses([1, 3, 4]) {
        let mut wire = vec![1];
        match address[0] {
            1 => wire.extend([0, 4]),
            4 => wire.extend([0, 6]),
            _ => {}
        }
        wire.extend(&address[1..]);
        wire.extend(b"abc");
        poll_fn(|cx| Pin::new(&mut client).poll_write_targeted_message(cx, b"abc", &target))
            .await
            .unwrap();
        assert_eq!(&client.write_buf[..client.write_buf_end_offset], wire);
        poll_fn(|cx| Pin::new(&mut client).poll_flush_message(cx))
            .await
            .unwrap();
        let mut bytes = [0; 512];
        let mut read = ReadBuf::new(&mut bytes);
        let result =
            poll_fn(|cx| Pin::new(&mut server).poll_read_targeted_message(cx, &mut read)).await;
        // A zero name length starts an IP address in mihomo and in the Shoes reader.
        if address.len() == 4 {
            assert!(result.is_err());
            continue;
        }
        assert_eq!(result.unwrap(), target);
        assert_eq!(read.filled(), b"abc");
        if let Some(ip) = target.to_socket_addr_nonblocking() {
            poll_fn(|cx| Pin::new(&mut server).poll_write_sourced_message(cx, b"abc", &target))
                .await
                .unwrap();
            assert_eq!(&server.write_buf[..server.write_buf_end_offset], &wire[2..]);
            poll_fn(|cx| Pin::new(&mut server).poll_flush_message(cx))
                .await
                .unwrap();
            read.clear();
            assert_eq!(
                poll_fn(|cx| Pin::new(&mut client).poll_read_sourced_message(cx, &mut read))
                    .await
                    .unwrap(),
                ip
            );
            assert_eq!(read.filled(), b"abc");
        }
    }
}

async fn sockets() -> (UdpSocket, UdpSocket) {
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket.connect(peer.local_addr().unwrap()).await.unwrap();
    peer.connect(socket.local_addr().unwrap()).await.unwrap();
    (peer, socket)
}

#[tokio::test]
async fn malformed_packets() {
    tokio::time::timeout(
        std::time::Duration::from_secs(10),
        check_malformed_packets(),
    )
    .await
    .unwrap();
}

async fn check_malformed_packets() {
    let (tx, rx) = sockets().await;
    let mut server = SnellUdpStream::new(Box::new(rx), 16383);
    let (reply_tx, reply_rx) = sockets().await;
    let mut client = SnellUdpClientStream::new(Box::new(reply_rx), 16383);
    let mut bytes = [0; 512];
    let mut read = ReadBuf::new(&mut bytes);
    for (_, addr) in crate::wire_vectors::addresses([1, 3, 4]) {
        if addr.len() == 4 {
            continue;
        }
        let mut wire = vec![1];
        if addr[0] != 3 {
            wire.extend([0, if addr[0] == 1 { 4 } else { 6 }]);
        }
        wire.extend(&addr[1..]);
        for end in 1..wire.len() {
            tx.send(&wire[..end]).await.unwrap();
            assert!(
                poll_fn(|cx| Pin::new(&mut server).poll_read_targeted_message(cx, &mut read))
                    .await
                    .is_err()
            );
        }
        if addr[0] != 3 {
            for end in 3..wire.len() {
                reply_tx.send(&wire[2..end]).await.unwrap();
                assert!(
                    poll_fn(|cx| Pin::new(&mut client).poll_read_sourced_message(cx, &mut read))
                        .await
                        .is_err()
                );
            }
        }
    }
    for bad in [
        &[2, 1, b'x', 0, 53][..],
        &[1, 0, 9, 0, 0, 0, 0, 0, 53],
        &[1, 1, 255, 0, 53],
    ] {
        tx.send(bad).await.unwrap();
        assert!(
            poll_fn(|cx| Pin::new(&mut server).poll_read_targeted_message(cx, &mut read))
                .await
                .is_err()
        );
    }
    reply_tx.send(&[9, 0, 0, 0, 0, 0, 53]).await.unwrap();
    assert!(
        poll_fn(|cx| Pin::new(&mut client).poll_read_sourced_message(cx, &mut read))
            .await
            .is_err()
    );
    // Empty datagrams signal EOF in both message adapters.
    tx.send(&[]).await.unwrap();
    assert_eq!(
        poll_fn(|cx| Pin::new(&mut server).poll_read_targeted_message(cx, &mut read))
            .await
            .unwrap(),
        NetLocation::UNSPECIFIED
    );
    reply_tx.send(&[]).await.unwrap();
    assert_eq!(
        poll_fn(|cx| Pin::new(&mut client).poll_read_sourced_message(cx, &mut read))
            .await
            .unwrap(),
        SocketAddr::from(([0; 4], 0))
    );
}
