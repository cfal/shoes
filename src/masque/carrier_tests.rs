use std::{net::SocketAddr, sync::Arc, time::Duration};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    time::timeout,
};

use super::{http2_tests, transport};
use crate::{address::NetLocation, config::ResolvedClientChain, resolver::NativeResolver};

// The advertised endpoint is a trap. Only the VLESS peer knows where to
// forward the connection, so a direct attempt is observable even on failure.
async fn relay(proxy: &TcpListener, target: SocketAddr, peer: SocketAddr, udp: bool) {
    let (mut stream, _) = proxy.accept().await.unwrap();
    let mut request = [0; 26];
    stream.read_exact(&mut request).await.unwrap();
    assert_eq!(request[18], if udp { 2 } else { 1 });
    assert_eq!(request[19..21], target.port().to_be_bytes());
    assert_eq!(request[21..], [1, 127, 0, 0, 1]);
    stream.write_all(&[0, 0]).await.unwrap();
    if !udp {
        let mut tcp = TcpStream::connect(peer).await.unwrap();
        tokio::io::copy_bidirectional(&mut stream, &mut tcp)
            .await
            .unwrap();
        return;
    }
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket.connect(peer).await.unwrap();
    let (mut rx, mut tx) = stream.split();
    let send = async {
        while let Ok(size) = rx.read_u16().await {
            let mut packet = vec![0; usize::from(size)];
            rx.read_exact(&mut packet).await.unwrap();
            socket.send(&packet).await.unwrap();
        }
    };
    let receive = async {
        let mut packet = [0; 2048];
        loop {
            let n = socket.recv(&mut packet).await.unwrap();
            tx.write_u16(n as u16).await.unwrap();
            tx.write_all(&packet[..n]).await.unwrap();
        }
    };
    tokio::select! { _ = send => (), _ = receive => () }
}

#[tokio::test]
async fn carrier_only_even_on_failure() {
    timeout(Duration::from_secs(10), async {
        for udp in [false, true] {
            let tcp_trap = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let udp_trap = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let target = if udp { udp_trap.local_addr() } else { tcp_trap.local_addr() }.unwrap();
            let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let route: ResolvedClientChain = crate::config::test_support::from_json(serde_json::json!([{
                "address":proxy.local_addr().unwrap().to_string(),
                "protocol":{"type":"vless","user_id":"00112233-4455-4677-8899-aabbccddeeff","udp_enabled":true}
            }])).unwrap();
            let (mut client, h2) = http2_tests::setup(true).await;
            client.endpoint = NetLocation::from_ip_addr(target.ip(), target.port());
            client.carrier = Some(Arc::new(std::sync::OnceLock::from(
                crate::tcp_factory::chain_builder::build_client_proxy_chain(
                    route.hops,
                    Arc::new(NativeResolver),
                ),
            )));
            if udp {
                let (server, key) = transport::tests::server();
                client.config.network = crate::config::MasqueNetwork::H3;
                client.config.peer_public_key = key;
                client.config.mtu = Some(1400);
                tokio::select! {
                    _ = relay(&proxy,target,server.local_addr().unwrap(),true) => panic!("relay ended"),
                    _ = async {
                        let (conn,peer) = tokio::join!(client.quic(target),async {server.accept().await.unwrap().await});
                        let conn = conn.unwrap();
                        let packet = super::h3::encode(&[7; 1400]);
                        conn.send_datagram(packet.clone()).unwrap();
                        assert_eq!(peer.unwrap().read_datagram().await.unwrap(), packet);
                    } => ()
                }
            } else {
                tokio::select! {
                    _ = relay(&proxy,target,h2.listener.local_addr().unwrap(),false) => panic!("relay ended"),
                    _ = h2.serve(200,async |_| std::future::pending::<()>().await) => panic!("peer ended"),
                    result = client.open(target) => {result.unwrap();}
                }
            }
            // Cancel during the initial handshake, after the proxy has data.
            let mut socket = tokio::select! {
                socket = async {
                    let mut socket = proxy.accept().await.unwrap().0;
                    socket.read_exact(&mut [0; 27]).await.unwrap();
                    socket
                } => socket,
                _ = client.open(target) => panic!("unexpected handshake completion"),
            };
            let mut tail = Vec::new();
            socket.read_to_end(&mut tail).await.unwrap();
            drop(proxy);
            assert!(client.open(target).await.is_err());
            assert!(timeout(Duration::from_millis(100), async {
                let mut buf = [0;2048];
                tokio::select! {
                    _ = tcp_trap.accept() => (),
                    _ = udp_trap.recv(&mut buf) => (),
                }
            }).await.is_err(), "direct connection attempted");
        }
    }).await.unwrap();
}
