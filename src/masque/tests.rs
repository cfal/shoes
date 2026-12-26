use std::{future::poll_fn, pin::Pin, sync::Arc, time::Duration};

use crate::async_stream::{AsyncReadMessage, AsyncWriteMessage};
use tokio::io::ReadBuf;

use super::{h3, stack};

#[tokio::test]
async fn connect_ip_udp_echo_and_tcp_handshake() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.cert.der().clone()).unwrap();
        let mut server_config = quinn::ServerConfig::with_single_cert(
            vec![cert.cert.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
        )
        .unwrap();
        let mut client_config =
            quinn::ClientConfig::with_root_certificates(Arc::new(roots)).unwrap();
        let mut transport = quinn::TransportConfig::default();
        transport.initial_mtu(1400);
        let transport = Arc::new(transport);
        server_config.transport_config(transport.clone());
        client_config.transport_config(transport);
        let bind = "127.0.0.1:0".parse().unwrap();
        let server = quinn::Endpoint::server(server_config, bind).unwrap();
        let mut client = quinn::Endpoint::client(bind).unwrap();
        client.set_default_client_config(client_config);
        let dial = client
            .connect(server.local_addr().unwrap(), "localhost")
            .unwrap();
        let (client_conn, peer) =
            tokio::join!(dial, async { server.accept().await.unwrap().await });
        let (client_conn, peer) = (client_conn.unwrap(), peer.unwrap());

        let mut control = peer.open_uni().await.unwrap();
        // HTTP/3 control stream, SETTINGS enabling extended CONNECT and datagrams.
        control.write_all(&[0, 4, 4, 8, 1, 0x33, 1]).await.unwrap();
        let (result, _streams) = tokio::join!(h3::handshake(&client_conn), async {
            let (mut send, mut recv) = peer.accept_bi().await.unwrap();
            assert_eq!(send.id().index(), 0);
            let mut first = [0; 1];
            recv.read_exact(&mut first).await.unwrap();
            assert_eq!(first, [1]); // HEADERS
            use quinn_proto::coding::Codec;
            let mut size = [0; 8];
            recv.read_exact(&mut size[..1]).await.unwrap();
            let width = 1 << (size[0] >> 6);
            recv.read_exact(&mut size[1..width]).await.unwrap();
            let len = quinn::VarInt::decode(&mut &size[..width])
                .unwrap()
                .into_inner();
            assert!(len < 4096);
            let mut block = vec![0; len as usize];
            recv.read_exact(&mut block).await.unwrap();
            let headers = ::h3::qpack::decode_stateless(&mut block.as_slice(), 8192).unwrap();
            for (name, value) in [
                (":method", "CONNECT"),
                (":protocol", "cf-connect-ip"),
                (":authority", "cloudflareaccess.com"),
                (":scheme", "https"),
                (":path", "/"),
            ] {
                assert!(
                    headers
                        .fields
                        .contains(&::h3::qpack::HeaderField::new(name, value)),
                    "{name}"
                );
            }
            // A static QPACK block with :status 200. Keep CONNECT open for the echo.
            send.write_all(&[1, 3, 0, 0, 0xd9]).await.unwrap();
            (send, recv)
        });
        result.unwrap();

        let stack = stack::start(client_conn, &["192.0.2.1".parse().unwrap()], 1280).unwrap();
        let mut udp = stack
            .connect_udp("192.0.2.2:53".parse().unwrap())
            .await
            .unwrap();
        poll_fn(|cx| Pin::new(&mut udp).poll_write_message(cx, b"ping"))
            .await
            .unwrap();
        let mut data = peer.read_datagram().await.unwrap().to_vec();
        assert_eq!(&data[..2], &[0, 0]);
        let ip = &mut data[2..];
        assert_eq!(ip[0], 0x45);
        assert_eq!(ip[9], 17);
        assert_eq!(&ip[12..20], &[192, 0, 2, 1, 192, 0, 2, 2]);
        assert_eq!(&ip[22..24], &53u16.to_be_bytes());
        assert_eq!(&ip[28..], b"ping");
        // Swapping endpoints preserves both IPv4 and UDP checksums.
        ip[12..20].rotate_left(4);
        ip[20..24].rotate_left(2);
        peer.send_datagram(data.into()).unwrap();
        let mut bytes = [0; 32];
        let mut buf = ReadBuf::new(&mut bytes);
        poll_fn(|cx| Pin::new(&mut udp).poll_read_message(cx, &mut buf))
            .await
            .unwrap();
        assert_eq!(buf.filled(), b"ping");

        // A TCP flow on the same tunnel must use a separate inner socket.
        let (stream, ()) =
            tokio::join!(stack.connect_tcp("192.0.2.2:443".parse().unwrap()), async {
                let frame = peer.read_datagram().await.unwrap();
                assert_eq!(&frame[..2], &[0, 0]);
                let ip = etherparse::Ipv4HeaderSlice::from_slice(&frame[2..]).unwrap();
                let syn =
                    etherparse::TcpHeaderSlice::from_slice(&frame[2 + ip.slice().len()..]).unwrap();
                assert!(syn.syn() && !syn.ack());
                assert_eq!(syn.destination_port(), 443);
                let mut reply = vec![0, 0];
                etherparse::PacketBuilder::ipv4(ip.destination(), ip.source(), 64)
                    .tcp(443, syn.source_port(), 1234, 4096)
                    .syn()
                    .ack(syn.sequence_number().wrapping_add(1))
                    .write(&mut reply, &[])
                    .unwrap();
                peer.send_datagram(reply.into()).unwrap();
            });
        let _stream = stream.unwrap();
        peer.close(0u32.into(), b"test complete");
        while !stack.is_closed() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("local CONNECT-IP exchange timed out");
}
