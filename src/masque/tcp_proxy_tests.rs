use std::{collections::HashMap, sync::Arc, time::Duration};

use bytes::Bytes;
use h3::qpack::{HeaderField, decode_stateless, encode_stateless};
use http::{HeaderValue, Request, Response, header::PROXY_AUTHORIZATION};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream},
    sync::{mpsc, oneshot},
    time::timeout,
};

use super::tcp_proxy::*;
use crate::{
    address::{Address, NetLocation},
    async_stream::AsyncStream,
    http2::stream::H2MultiStream,
};

pub(super) fn target(host: &str, port: u16) -> NetLocation {
    NetLocation::new(Address::from(host).unwrap(), port)
}

pub(super) fn headers() -> ExtraHeaders {
    vec![
        (PROXY_AUTHORIZATION, HeaderValue::from_static("Bearer test")),
        (
            "x-tunnel".parse().unwrap(),
            HeaderValue::from_static("custom"),
        ),
    ]
}

#[test]
fn uri_templates_and_authorities() {
    for (host, encoded, authority) in [
        ("example.com", "example.com", "example.com:443"),
        ("192.0.2.1", "192.0.2.1", "192.0.2.1:443"),
        ("2001:db8::1", "2001%3Adb8%3A%3A1", "[2001:db8::1]:443"),
    ] {
        let target = target(host, 443);
        let plain = request(&target, None, &headers()).unwrap();
        assert_eq!(plain.uri().authority().unwrap(), authority);
        assert!(plain.uri().scheme().is_none());
        assert!(plain.uri().path_and_query().is_none());
        let req = request(
            &target,
            Some((
                "connect-tcp",
                "https://proxy.test:8443/go/{target_port}?host={target_host}",
            )),
            &headers(),
        )
        .unwrap();
        assert_eq!(
            req.uri().to_string(),
            format!("https://proxy.test:8443/go/443?host={encoded}")
        );
    }
    for name in [
        "",
        "a..b",
        "-bad",
        "a:b",
        "a/b",
        "name@evil.test",
        "a b",
        "a%2Fb",
        "x.",
    ] {
        let req = request(
            &NetLocation::new(Address::Hostname(name.into()), 1),
            None,
            &headers(),
        );
        assert_eq!(req.is_ok(), name == "x.");
    }
    assert!(request(&target("example.com", 0), None, &headers()).is_err());
    for template in [
        "https://proxy.test/{target_host}",
        "https://{target_host}/{target_port}",
        "https://proxy.test/{target_host}/{target_port}/{unknown}",
        "http://proxy.test/{target_host}/{target_port}",
    ] {
        assert!(
            request(
                &target("example.com", 80),
                Some(("connect-tcp", template)),
                &headers()
            )
            .is_err()
        );
    }
}

pub(super) struct H3Peer {
    _endpoints: (quinn::Endpoint, quinn::Endpoint),
    pub(super) conn: quinn::Connection,
    pub(super) control: quinn::SendStream,
}

pub(super) async fn h3_pair(settings: &[u8]) -> (quinn::Connection, H3Peer) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    let config = quinn::ServerConfig::with_single_cert(
        vec![cert.cert.der().clone()],
        rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
    )
    .unwrap();
    let bind = "127.0.0.1:0".parse().unwrap();
    let server = quinn::Endpoint::server(config, bind).unwrap();
    let mut client = quinn::Endpoint::client(bind).unwrap();
    client.set_default_client_config(
        quinn::ClientConfig::with_root_certificates(Arc::new(roots)).unwrap(),
    );
    let dial = client
        .connect(server.local_addr().unwrap(), "localhost")
        .unwrap();
    let (client_conn, peer) = tokio::join!(dial, async { server.accept().await.unwrap().await });
    let conn = peer.unwrap();
    let mut control = conn.open_uni().await.unwrap();
    control.write_all(&[0]).await.unwrap();
    control.write_all(&frame(4, settings)).await.unwrap();
    (
        client_conn.unwrap(),
        H3Peer {
            _endpoints: (client, server),
            conn,
            control,
        },
    )
}

pub(super) type Fields = HashMap<String, String>;

impl H3Peer {
    pub(super) async fn accept(&self) -> (Fields, quinn::SendStream, quinn::RecvStream) {
        let (send, mut recv) = self.conn.accept_bi().await.unwrap();
        assert_eq!(number(&mut recv).await.unwrap(), 1);
        let mut data = vec![0; number(&mut recv).await.unwrap() as usize];
        recv.read_exact(&mut data).await.unwrap();
        let fields: Fields = decode_stateless(&mut data.as_slice(), 65536)
            .unwrap()
            .fields
            .into_iter()
            .map(|f| {
                (
                    String::from_utf8(f.name.into_owned()).unwrap(),
                    String::from_utf8(f.value.into_owned()).unwrap(),
                )
            })
            .collect();
        assert_eq!(fields[":method"], "CONNECT");
        assert_eq!(fields["proxy-authorization"], "Bearer test");
        assert_eq!(fields["x-tunnel"], "custom");
        (fields, send, recv)
    }
}

pub(super) async fn respond(send: &mut quinn::SendStream, status: &str) {
    let mut block = Vec::new();
    encode_stateless(&mut block, &[HeaderField::new(":status", status)]).unwrap();
    send.write_all(&frame(1, &block)).await.unwrap();
}

pub(super) type H2Request = (Request<h2::RecvStream>, h2::server::SendResponse<Bytes>);

pub(super) fn h2_pair(
    extended: bool,
) -> (DuplexStream, mpsc::Receiver<H2Request>, oneshot::Sender<()>) {
    let (client, server) = tokio::io::duplex(4096);
    let (tx, rx) = mpsc::channel(8);
    let (goaway, mut retire) = oneshot::channel();
    tokio::spawn(async move {
        let mut builder = h2::server::Builder::new();
        if extended {
            builder.enable_connect_protocol();
        }
        let Ok(mut conn) = builder.handshake(server).await else {
            return;
        };
        let mut draining = false;
        loop {
            tokio::select! {
                cmd = &mut retire, if !draining => {
                    draining = true;
                    if cmd.is_ok() { conn.graceful_shutdown(); }
                }
                req = conn.accept() => {
                    let Some(Ok(req)) = req else { break };
                    if tx.send(req).await.is_err() { break; }
                }
            }
        }
    });
    (client, rx, goaway)
}

pub(super) fn h2_ok((request, mut response): H2Request) -> H2MultiStream {
    let send = response.send_response(Response::new(()), false).unwrap();
    H2MultiStream::new(send, request.into_body())
}

async fn exchange(mut stream: Box<dyn AsyncStream>, data: Vec<u8>) {
    stream.write_all(&data).await.unwrap();
    stream.shutdown().await.unwrap();
    stream.shutdown().await.unwrap();
    assert!(stream.write_all(b"late").await.is_err());
    let mut echo = Vec::new();
    stream.read_to_end(&mut echo).await.unwrap();
    assert_eq!(echo, data);
}

async fn h3_echo(mut send: quinn::SendStream, mut recv: quinn::RecvStream) {
    respond(&mut send, "103").await;
    respond(&mut send, "200").await;
    let data = recv.read_to_end(200000).await.unwrap();
    let mut input = data.as_slice();
    send.write_all(&frame(0x21, b"skip")).await.unwrap();
    while !input.is_empty() {
        assert_eq!(number(&mut input).await.unwrap(), 0);
        let len = number(&mut input).await.unwrap() as usize;
        assert!(len <= 16384);
        send.write_all(&frame(0, &input[..len])).await.unwrap();
        input = &input[len..];
    }
    send.finish().unwrap();
}

#[tokio::test]
async fn h3_classic_concurrent_half_close_and_goaway() {
    timeout(Duration::from_secs(5), async {
        let (conn, mut peer) = h3_pair(&[]).await;
        let client = ConnectTcpH3Client::new(conn, TcpProxyMode::ClassicConnect, headers())
            .await
            .unwrap();
        assert!(!client.closed());
        let client = &client;
        let run = |target, data| async move {
            exchange(client.connect_tcp(&target).await.unwrap(), data).await;
        };
        let server = async {
            let (a, sa, ra) = peer.accept().await;
            let (b, sb, rb) = peer.accept().await;
            for fields in [&a, &b] {
                assert!(
                    !fields.contains_key(":scheme")
                        && !fields.contains_key(":path")
                        && !fields.contains_key(":protocol")
                );
            }
            let mut authorities = [a[":authority"].as_str(), b[":authority"].as_str()];
            authorities.sort();
            assert_eq!(authorities, ["[2001:db8::1]:8443", "example.com:443"]);
            peer.control.write_all(&[7, 1, 8]).await.unwrap();
            tokio::join!(h3_echo(sa, ra), h3_echo(sb, rb));
        };
        tokio::join!(
            run(target("example.com", 443), vec![3; 100000]),
            run(target("2001:db8::1", 8443), vec![4; 42]),
            server
        );
        while !client.closed() {
            tokio::task::yield_now().await;
        }
        assert!(
            client
                .connect_tcp(&target("example.com", 443))
                .await
                .is_err()
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn h3_extended_and_disconnect() {
    timeout(Duration::from_secs(5), async {
        let (conn, peer) = h3_pair(&[8, 1]).await;
        let client =
            ConnectTcpH3Client::new(conn, TcpProxyMode::connect_tcp("proxy.test:444"), headers())
                .await
                .unwrap();
        let server = async {
            let (fields, send, recv) = peer.accept().await;
            assert_eq!(fields[":authority"], "proxy.test:444");
            assert_eq!(fields[":protocol"], "connect-tcp");
            assert_eq!(fields[":scheme"], "https");
            assert_eq!(
                fields[":path"],
                "/.well-known/masque/tcp/2001%3Adb8%3A%3A1/8443/"
            );
            assert_eq!(fields["capsule-protocol"], "?1");
            h3_echo(send, recv).await;
        };
        tokio::join!(server, async {
            exchange(
                client
                    .connect_tcp(&target("2001:db8::1", 8443))
                    .await
                    .unwrap(),
                vec![42; 7],
            )
            .await;
        });
        peer.conn.close(0u32.into(), b"");
        while !client.closed() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}

async fn h2_echo(mut stream: H2MultiStream) {
    let mut data = Vec::new();
    stream.read_to_end(&mut data).await.unwrap();
    stream.write_all(&data).await.unwrap();
    stream.shutdown().await.unwrap();
}

#[tokio::test]
async fn h2_classic_and_extended_concurrent_half_close_and_goaway() {
    for extended in [false, true] {
        timeout(Duration::from_secs(5), async {
            let (io, mut peer, goaway) = h2_pair(extended);
            let mode = if extended {
                TcpProxyMode::ConnectTcp {
                    uri_template: "https://proxy.test/t/{target_host}?port={target_port}".into(),
                }
            } else {
                TcpProxyMode::ClassicConnect
            };
            let client = ConnectTcpH2Client::new(io, mode, headers()).await.unwrap();
            assert!(!client.closed());
            let client = &client;
            let run = |target, data| async move {
                exchange(client.connect_tcp(&target).await.unwrap(), data).await;
            };
            let server = async {
                let a = peer.recv().await.unwrap();
                let b = peer.recv().await.unwrap();
                let mut uris = Vec::new();
                for req in [&a.0, &b.0] {
                    assert_eq!(req.method(), "CONNECT");
                    assert_eq!(req.headers()[PROXY_AUTHORIZATION], "Bearer test");
                    assert_eq!(req.headers()["x-tunnel"], "custom");
                    if extended {
                        assert_eq!(
                            req.extensions()
                                .get::<h2::ext::Protocol>()
                                .unwrap()
                                .as_str(),
                            "connect-tcp"
                        );
                        assert_eq!(req.headers()["capsule-protocol"], "?1");
                    } else {
                        assert!(req.extensions().get::<h2::ext::Protocol>().is_none());
                    }
                    uris.push(req.uri().to_string());
                }
                uris.sort();
                if extended {
                    assert_eq!(
                        uris,
                        [
                            "https://proxy.test/t/2001%3Adb8%3A%3A1?port=8443",
                            "https://proxy.test/t/example.com?port=443"
                        ]
                    );
                } else {
                    assert_eq!(uris, ["[2001:db8::1]:8443", "example.com:443"]);
                }
                let streams = (h2_ok(a), h2_ok(b));
                goaway.send(()).unwrap();
                tokio::join!(h2_echo(streams.0), h2_echo(streams.1));
            };
            tokio::join!(
                run(target("example.com", 443), vec![1; 100000]),
                run(target("2001:db8::1", 8443), vec![2; 37]),
                server
            );
            while !client.closed() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn h3_negotiates_settings_and_rejects_unsupported_extensions() {
    let (conn, peer) = h3_pair(&[8, 1, 0x33, 1]).await;
    let session = H3Session::new(conn, true).await.unwrap();
    assert!(session.datagrams);
    let mut local = peer.conn.accept_uni().await.unwrap();
    let mut settings = [0; 7];
    local.read_exact(&mut settings).await.unwrap();
    assert_eq!(settings, [0, 4, 4, 8, 1, 0x33, 1]);
    let (conn, _peer) = h3_pair(&[]).await;
    assert_eq!(
        H3Session::new(conn, true).await.err().unwrap().kind(),
        std::io::ErrorKind::Unsupported
    );
}
