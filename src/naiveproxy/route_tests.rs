use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::{Value, json};
use shoes_test_support::HANG_LIMIT;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use crate::async_stream::AsyncStream;
use crate::client_proxy_chain::ClientProxyChain;
use crate::config::{ResolvedConfig, ResolvedRuleActionConfig};
use crate::http_handler::h2_tests::serve_markers;
use crate::resolver::{NativeResolver, Resolver};

struct Prefix {
    config: Value,
    connections: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Prefix {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn prefix(tag: u8) -> Prefix {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let connections = Arc::new(AtomicUsize::new(0));
    let count = connections.clone();
    let cert = rcgen::generate_simple_self_signed(vec!["naive.invalid".into()]).unwrap();
    let tls = Arc::new(
        shoes_test_support::tls::server_builder(rustls::DEFAULT_VERSIONS)
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.cert.der().clone()],
                rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der())
                    .into(),
            )
            .unwrap(),
    );
    let task = tokio::spawn(async move {
        let mut peers = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                accepted = listener.accept() => {
                    let (mut stream, _) = accepted.unwrap();
                    count.fetch_add(1, Ordering::SeqCst);
                    let tls = tls.clone();
                    peers.spawn(async move {
                        let mut request = Vec::new();
                        while !request.ends_with(b"\r\n\r\n") {
                            request.push(stream.read_u8().await.unwrap());
                            assert!(request.len() < 8192);
                        }
                        assert!(request.starts_with(b"CONNECT naive.invalid:443 HTTP/1.1\r\n"));
                        stream.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").await.unwrap();
                        if let Ok(stream) = tokio_rustls::TlsAcceptor::from(tls).accept(stream).await {
                            serve_markers(stream, 10, tag).await;
                        }
                    });
                }
                completed = peers.join_next(), if !peers.is_empty() => {
                    completed.unwrap().unwrap();
                }
            }
        }
    });
    Prefix {
        config: json!({"address": address.to_string(), "protocol": {"type": "http"}}),
        connections,
        task,
    }
}

fn naive() -> Value {
    json!({"address": "naive.invalid:443", "protocol": {"type": "tls", "verify": false, "protocol":
        {"type": "naive", "username": "user", "password": "pass", "padding": false}
    }})
}

fn resolver() -> Arc<dyn Resolver> {
    Arc::new(NativeResolver::new())
}

async fn open(chain: &ClientProxyChain, tag: u8) -> Box<dyn AsyncStream> {
    let target = crate::address::NetLocation::from_str("destination.invalid:80", None).unwrap();
    let mut stream = chain
        .connect_tcp(target.into(), &resolver())
        .await
        .unwrap()
        .client_stream;
    assert_eq!(
        stream.read_u8().await.unwrap(),
        tag,
        "new tunnel used the wrong prefix"
    );
    stream
}

async fn echo(stream: &mut Box<dyn AsyncStream>) {
    stream.write_all(b"still-alive").await.unwrap();
    stream.flush().await.unwrap();
    let mut reply = [0; 11];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"still-alive");
}

#[tokio::test]
async fn composed_naive_prefix_selection_preserves_live_tunnels() {
    tokio::time::timeout(HANG_LIMIT, async {
        for kind in ["round-robin", "selector"] {
            let a = prefix(b'A').await;
            let b = prefix(b'B').await;
            let mut validated = crate::config::create_server_configs(serde_json::from_value(json!([
                {"clash_api_address": "127.0.0.1:0", "secret": "test"},
                {"client_group": "prefix", "type": kind, "client_chains": [
                    {"name": "a", "chain": [a.config]},
                    {"name": "b", "chain": [b.config]}
                ]},
                {"address": "127.0.0.1:0", "protocol": {"type": "socks"},
                 "rules": [{"mask": "0.0.0.0/0", "action": "allow", "client_chain": ["prefix", naive()]}]}
            ])).unwrap()).unwrap();
            let ResolvedConfig::Server(server) = validated.configs.remove(0) else { panic!() };
            let ResolvedRuleActionConfig::Allow { client_chains, .. } =
                server.rules.into_vec().remove(0).action else { panic!() };
            let chain = crate::tcp_factory::chain_builder::try_build_client_proxy_chain(
                client_chains.into_vec().remove(0).hops, resolver(),
            ).unwrap();
            let mut owner = crate::control::selection::SelectionOwner::new(None).unwrap();
            owner.activate(validated.catalog.take().unwrap().selection).unwrap();
            let mut first = open(&chain, b'A').await;
            if kind == "selector" { owner.select("prefix", "b").unwrap(); }
            let mut second = open(&chain, b'B').await;
            if kind == "selector" {
                let mut warm = open(&chain, b'B').await;
                echo(&mut warm).await;
                owner.select("prefix", "a").unwrap();
            }
            let mut third = open(&chain, b'A').await;
            assert_eq!(a.connections.load(Ordering::SeqCst), 1);
            assert_eq!(b.connections.load(Ordering::SeqCst), 1);
            echo(&mut first).await;
            echo(&mut second).await;
            echo(&mut third).await;
        }
    }).await.unwrap();
}
