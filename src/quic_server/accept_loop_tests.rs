use super::*;
use crate::address::NetLocation;
use crate::config::{GlobalLimits, ResolvedRuleConfig, Transport};
use crate::network_tasks::NetworkLifetime;
use crate::option_util::{NoneOrSome, OneOrSome};
use crate::resolver::NativeResolver;
use crate::resources::snapshot;
use std::time::Duration;

use tokio::time::timeout;

pub(super) const CHILD: &str = "SHOES_QUIC_ACCEPT_LOOP_CHILD";
pub(super) const LIMIT: Duration = Duration::from_secs(5);
const LOCALHOST: std::net::IpAddr = std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
const START_ATTEMPTS: usize = 16;

/// One logged record with the module that emitted it.
type Record = (String, log::Level, String);

/// Keeps the target and the level of each record, which the text capture of the crate drops.
struct Records(std::sync::Mutex<Vec<Record>>);

impl log::Log for Records {
    fn enabled(&self, _: &log::Metadata<'_>) -> bool {
        true
    }

    fn log(&self, record: &log::Record<'_>) {
        self.0.lock().unwrap().push((
            record.target().to_owned(),
            record.level(),
            record.args().to_string(),
        ));
    }

    fn flush(&self) {}
}

static RECORDS: Records = Records(std::sync::Mutex::new(Vec::new()));

/// Installs the logger of this module. Each test owns a child process, so no other logger exists.
fn records() -> &'static Records {
    static INSTALL: std::sync::Once = std::sync::Once::new();
    INSTALL.call_once(|| {
        log::set_logger(&RECORDS).unwrap();
        log::set_max_level(log::LevelFilter::Debug);
    });
    &RECORDS
}

impl Records {
    fn take(&self) -> Vec<Record> {
        std::mem::take(&mut *self.0.lock().unwrap())
    }
}

/// Counts what the module of `user` logged at `level` with a text that starts with `start`.
fn logged(records: &[Record], user: User, level: log::Level, start: &str) -> usize {
    records
        .iter()
        .filter(|(target, record_level, text)| {
            target.as_str() == user.module() && *record_level == level && text.starts_with(start)
        })
        .count()
}

/// Lists the error records for a failure message.
fn errors(records: &[Record]) -> Vec<(&str, &str)> {
    records
        .iter()
        .filter(|(_, level, _)| *level == log::Level::Error)
        .map(|(target, _, text)| (target.as_str(), text.as_str()))
        .collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum User {
    Generic,
    Hysteria2,
    Tuic,
    Xhttp,
}

const USERS: [User; 4] = [User::Generic, User::Hysteria2, User::Tuic, User::Xhttp];

impl User {
    fn protocol(self) -> ResolvedServerProxyConfig {
        match self {
            Self::Generic => ResolvedServerProxyConfig::Http {
                username: None,
                password: None,
            },
            Self::Hysteria2 => ResolvedServerProxyConfig::Hysteria2 {
                password: "password".into(),
                udp_enabled: true,
            },
            Self::Tuic => ResolvedServerProxyConfig::TuicV5 {
                uuid: crate::config::Compiled::uuid("550e8400-e29b-41d4-a716-446655440000".into())
                    .unwrap(),
                password: "password".into(),
                zero_rtt_handshake: false,
            },
            Self::Xhttp => crate::config::test_support::from_json(serde_json::json!({
                "type": "xhttp",
                "protocol": {"type": "socks"},
            }))
            .unwrap(),
        }
    }

    /// The module that logs for this protocol through the shared accept loop.
    fn module(self) -> &'static str {
        match self {
            Self::Generic | Self::Xhttp => "shoes::quic_server",
            Self::Hysteria2 => "shoes::hysteria2::server",
            Self::Tuic => "shoes::tuic::server",
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum Cap {
    Connections,
    Peers,
    Memory,
}

impl Cap {
    fn limits(self) -> GlobalLimits {
        match self {
            Self::Connections => GlobalLimits {
                max_connections: Some(1),
                ..GlobalLimits::default()
            },
            Self::Peers => GlobalLimits {
                max_connections_per_ip: Some(1),
                ..GlobalLimits::default()
            },
            Self::Memory => GlobalLimits {
                quic_memory_bytes: Some(1),
                ..GlobalLimits::default()
            },
        }
    }

    fn refusals(self) -> u64 {
        match self {
            Self::Connections => snapshot().connections.rejected,
            Self::Peers => snapshot().peer_rejections,
            Self::Memory => snapshot().quic_buffer_bytes.rejected,
        }
    }
}

struct Server {
    address: SocketAddr,
    trusted: quinn::ClientConfig,
    untrusted: quinn::ClientConfig,
    listeners: Vec<JoinHandle<()>>,
    lifetime: NetworkLifetime,
}

/// Runs the body in a child where no other test changes the process-wide limits and counters.
fn isolated(test: &str) -> bool {
    if std::env::var_os(CHILD).is_some() {
        return true;
    }
    shoes_test_support::isolated::run_isolated(
        &format!("quic_server::accept_loop_tests::{test}"),
        CHILD,
        "1",
    );
    false
}

pub(super) fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

async fn start(user: User) -> Server {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    let mut attempt = 0;
    let (listeners, lifetime, port) = loop {
        assert!(
            attempt < START_ATTEMPTS,
            "{user:?}: no UDP port stayed free"
        );
        attempt += 1;
        // Another process can take the released port before the listener binds it.
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = socket.local_addr().unwrap().port();
        drop(socket);
        let mut rule = ResolvedRuleConfig::default();
        rule.compile(&mut crate::rules::Compiler::default())
            .unwrap();
        let config = ResolvedServerConfig {
            name: None,
            sniff: false,
            path_permissions: None,
            bind_location: BindLocation::Address(OneOrSome::Some(vec![
                NetLocation::from_ip_addr(LOCALHOST, port).into(),
            ])),
            protocol: user.protocol(),
            transport: Transport::Quic,
            tcp_settings: None,
            quic_settings: Some(ServerQuicConfig {
                certificate_source: None,
                certificate_binding: None,
                key_exchange_groups: Default::default(),
                cert: cert.cert.pem(),
                key: cert.signing_key.serialize_pem(),
                alpn_protocols: NoneOrSome::One("h3".into()),
                client_ca_certs: NoneOrSome::None,
                client_fingerprints: NoneOrSome::None,
                num_endpoints: 1,
            }),
            rules: NoneOrSome::One(rule),
            dns: None,
        };
        let lifetime = NetworkLifetime::default();
        match lifetime
            .scope(start_quic_servers(config, Arc::new(NativeResolver::new())))
            .await
        {
            Ok(listeners) => break (listeners, lifetime, port),
            Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => continue,
            Err(error) => panic!("{user:?}: {error}"),
        }
    };
    Server {
        address: SocketAddr::from(([127, 0, 0, 1], port)),
        trusted: client_config(roots),
        untrusted: client_config(rustls::RootCertStore::empty()),
        listeners,
        lifetime,
    }
}

/// Offers the ALPN protocol that XHTTP over HTTP/3 requires.
pub(super) fn client_config(roots: rustls::RootCertStore) -> quinn::ClientConfig {
    let mut tls = shoes_test_support::tls::client_builder(&[&rustls::version::TLS13])
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let mut config = quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap(),
    ));
    let mut transport = quinn::TransportConfig::default();
    transport.max_idle_timeout(Some(Duration::from_secs(5).try_into().unwrap()));
    config.transport_config(Arc::new(transport));
    config
}

fn dial(config: &quinn::ClientConfig, address: SocketAddr) -> (quinn::Endpoint, quinn::Connecting) {
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(config.clone());
    let connecting = endpoint.connect(address, "localhost").unwrap();
    (endpoint, connecting)
}

async fn admitted(
    config: &quinn::ClientConfig,
    address: SocketAddr,
) -> (quinn::Endpoint, quinn::Connection) {
    let (endpoint, connecting) = dial(config, address);
    let connection = timeout(LIMIT, connecting)
        .await
        .expect("handshake did not complete")
        .expect("connection was refused");
    (endpoint, connection)
}

async fn dial_error(config: &quinn::ClientConfig, address: SocketAddr) -> quinn::ConnectionError {
    let (_endpoint, connecting) = dial(config, address);
    timeout(LIMIT, connecting)
        .await
        .expect("handshake did not end")
        .expect_err("handshake succeeded")
}

pub(super) fn is_refusal(error: &quinn::ConnectionError) -> bool {
    matches!(
        error,
        quinn::ConnectionError::ConnectionClosed(frame)
            if frame.error_code == quinn::TransportErrorCode::CONNECTION_REFUSED
    )
}

/// A server that stops before it has processed the client's last handshake message can only
/// report the closure as a transport error.
fn closed_by_server(error: &quinn::ConnectionError) -> bool {
    match error {
        quinn::ConnectionError::ApplicationClosed(_) => true,
        quinn::ConnectionError::ConnectionClosed(frame) => {
            frame.error_code == quinn::TransportErrorCode::APPLICATION_ERROR
        }
        _ => false,
    }
}

async fn ended(connection: &quinn::Connection) -> quinn::ConnectionError {
    timeout(LIMIT, connection.closed())
        .await
        .expect("connection outlived its listener")
}

async fn settles(reached: impl Fn() -> bool) {
    timeout(LIMIT, async {
        while !reached() {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await
    .expect("state was not reached");
}

impl Server {
    /// Stops the listeners the way a reload does.
    async fn stop(&mut self) {
        for handle in &self.listeners {
            handle.abort();
        }
        for handle in self.listeners.drain(..) {
            let _ = handle.await;
        }
    }

    /// Cancels the remaining drivers and waits for the tasks tracked by the network lifetime.
    async fn retire(self) {
        self.lifetime.cancel();
        timeout(LIMIT, self.lifetime.wait())
            .await
            .expect("a task outlived its listener");
    }
}

#[test]
fn connection_limits_refuse_excess_peers_for_every_user() {
    if !isolated("connection_limits_refuse_excess_peers_for_every_user") {
        return;
    }
    runtime().block_on(async {
        for user in USERS {
            for cap in [Cap::Connections, Cap::Peers] {
                crate::resources::configure(cap.limits()).unwrap();
                let mut server = start(user).await;
                let (first_endpoint, first) = admitted(&server.trusted, server.address).await;
                assert_eq!(snapshot().connections.active, 1, "{user:?} {cap:?}");
                let refusals = cap.refusals();
                let error = dial_error(&server.trusted, server.address).await;
                assert!(is_refusal(&error), "{user:?} {cap:?}: {error}");
                // The second datagram of a ClientHello counts again if it arrives after the refusal.
                assert!(cap.refusals() > refusals, "{user:?} {cap:?}");
                // The refused peer did not take the place of the admitted one.
                assert_eq!(snapshot().connections.active, 1, "{user:?} {cap:?}");
                first.close(0u32.into(), b"done");
                drop((first, first_endpoint));
                settles(|| snapshot().connections.active == 0).await;
                let (next_endpoint, next) = admitted(&server.trusted, server.address).await;
                assert_eq!(snapshot().connections.active, 1, "{user:?} {cap:?}");
                server.stop().await;
                let error = ended(&next).await;
                assert!(closed_by_server(&error), "{user:?} {cap:?}: {error}");
                drop((next, next_endpoint));
                settles(|| snapshot().connections.active == 0).await;
                server.retire().await;
                settles(|| snapshot().quic_buffer_bytes.active == 0).await;
            }
        }
    });
}

#[test]
fn exhausted_quic_memory_refuses_handshakes_for_every_user() {
    if !isolated("exhausted_quic_memory_refuses_handshakes_for_every_user") {
        return;
    }
    runtime().block_on(async {
        for user in USERS {
            crate::resources::configure(Cap::Memory.limits()).unwrap();
            records().take();
            let mut server = start(user).await;
            let refusals = Cap::Memory.refusals();
            let error = dial_error(&server.trusted, server.address).await;
            assert!(is_refusal(&error), "{user:?}: {error}");
            assert!(Cap::Memory.refusals() > refusals, "{user:?}");
            settles(|| snapshot().connections.active == 0).await;
            // The listener keeps admitting once the budget allows a handshake again.
            crate::resources::configure(GlobalLimits::default()).unwrap();
            let (endpoint, connection) = admitted(&server.trusted, server.address).await;
            server.stop().await;
            ended(&connection).await;
            drop((connection, endpoint));
            // XHTTP accepts in its task and logs nothing; release builds drop the debug call.
            let taken = records().take();
            let logs = logged(&taken, user, log::Level::Debug, "QUIC accept failed");
            let expected = user != User::Xhttp && log::STATIC_MAX_LEVEL >= log::LevelFilter::Debug;
            assert_eq!(logs > 0, expected, "{user:?}: {:?}", errors(&taken));
            server.retire().await;
            settles(|| snapshot().quic_buffer_bytes.active == 0).await;
        }
    });
}

#[test]
fn failed_handshake_returns_its_permit_for_every_user() {
    if !isolated("failed_handshake_returns_its_permit_for_every_user") {
        return;
    }
    runtime().block_on(async {
        // One permit makes the next peer prove that the failed one returned its own.
        crate::resources::configure(Cap::Connections.limits()).unwrap();
        for user in USERS {
            records().take();
            let mut server = start(user).await;
            let error = dial_error(&server.untrusted, server.address).await;
            assert!(
                !is_refusal(&error),
                "{user:?}: the peer was refused instead of failing its handshake: {error}"
            );
            settles(|| snapshot().connections.active == 0).await;
            let (endpoint, connection) = admitted(&server.trusted, server.address).await;
            server.stop().await;
            ended(&connection).await;
            drop((connection, endpoint));
            // XHTTP accepts in its task and logs nothing.
            let taken = records().take();
            let failures = logged(
                &taken,
                user,
                log::Level::Error,
                "Connection ended with error",
            );
            assert_eq!(
                failures != 0,
                user != User::Xhttp,
                "{user:?}: {:?}",
                errors(&taken)
            );
            server.retire().await;
            settles(|| snapshot().quic_buffer_bytes.active == 0).await;
        }
    });
}

#[test]
fn shutdown_cancels_live_connections_for_every_user() {
    if !isolated("shutdown_cancels_live_connections_for_every_user") {
        return;
    }
    runtime().block_on(async {
        crate::resources::configure(GlobalLimits {
            max_connections: Some(2),
            ..GlobalLimits::default()
        })
        .unwrap();
        for user in USERS {
            records().take();
            let mut server = start(user).await;
            let (first_endpoint, first) = admitted(&server.trusted, server.address).await;
            let (second_endpoint, second) = admitted(&server.trusted, server.address).await;
            assert_eq!(snapshot().connections.active, 2, "{user:?}");
            server.stop().await;
            for connection in [&first, &second] {
                let error = ended(connection).await;
                assert!(closed_by_server(&error), "{user:?}: {error}");
            }
            settles(|| snapshot().connections.active == 0).await;
            // The handlers were cancelled, not left to end on their own.
            let taken = records().take();
            for message in ["Connection ended with error", "Authentication timeout"] {
                let count = taken
                    .iter()
                    .filter(|(_, level, text)| {
                        *level == log::Level::Error && text.starts_with(message)
                    })
                    .count();
                assert_eq!(count, 0, "{user:?} {message}: {:?}", errors(&taken));
            }
            drop((first, second, first_endpoint, second_endpoint));
            server.retire().await;
            settles(|| snapshot().quic_buffer_bytes.active == 0).await;
        }
    });
}
