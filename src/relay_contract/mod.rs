use std::cell::RefCell;
use std::io;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep, timeout};

use crate::address::{NetLocation, NetLocationMask, ResolvedLocation};
use crate::async_stream::{AsyncMessageStream, AsyncStream};
use crate::client_proxy_chain::{ClientChainGroup, ClientProxyChain, InitialHopEntry};
use crate::client_proxy_selector::{ClientProxySelector, ConnectAction, ConnectRule};
use crate::control::catalog::RuleDescription;
use crate::control::flows::{FlowContext, FlowRegistry};
use crate::resolver::{NativeResolver, Resolver};
use crate::resources::Budget;
use crate::tcp::ingress::tests::{FakeTcpCase, TARGET};
use crate::tcp::proxy_connector::ProxyConnector;
use crate::tcp::socket_connector::SocketConnector;
use crate::tcp::tcp_handler::{TcpClientSetupResult, TcpServerHandler};

mod peer;
use peer::Peer;

#[derive(Clone, Copy, Debug, PartialEq)]
enum Path {
    Socks,
    Http,
    Tuic,
    Hy2,
    H2,
    Mux,
    Any,
    Naive,
    #[cfg(unix)]
    Stack,
}
#[derive(Clone, Copy, Debug, PartialEq)]
enum Limit {
    Shared,
    Separate,
    IncludesDial,
}
#[derive(Clone, Copy, Debug, PartialEq)]
enum Reply {
    Socks(u8),
    Status(u16),
    Hy(&'static str),
    Ack(&'static str),
    Fin,
    Reject,
    Reset,
    Silent,
}
#[derive(Clone, Copy, Debug)]
struct Contract {
    path: Path,
    seconds: u64,
    limit: Limit,
    replies: [Reply; 4],
    after_sniff: Reply,
    endings: [Reply; 3],
    watches_reset: bool,
    late_upload: bool,
}
use Limit::*;
use Path::*;
use Reply::{Ack, Fin, Hy, Reject, Reset, Silent, Status};

const OK: Reply = Status(200);
const EOF: [Reply; 3] = [Silent; 3];
// Endings cover post-sniff failure, prefix failure and copy cancellation.
// The differing time budgets appear incidental, including the stack's dial allowance.
macro_rules! row {
    ($name:ident,$path:ident,$seconds:literal,$limit:ident,$replies:expr,$after_sniff:expr,$endings:expr,$reset:literal,$upload:literal) => {
        Contract {
            path: $path,
            seconds: $seconds,
            limit: $limit,
            replies: $replies,
            after_sniff: $after_sniff,
            endings: $endings,
            watches_reset: $reset,
            late_upload: $upload,
        }
    };
}
macro_rules! declare_contracts {
    ($($(#[$meta:meta])? row!($name:ident,$path:ident,$($args:tt)*),)*) => {
        #[rustfmt::skip]
        const CONTRACTS:&[Contract]=&[
            $($(#[$meta])? row!($name,$path,$($args)*)),*
        ];
        macro_rules! register_contract_paths {
            () => {$($(#[$meta])? path_tests!($name,$path);)*};
        }
    };
}
declare_contracts! {
    // Replies cover success, block, refusal and timeout. HTTP/1's silent failures appear incidental.
    row!(socks5,Socks,60,Shared,[Reply::Socks(0),Reply::Socks(2),Reply::Socks(5),Reply::Socks(1)],Reply::Socks(0),EOF,false,true),
    row!(connect,Http,60,Shared,[OK,Silent,Silent,Silent],OK,EOF,false,true),
    // TUIC has no CONNECT acknowledgement.
    row!(tuic,Tuic,60,Shared,[Silent;4],Silent,EOF,false,true),
    row!(hysteria2,Hy2,60,Separate,[Hy(""),Hy("connection blocked"),Hy("connection failed"),Hy("connection timed out")],Hy(""),EOF,false,true),
    // HTTP/2 observes RST_STREAM during dial and signals failure by reset after committing 200.
    row!(http2_connect,H2,60,Shared,[OK,Status(403),Status(502),Status(504)],OK,[Reset;3],true,true),
    // Lazy status preserves a policy rejection after sniffing. Dial errors instead reset the stream.
    row!(h2mux,Mux,60,Separate,[Silent,Reject,Reset,Reset],Silent,[Reject,Reset,Silent],false,true),
    // AnyTLS v2 sends a complete SYNACK. FIN retires both directions, as in mihomo.
    row!(anytls,Any,30,Separate,[Ack(""),Ack("blocked by rules: 203.0.113.1:443"),Ack("connect failed: refused"),Ack("connect failed: AnyTLS stream setup timed out")],Ack(""),[Fin;3],false,false),
    // Hyper upgrades before route selection.
    row!(naive,Naive,60,Separate,[OK;4],OK,EOF,false,true),
    // Duplex EOF represents drop. The stack test separately requires a reset on TUN and WireGuard.
    #[cfg(unix)]
    row!(stack,Stack,30,IncludesDial,[Silent;4],Silent,EOF,false,true),
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Case {
    Success,
    Block,
    Refused,
    Timeout,
    Dns,
    StallEarly,
    StallPrefix,
    Slow,
    DialSlow,
    Cancel,
    ResetDial,
    CancelPrefix,
    CancelEarly,
    Reverse,
}
impl Case {
    fn index(self) -> usize {
        match self {
            Self::Block => 1,
            Self::Refused => 2,
            Self::Timeout => 3,
            _ => 0,
        }
    }
    fn banner(self) -> Vec<u8> {
        if matches!(self, Self::Slow | Self::CancelEarly | Self::StallEarly) {
            vec![42; 5 * 1024 * 1024]
        } else {
            b"early".to_vec()
        }
    }
}

// A current-thread runtime isolates permit counts from concurrently running tests.
thread_local! { static LOCAL: RefCell<Option<Arc<Budget>>> = const { RefCell::new(None) }; }
pub(crate) fn stream_budget() -> Option<Arc<Budget>> {
    LOCAL.with_borrow(Clone::clone)
}

#[derive(Debug)]
struct Socket {
    case: Case,
    stream: Mutex<Option<DuplexStream>>,
    dialing: Arc<tokio::sync::Notify>,
}
#[async_trait::async_trait]
impl SocketConnector for Socket {
    async fn connect(
        &self,
        _: &Arc<dyn Resolver>,
        _: &ResolvedLocation,
    ) -> io::Result<Box<dyn AsyncStream>> {
        self.dialing.notify_one();
        match self.case {
            Case::Refused => {
                return Err(io::Error::new(io::ErrorKind::ConnectionRefused, "refused"));
            }
            Case::Timeout | Case::ResetDial => return std::future::pending().await,
            Case::DialSlow => sleep(Duration::from_secs(18)).await,
            _ => {}
        }
        let stream = self
            .stream
            .lock()
            .unwrap()
            .take()
            .ok_or_else(|| io::Error::new(io::ErrorKind::ConnectionRefused, "refused"))?;
        if matches!(self.case, Case::Success | Case::Reverse | Case::Cancel) {
            return Ok(Box::new(
                crate::async_stream::test_streams::FlushGatedStream::new(stream),
            ));
        }
        Ok(Box::new(stream))
    }
    async fn connect_udp_bidirectional(
        &self,
        _: &Arc<dyn Resolver>,
        _: ResolvedLocation,
    ) -> io::Result<Box<dyn AsyncMessageStream>> {
        unreachable!()
    }
    fn bind_interface(&self) -> Option<&str> {
        None
    }
}

#[derive(Debug)]
struct Banner(NetLocation, Case);
#[async_trait::async_trait]
impl ProxyConnector for Banner {
    fn proxy_location(&self) -> &NetLocation {
        &self.0
    }
    fn supports_udp(&self) -> bool {
        false
    }
    async fn setup_tcp_stream(
        &self,
        client_stream: Box<dyn AsyncStream>,
        _: &ResolvedLocation,
    ) -> io::Result<TcpClientSetupResult> {
        Ok(TcpClientSetupResult {
            client_stream,
            early_data: Some(self.1.banner()),
        })
    }
    async fn setup_udp_bidirectional(
        &self,
        _: Box<dyn AsyncStream>,
        _: ResolvedLocation,
    ) -> io::Result<Box<dyn AsyncMessageStream>> {
        unreachable!()
    }
}

fn selector(socket: Socket, registry: Arc<FlowRegistry>, sniff: bool) -> Arc<ClientProxySelector> {
    let case = socket.case;
    let hop = InitialHopEntry::Proxy {
        socket: Arc::new(socket),
        proxy: Box::new(Banner(NetLocation::from_str(TARGET, None).unwrap(), case)),
    };
    let group = ClientChainGroup::new(vec![ClientProxyChain::new(vec![hop], vec![])])
        .with_description(Some(Arc::new(RuleDescription {
            payload: "all".into(),
            proxy: "test".into(),
            context: Some(Arc::new(FlowContext {
                registry,
                generation: 1,
                inbound: "test".into(),
                scope: "root".into(),
                protocol: "test".into(),
            })),
        })));
    let action = if case == Case::Block {
        ConnectAction::Block
    } else {
        ConnectAction::new_allow(None, group)
    };
    Arc::new(
        ClientProxySelector::new(vec![ConnectRule::new(
            vec![
                NetLocationMask::from("sniff.example").unwrap(),
                NetLocationMask::ANY,
            ],
            action,
        )])
        .with_sniff(sniff),
    )
}

async fn dns(path: Path) {
    let mut tasks = JoinSet::new();
    let c = CONTRACTS.iter().find(|c| c.path == path).unwrap();
    for coalesced in [false, true] {
        if coalesced && !matches!(path, Socks | Http | Tuic | Hy2) {
            continue;
        }
        let (selector, resolver, target, query) = FakeTcpCase::Dns.fixture(&mut tasks).await;
        let count: u16 = if coalesced { 900 } else { 4 };
        let mut batch = Vec::new();
        for id in 0..count {
            let mut q = query.clone();
            q[2..4].copy_from_slice(&id.to_be_bytes());
            batch.extend(q);
        }
        // QUIC request readers cannot coalesce more than their header buffers.
        let n = match path {
            Tuic => 1015,
            Hy2 => 8160,
            _ => batch.len(),
        }
        .min(batch.len());
        if coalesced {
            assert!((30 * 1024..32 * 1024).contains(&batch.len()));
        }
        let split = if coalesced { n } else { 0 };
        let mut peer = Peer::with_prefix(
            path,
            target,
            selector,
            resolver,
            batch[..split].to_vec(),
            65536,
        )
        .await;
        peer.reply(c.replies[0]).await;
        if split < batch.len() {
            peer.send(&batch[split..]).await;
        }
        peer.fin().await;
        let mut bytes = peer.payload_to_end().await;
        let mut remaining = bytes.as_mut_slice();
        for id in 0..count {
            let n = u16::from_be_bytes(remaining[..2].try_into().unwrap()) as usize + 2;
            let (response, tail) = remaining.split_at_mut(n);
            assert_eq!(&response[2..4], &id.to_be_bytes());
            response[2..4].copy_from_slice(&71u16.to_be_bytes());
            FakeTcpCase::Dns.assert_reply(response);
            remaining = tail;
        }
        assert!(remaining.is_empty());
        peer.finish().await;
    }
}

// Only a synthetic prefix can exceed both the QUIC reader and the local DNS buffer.
#[tokio::test(start_paused = true)]
async fn oversized_quic_dns_prefix_expires_at_dns_frame_deadline() {
    for path in [Tuic, Hy2] {
        let mut tasks = JoinSet::new();
        let (selector, resolver, target, query) = FakeTcpCase::Dns.fixture(&mut tasks).await;
        let start = Instant::now();
        let mut peer =
            Peer::with_prefix(path, target, selector, resolver, query.repeat(1100), 8192).await;
        if path == Hy2 {
            peer.reply(Hy("")).await;
        }
        timeout(Duration::from_secs(31), peer.end(Silent))
            .await
            .unwrap();
        assert_eq!(start.elapsed().as_secs(), 30);
        peer.finish().await;
    }
}

async fn exercise(c: Contract, case: Case, sniff: bool) {
    let path = c.path;
    if case == Case::Dns {
        return dns(path).await;
    }
    let registry = Arc::new(FlowRegistry::default());
    let dialing = Arc::new(tokio::sync::Notify::new());
    let (stream, mut target) = duplex(1);
    let socket = Socket {
        case,
        stream: Mutex::new(Some(stream)),
        dialing: dialing.clone(),
    };
    let start = Instant::now();
    let mut peer = Peer::open(
        path,
        NetLocation::from_str(TARGET, None).unwrap(),
        selector(socket, registry.clone(), sniff),
        Arc::new(NativeResolver::new()),
    )
    .await;
    let reply = if sniff {
        c.after_sniff
    } else {
        c.replies[case.index()]
    };
    peer.reply(reply).await;
    let prefix = crate::sniff::tests::hello(&rustls::version::TLS13, true);
    if sniff {
        peer.send(&prefix).await;
    }
    if case != Case::Block {
        dialing.notified().await;
    }
    if case == Case::ResetDial {
        assert!(registry.snapshot(0).connections.is_empty());
        peer.reset().await;
        peer.finish().await;
        if c.watches_reset {
            assert!(start.elapsed() < Duration::from_secs(1));
        } else {
            assert_eq!(start.elapsed().as_secs(), c.seconds);
        }
        return;
    }
    if case.index() != 0 {
        let end = if c.endings[0] == Reject {
            c.replies[case.index()]
        } else if sniff || c.endings[0] == Fin {
            c.endings[0]
        } else {
            Silent
        };
        peer.end(end).await;
        if case == Case::Timeout {
            assert_eq!(start.elapsed().as_secs(), c.seconds);
        }
    } else {
        let pause = Duration::from_secs(c.seconds * 3 / 5);
        if case == Case::Slow {
            sleep(pause).await;
        }
        if case == Case::StallEarly {
            sleep(Duration::from_secs(c.seconds + 1)).await;
            assert!(registry.snapshot(0).connections.is_empty());
            assert!(target.read_u8().await.is_err());
            if path == Any {
                let (cmd, data) = peer.read_frame(2).await;
                assert_eq!(cmd, 2);
                assert!(data.iter().all(|b| *b == 42));
            }
            peer.drain_end(c.endings[1], true).await;
        } else if case == Case::CancelEarly {
            if path == Any {
                peer.expect(&[2, 0, 0, 0, 2, 255, 255]).await;
            }
            peer.expect(&[42]).await;
            assert_eq!(registry.snapshot(0).connections.len(), 1);
            registry.cancel_all();
            timeout(Duration::from_secs(1), async {
                assert!(target.read_u8().await.is_err());
                while !registry.snapshot(0).connections.is_empty() {
                    sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .unwrap();
            // A full queue may lose FIN if even the cancellation grace period expires.
            if path == Any {
                sleep(Duration::from_millis(300)).await;
                peer.expect(&vec![42; 65534]).await;
            }
            peer.drain_end(c.endings[1], true).await;
        } else {
            let banner = case.banner();
            let received = peer.receive(banner.len()).await;
            assert!(received == banner, "invalid early data");
            assert_eq!(registry.snapshot(0).connections.len(), 1);
            if case == Case::Slow || case == Case::DialSlow {
                sleep(pause).await;
            }
            if case == Case::StallPrefix {
                sleep(Duration::from_secs(c.seconds + 1)).await;
                assert!(registry.snapshot(0).connections.is_empty());
            }
            if case == Case::CancelPrefix {
                registry.cancel_all();
                timeout(Duration::from_secs(1), async {
                    while !registry.snapshot(0).connections.is_empty() {
                        sleep(Duration::from_millis(5)).await;
                    }
                })
                .await
                .unwrap();
            }
            if matches!(case, Case::CancelPrefix | Case::StallPrefix)
                || (case == Case::Slow && c.limit != Separate)
                || case == Case::DialSlow
            {
                let mut delivered = Vec::new();
                target.read_to_end(&mut delivered).await.unwrap();
                assert_eq!(delivered, prefix[..1]);
                peer.end(c.endings[1]).await;
            } else {
                if sniff {
                    let mut actual = vec![0; prefix.len()];
                    target.read_exact(&mut actual).await.unwrap();
                    assert_eq!(actual, prefix);
                }
                if case == Case::Cancel {
                    peer.send(b"x").await;
                    assert_eq!(target.read_u8().await.unwrap(), b'x');
                    registry.cancel_all();
                    timeout(Duration::from_secs(1), peer.end(c.endings[2]))
                        .await
                        .unwrap();
                    assert!(target.read_u8().await.is_err());
                } else {
                    let reverse = case == Case::Reverse;
                    for upload in [!reverse, reverse] {
                        if upload {
                            peer.send(b"tail").await;
                            peer.fin().await;
                            let mut actual = vec![];
                            target.read_to_end(&mut actual).await.unwrap();
                            // AnyTLS retires the stream on outgoing FIN, losing a later upload.
                            if reverse && !c.late_upload {
                                assert!(actual.is_empty());
                            } else {
                                assert_eq!(actual, b"tail");
                            }
                        } else {
                            let ((), read) = tokio::join!(
                                async {
                                    target.write_all(b"later").await.unwrap();
                                    target.shutdown().await.unwrap();
                                },
                                peer.payload_to_end()
                            );

                            assert_eq!(read, b"later");
                        }
                    }
                }
            }
        }
    }
    peer.finish().await;
    assert!(registry.snapshot(0).connections.is_empty());
    if case.index() == 0 {
        assert!(target.write_all(b"x").await.is_err());
    }
}

struct Clear;
impl Drop for Clear {
    fn drop(&mut self) {
        LOCAL.set(None);
    }
}

async fn check(c: Contract, case: Case, sniff: bool) {
    eprintln!("{:?} {case:?} sniff={sniff}", c.path);
    let budget = Arc::new(Budget::new(None));
    let _clear = Clear;
    LOCAL.set(Some(budget.clone()));
    timeout(Duration::from_secs(100), exercise(c, case, sniff))
        .await
        .unwrap();
    let counts = budget.snapshot();
    if !matches!(c.path, Tuic | Hy2) {
        assert!(counts.peak > 0);
    }
    assert_eq!(counts.active, 0);
}

macro_rules! path_tests {
    ($name:ident,$path:ident) => {
        mod $name {
            use super::*;

            fn contract() -> Contract {
                *CONTRACTS.iter().find(|c| c.path == $path).unwrap()
            }

            #[tokio::test(start_paused = true)]
            async fn replies() {
                for sniff in [false, true] {
                    for case in [Case::Success, Case::Block, Case::Refused, Case::Timeout] {
                        check(contract(), case, sniff).await;
                    }
                }
            }

            #[tokio::test(start_paused = true)]
            async fn deadlines() {
                let c = contract();
                check(c, Case::Slow, true).await;
                check(c, Case::StallPrefix, true).await;
                check(c, Case::StallEarly, true).await;
                if c.limit == IncludesDial {
                    check(c, Case::DialSlow, true).await;
                }
            }

            #[tokio::test(start_paused = true)]
            async fn pipelined_dns() {
                check(contract(), Case::Dns, false).await;
            }

            #[tokio::test(start_paused = true)]
            async fn upstream_half_close() {
                check(contract(), Case::Reverse, true).await;
            }

            #[tokio::test(start_paused = true)]
            async fn controller_close() {
                for case in [Case::Cancel, Case::CancelPrefix, Case::CancelEarly] {
                    check(contract(), case, true).await;
                }
            }

            #[tokio::test(start_paused = true)]
            async fn reset_during_dial() {
                check(contract(), Case::ResetDial, true).await;
            }
        }
    };
}

register_contract_paths!();

#[cfg(target_os = "linux")]
#[tokio::test]
async fn plain_tcp_splices() {
    use tokio::net::{TcpListener, TcpStream};
    timeout(Duration::from_secs(5), async {
        let inbound = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let outbound = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut peer = TcpStream::connect(inbound.local_addr().unwrap())
            .await
            .unwrap();
        let server = inbound.accept().await.unwrap().0;
        let resolver = Arc::new(NativeResolver::new());
        let selector = crate::tcp_factory::tcp_client_handler_factory::create_test_selector(
            vec![crate::config::ResolvedRuleConfig::default()],
            resolver.clone(),
        )
        .unwrap();
        let handler = crate::http_handler::HttpTcpServerHandler::new(
            None,
            Arc::new(selector),
            resolver.clone(),
        );
        crate::splice::TEST_SPLICED_BYTES.set(0);
        let task = tokio::spawn(crate::tcp::tcp_server::process_stream(
            server,
            Arc::new(handler),
            resolver,
        ));
        let addr = outbound.local_addr().unwrap();
        peer.write_all(format!("CONNECT {addr} HTTP/1.1\r\nHost: {addr}\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let mut target = outbound.accept().await.unwrap().0;
        let ok = b"HTTP/1.1 200 Connection established\r\n\r\n";
        let mut reply = vec![0; ok.len()];
        peer.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, ok);
        // Each burst starts with a buffered read of up to 16 KiB before splice.
        for byte in [1, 2] {
            let payload = vec![byte; 64 * 1024];
            crate::splice::TEST_SPLICED_BYTES.set(0);
            let ((), bytes) = tokio::join!(
                async {
                    peer.write_all(&payload).await.unwrap();
                    peer.shutdown().await.unwrap();
                },
                async {
                    let mut bytes = vec![];
                    target.read_to_end(&mut bytes).await.unwrap();
                    bytes
                }
            );
            assert!(bytes == payload, "wrong payload in direction {byte}");
            assert!(
                crate::splice::TEST_SPLICED_BYTES.get() > 0,
                "no splice in direction {byte}"
            );
            std::mem::swap(&mut peer, &mut target);
        }
        task.await.unwrap().unwrap();
    })
    .await
    .unwrap();
}

#[cfg(unix)]
#[tokio::test(start_paused = true)]
async fn stack_errors_request_reset() {
    use crate::ip_stack::{
        tcp_conn::{TcpConnection, TcpConnectionControl},
        wake::Wake,
    };
    for case in [
        Case::Block,
        Case::Refused,
        Case::Timeout,
        Case::Cancel,
        Case::CancelEarly,
        Case::CancelPrefix,
        Case::Slow,
        Case::DialSlow,
    ] {
        let prefix = matches!(case, Case::CancelPrefix | Case::DialSlow);
        let control = Arc::new(TcpConnectionControl::new(32, 4096));
        let (wake, _rx) = Wake::new().unwrap();
        let connection = TcpConnection::new(control.clone(), wake);
        if prefix {
            let hello = crate::sniff::tests::hello(&rustls::version::TLS13, true);
            assert_eq!(control.enqueue_recv_data(&hello), hello.len());
        }
        let registry = Arc::new(FlowRegistry::default());
        let (stream, _target) = duplex(32);
        let socket = Socket {
            case,
            stream: Mutex::new(Some(stream)),
            dialing: Arc::default(),
        };
        let relay = crate::tun::handle_tcp_connection(
            connection,
            NetLocation::from_str(TARGET, None).unwrap(),
            selector(socket, registry.clone(), prefix),
            Arc::new(NativeResolver::new()),
            None,
        );
        tokio::pin!(relay);
        if matches!(case, Case::Cancel | Case::CancelEarly | Case::CancelPrefix) {
            assert!(futures::poll!(&mut relay).is_pending());
            assert_eq!(registry.snapshot(0).connections.len(), 1);
            registry.cancel_all();
        }
        let start = Instant::now();
        let result = timeout(Duration::from_secs(32), relay).await.unwrap();
        if matches!(case, Case::Slow | Case::DialSlow) {
            assert_eq!(start.elapsed().as_secs(), 30);
        }
        if matches!(case, Case::CancelEarly | Case::CancelPrefix) {
            assert!(start.elapsed() < Duration::from_secs(1));
        }
        assert_eq!(
            result.is_err(),
            matches!(
                case,
                Case::Refused
                    | Case::Timeout
                    | Case::Slow
                    | Case::DialSlow
                    | Case::CancelEarly
                    | Case::CancelPrefix
            )
        );
        assert!(control.should_abort());
        assert!(registry.snapshot(0).connections.is_empty());
    }
}

#[tokio::test]
async fn quic_rejections_finish_and_release_admission() {
    timeout(Duration::from_secs(10), async {
        for path in [Tuic, Hy2] {
            let (server, client) = crate::quic_endpoint::test_endpoints();
            let (peer, accepted) = tokio::join!(
                client
                    .connect(server.local_addr().unwrap(), "localhost")
                    .unwrap(),
                async { server.accept().await.unwrap().await.unwrap() }
            );
            let peer = peer.unwrap();
            let selector = crate::tcp::ingress::tests::failure_selector(false, true);
            let resolver = Arc::new(NativeResolver::new());
            let budget = Arc::new(Budget::new(Some(1)));
            let _clear = Clear;
            LOCAL.set(Some(budget.clone()));
            let task = tokio::spawn(async move {
                if path == Tuic {
                    crate::tuic::server::contract_loop(accepted, selector, resolver).await
                } else {
                    crate::hysteria2::server::run_tcp_loop(accepted, selector, resolver).await
                }
            });
            for _ in 0..2 {
                let (mut send, mut recv) = peer.open_bi().await.unwrap();
                if path == Tuic {
                    send.write_all(&[5, 1, 1, 203, 0, 113, 1, 1, 187])
                        .await
                        .unwrap();
                } else {
                    let mut request = vec![0x44, 1, TARGET.len() as u8];
                    request.extend(TARGET.as_bytes());
                    request.push(0);
                    send.write_all(&request).await.unwrap();
                }
                send.finish().unwrap();
                let reply = recv.read_to_end(128).await.unwrap();
                if path == Tuic {
                    assert!(reply.is_empty());
                } else {
                    assert_eq!(&reply[..20], b"\x01\x12connection blocked");
                    assert_eq!(reply.len(), 21 + reply[20] as usize);
                }
                loop {
                    let released = budget.released();
                    if budget.snapshot().active == 0 {
                        break;
                    }
                    released.await;
                }
            }
            assert_eq!(budget.snapshot().peak, 1);
            assert_eq!(budget.snapshot().rejected, 0);
            peer.close(0u32.into(), b"");
            task.await.unwrap().unwrap();
        }
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn http2_reset_before_response_cancels_dial() {
    timeout(Duration::from_secs(4), async {
        let _clear = Clear;
        let budget = Arc::new(Budget::new(Some(1)));
        LOCAL.set(Some(budget.clone()));
        let dialing = Arc::new(tokio::sync::Notify::new());
        let socket = Socket {
            case: Case::ResetDial,
            stream: Mutex::new(None),
            dialing: dialing.clone(),
        };
        let (client, server) = duplex(8192);
        let server = tokio::spawn(crate::http2::server::serve(
            Box::new(server),
            None,
            selector(socket, Arc::default(), false),
            Arc::new(NativeResolver::new()),
        ));
        let mut session = crate::http2::client::H2ClientSession::new(Box::new(client))
            .await
            .unwrap();
        let req = http::Request::builder()
            .method(http::Method::CONNECT)
            .uri(TARGET)
            .body(())
            .unwrap();
        tokio::select! {
            _=session.open(req)=>panic!("unexpected response during dial"),
            _=dialing.notified()=>{}
        }
        assert_eq!(budget.snapshot().active, 1);
        timeout(Duration::from_secs(1), async {
            while budget.snapshot().active != 0 {
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        server.abort();
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn anytls_partial_synack_survives_controller_close() {
    timeout(Duration::from_secs(4), async {
        let _clear = Clear;
        LOCAL.set(Some(Arc::new(Budget::new(None))));
        let registry = Arc::new(FlowRegistry::default());
        let (stream, mut target) = duplex(8);
        let socket = Socket {
            case: Case::Success,
            stream: Mutex::new(Some(stream)),
            dialing: Arc::default(),
        };
        let destination = NetLocation::from_str(TARGET, None).unwrap();
        let mut peer = Peer::with_prefix(
            Any,
            destination,
            selector(socket, registry.clone(), false),
            Arc::new(NativeResolver::new()),
            vec![],
            4,
        )
        .await;
        peer.expect(&[7]).await;
        assert_eq!(registry.snapshot(0).connections.len(), 1);
        registry.cancel_all();
        assert!(
            timeout(Duration::from_secs(1), target.read_u8())
                .await
                .unwrap()
                .is_err()
        );
        peer.expect(&[0, 0, 0, 2, 0, 0]).await;
        peer.end(Fin).await;
        // A second SYN must still be decodable on the same carrier.
        peer.frame(1, 3, &[]).await;
        peer.frame(2, 3, &[1, 203, 0, 113, 2, 1, 187]).await;
        assert_eq!(
            peer.read_frame(3).await,
            (7, b"connect failed: refused".to_vec())
        );
        assert_eq!(peer.read_frame(3).await, (3, vec![]));
        peer.finish().await;
    })
    .await
    .unwrap();
}
