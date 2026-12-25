use std::io;
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};

use crate::address::{Address, NetLocation};
use crate::async_stream::{
    AsyncFlushMessage, AsyncMessageStream, AsyncPing, AsyncReadMessage, AsyncReadSessionMessage,
    AsyncReadSourcedMessage, AsyncReadTargetedMessage, AsyncSessionMessageStream,
    AsyncShutdownMessage, AsyncStream, AsyncTargetedMessageStream, AsyncWriteMessage,
    AsyncWriteSessionMessage, AsyncWriteSourcedMessage, AsyncWriteTargetedMessage,
    MessageSessionId,
};
use crate::control::flows::{FlowCounters, FlowEntry, FlowMetadata};

type Calls = Arc<Mutex<Vec<&'static str>>>;

const SESSION: MessageSessionId = 7;

fn address(port: u16) -> Option<SocketAddr> {
    Some(format!("127.0.0.1:{port}").parse().unwrap())
}

fn location(host: &str) -> NetLocation {
    NetLocation::new(Address::Hostname(host.into()), 443)
}

fn pinned<X: ?Sized + Unpin>(stream: &mut X) -> Pin<&mut X> {
    Pin::new(stream)
}

fn cx() -> Context<'static> {
    Context::from_waker(Waker::noop())
}

// Unwraps a finished poll, since io::Error cannot be compared.
fn ready<T>(poll: Poll<io::Result<T>>) -> T {
    match poll {
        Poll::Ready(Ok(value)) => value,
        Poll::Ready(Err(error)) => panic!("poll failed: {error}"),
        Poll::Pending => panic!("poll stayed pending"),
    }
}

// The forwarding macro cannot see the trait declarations, so this test reads them from the
// module's source and expects the recorder to see a call for each method a trait declares.
fn declared_traits() -> Vec<(String, Vec<String>)> {
    let source = include_str!("../async_stream.rs");
    let code = source
        .lines()
        // Drops comments, which may name traits and methods.
        .map(|line| line.split("//").next().unwrap())
        .collect::<Vec<_>>()
        .join("\n");
    let mut traits = Vec::new();
    let mut rest = code.as_str();
    while let Some(start) = rest.find("trait ") {
        let after = &rest[start + "trait ".len()..];
        rest = after;
        let name = identifier(after);
        let Some(open) = after.find('{') else {
            break;
        };
        // Skips words before a brace that do not declare a trait.
        if name.is_empty()
            || !after[name.len()..open].chars().all(|c| {
                c.is_alphanumeric() || c == '_' || c.is_whitespace() || matches!(c, ':' | '+')
            })
        {
            continue;
        }
        let mut depth = 0;
        let end = after[open..]
            .char_indices()
            .find_map(|(i, c)| match c {
                '{' => {
                    depth += 1;
                    None
                }
                '}' => {
                    depth -= 1;
                    (depth == 0).then_some(i)
                }
                _ => None,
            })
            .expect("unclosed trait body");
        let body = &after[open..open + end];
        rest = &after[open + end..];
        let methods = body
            .match_indices("fn ")
            .map(|(i, _)| identifier(&body[i + "fn ".len()..]))
            .filter(|method| !method.is_empty())
            .collect();
        traits.push((name, methods));
    }
    traits
}

fn identifier(text: &str) -> String {
    text.chars()
        .take_while(|c| c.is_alphanumeric() || *c == '_')
        .collect()
}

fn declared_methods(trait_name: &str) -> Vec<String> {
    let (_, mut methods) = declared_traits()
        .into_iter()
        .find(|(name, _)| name == trait_name)
        .unwrap_or_else(|| panic!("trait {trait_name} is not declared"));
    methods.sort();
    // plain_tcp is declared on Linux only.
    #[cfg(not(target_os = "linux"))]
    methods.retain(|method| method != "plain_tcp");
    methods
}

fn names(calls: &Calls) -> Vec<String> {
    let mut names: Vec<String> = calls
        .lock()
        .unwrap()
        .iter()
        .map(|name| name.to_string())
        .collect();
    names.sort();
    names
}

// Implements every stream trait and notes the name of each method that runs. Answers differ
// from the trait defaults.
struct Recorder {
    calls: Calls,
    tcp: Arc<TcpStream>,
    flow: Arc<FlowEntry>,
}

impl Recorder {
    fn new(calls: Calls, tcp: Arc<TcpStream>) -> Self {
        Self {
            calls,
            tcp,
            flow: Arc::new(FlowEntry {
                id: "forwarding".into(),
                generation: 1,
                start: String::new(),
                metadata: FlowMetadata::default(),
                chains: vec![],
                rule_payload: String::new(),
                counters: FlowCounters::default(),
                cancel: tokio_util::sync::CancellationToken::new(),
                notes: None,
            }),
        }
    }

    fn note(&self, method: &'static str) {
        self.calls.lock().unwrap().push(method);
    }
}

// The byte methods are not forwarded here and only satisfy the supertraits.
impl AsyncRead for Recorder {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}

impl AsyncWrite for Recorder {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncPing for Recorder {
    fn supports_ping(&self) -> bool {
        self.note("supports_ping");
        true
    }

    fn poll_write_ping(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<bool>> {
        self.note("poll_write_ping");
        Poll::Ready(Ok(true))
    }
}

impl AsyncReadMessage for Recorder {
    fn read_message_eof_on_empty(&self) -> bool {
        self.note("read_message_eof_on_empty");
        false
    }

    fn poll_read_message(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.note("poll_read_message");
        Poll::Ready(Ok(()))
    }
}

impl AsyncWriteMessage for Recorder {
    fn poll_write_message(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &[u8],
    ) -> Poll<io::Result<()>> {
        self.note("poll_write_message");
        Poll::Ready(Ok(()))
    }
}

impl AsyncFlushMessage for Recorder {
    fn poll_flush_message(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.note("poll_flush_message");
        Poll::Ready(Ok(()))
    }
}

impl AsyncShutdownMessage for Recorder {
    fn poll_shutdown_message(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.note("poll_shutdown_message");
        Poll::Ready(Ok(()))
    }
}

impl AsyncReadTargetedMessage for Recorder {
    fn targeted_eof_on_empty(&self) -> bool {
        self.note("targeted_eof_on_empty");
        false
    }

    fn poll_read_targeted_message(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<NetLocation>> {
        self.note("poll_read_targeted_message");
        Poll::Ready(Ok(location("read.example")))
    }
}

impl AsyncWriteTargetedMessage for Recorder {
    fn poll_write_targeted_message(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &[u8],
        _: &NetLocation,
    ) -> Poll<io::Result<()>> {
        self.note("poll_write_targeted_message");
        Poll::Ready(Ok(()))
    }
}

impl AsyncReadSourcedMessage for Recorder {
    fn poll_read_sourced_message(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<SocketAddr>> {
        self.note("poll_read_sourced_message");
        Poll::Ready(Ok(address(3).unwrap()))
    }
}

impl AsyncWriteSourcedMessage for Recorder {
    fn supports_hostname_source(&self) -> bool {
        self.note("supports_hostname_source");
        false
    }

    fn poll_write_sourced_message(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &[u8],
        _: &NetLocation,
    ) -> Poll<io::Result<()>> {
        self.note("poll_write_sourced_message");
        Poll::Ready(Ok(()))
    }
}

impl AsyncReadSessionMessage for Recorder {
    fn poll_read_session_message(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<(MessageSessionId, NetLocation)>> {
        self.note("poll_read_session_message");
        Poll::Ready(Ok((SESSION, location("session.example"))))
    }

    fn take_closed_session(&mut self) -> Option<MessageSessionId> {
        self.note("take_closed_session");
        Some(SESSION)
    }
}

impl AsyncWriteSessionMessage for Recorder {
    fn poll_write_session_message(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: MessageSessionId,
        _: &[u8],
        _: &NetLocation,
    ) -> Poll<io::Result<()>> {
        self.note("poll_write_session_message");
        Poll::Ready(Ok(()))
    }
}

impl AsyncStream for Recorder {
    fn local_addr(&self) -> Option<SocketAddr> {
        self.note("local_addr");
        address(1)
    }

    fn peer_addr(&self) -> Option<SocketAddr> {
        self.note("peer_addr");
        address(2)
    }

    fn flow(&self) -> Option<&Arc<FlowEntry>> {
        self.note("flow");
        Some(&self.flow)
    }

    #[cfg(target_os = "linux")]
    fn plain_tcp(&self) -> Option<&TcpStream> {
        self.note("plain_tcp");
        Some(self.tcp.as_ref())
    }

    fn preferred_write_size(&self) -> Option<NonZeroUsize> {
        self.note("preferred_write_size");
        NonZeroUsize::new(4096)
    }
}

impl AsyncMessageStream for Recorder {
    fn flow(&self) -> Option<&Arc<FlowEntry>> {
        self.note("flow");
        Some(&self.flow)
    }
}

impl AsyncTargetedMessageStream for Recorder {
    fn peer_addr(&self) -> Option<SocketAddr> {
        self.note("peer_addr");
        address(2)
    }
}

impl AsyncSessionMessageStream for Recorder {
    fn peer_addr(&self) -> Option<SocketAddr> {
        self.note("peer_addr");
        address(2)
    }
}

// Calls every method of one trait through a boxed and through a borrowed stream. Each call
// must reach the recorder for every method the trait declares.
fn check_forwarding(
    trait_name: &str,
    tcp: &Arc<TcpStream>,
    boxed: fn(Recorder),
    borrowed: fn(Recorder),
) {
    let declared = declared_methods(trait_name);
    for (path, drive) in [("Box", boxed), ("&mut", borrowed)] {
        let calls = Calls::default();
        drive(Recorder::new(calls.clone(), Arc::clone(tcp)));
        assert_eq!(names(&calls), declared, "{trait_name} through {path}");
    }
}

macro_rules! forwarded {
    ($checked:expr, $tcp:expr, $trait_:ident, |$stream:ident| $calls:expr) => {{
        // Generic over the wrapper: with a `&mut dyn Trait` parameter, a box would be dereferenced
        // and the calls would reach the recorder without the forwarding impls.
        fn drive<S: $trait_ + Unpin>(mut stream: S) {
            let $stream = &mut stream;
            $calls
        }
        check_forwarding(
            stringify!($trait_),
            $tcp,
            |recorder| drive::<Box<dyn $trait_ + Unpin>>(Box::new(recorder)),
            |mut recorder| drive::<&mut (dyn $trait_ + Unpin)>(&mut recorder),
        );
        ($checked).push(stringify!($trait_));
    }};
}

#[tokio::test]
async fn forwards_every_method_through_box_and_reference() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let tcp = Arc::new(tcp);
    let mut checked: Vec<&str> = Vec::new();

    forwarded!(&mut checked, &tcp, AsyncPing, |stream| {
        assert!(stream.supports_ping());
        assert!(ready(pinned(stream).poll_write_ping(&mut cx())));
    });
    forwarded!(&mut checked, &tcp, AsyncStream, |stream| {
        assert_eq!(stream.local_addr(), address(1));
        assert_eq!(stream.peer_addr(), address(2));
        assert!(stream.flow().is_some());
        #[cfg(target_os = "linux")]
        assert!(stream.plain_tcp().is_some());
        assert_eq!(stream.preferred_write_size(), NonZeroUsize::new(4096));
    });

    forwarded!(&mut checked, &tcp, AsyncReadMessage, |stream| {
        assert!(!stream.read_message_eof_on_empty());
        ready(pinned(stream).poll_read_message(&mut cx(), &mut ReadBuf::new(&mut [0])));
    });
    forwarded!(&mut checked, &tcp, AsyncWriteMessage, |stream| {
        ready(pinned(stream).poll_write_message(&mut cx(), b"x"));
    });
    forwarded!(&mut checked, &tcp, AsyncFlushMessage, |stream| {
        ready(pinned(stream).poll_flush_message(&mut cx()));
    });
    forwarded!(&mut checked, &tcp, AsyncShutdownMessage, |stream| {
        ready(pinned(stream).poll_shutdown_message(&mut cx()));
    });
    forwarded!(&mut checked, &tcp, AsyncMessageStream, |stream| {
        assert!(stream.flow().is_some());
    });

    forwarded!(&mut checked, &tcp, AsyncReadTargetedMessage, |stream| {
        assert!(!stream.targeted_eof_on_empty());
        assert_eq!(
            ready(
                pinned(stream).poll_read_targeted_message(&mut cx(), &mut ReadBuf::new(&mut [0]))
            ),
            location("read.example")
        );
    });
    forwarded!(&mut checked, &tcp, AsyncWriteSourcedMessage, |stream| {
        assert!(!stream.supports_hostname_source());
        ready(pinned(stream).poll_write_sourced_message(
            &mut cx(),
            b"x",
            &location("source.example"),
        ));
    });
    forwarded!(&mut checked, &tcp, AsyncTargetedMessageStream, |stream| {
        assert_eq!(stream.peer_addr(), address(2));
    });

    forwarded!(&mut checked, &tcp, AsyncReadSourcedMessage, |stream| {
        assert_eq!(
            ready(pinned(stream).poll_read_sourced_message(&mut cx(), &mut ReadBuf::new(&mut [0]))),
            address(3).unwrap()
        );
    });
    forwarded!(&mut checked, &tcp, AsyncWriteTargetedMessage, |stream| {
        ready(pinned(stream).poll_write_targeted_message(
            &mut cx(),
            b"x",
            &location("target.example"),
        ));
    });

    forwarded!(&mut checked, &tcp, AsyncReadSessionMessage, |stream| {
        assert_eq!(
            ready(pinned(stream).poll_read_session_message(&mut cx(), &mut ReadBuf::new(&mut [0]))),
            (SESSION, location("session.example"))
        );
        assert_eq!(stream.take_closed_session(), Some(SESSION));
    });
    forwarded!(&mut checked, &tcp, AsyncWriteSessionMessage, |stream| {
        ready(pinned(stream).poll_write_session_message(
            &mut cx(),
            SESSION,
            b"x",
            &location("session.example"),
        ));
    });
    forwarded!(&mut checked, &tcp, AsyncSessionMessageStream, |stream| {
        assert_eq!(stream.peer_addr(), address(2));
    });

    // A blanket impl already covers these traits for boxed and borrowed streams.
    let blanket = ["AsyncShutdownMessageExt"];
    let mut declared: Vec<String> = declared_traits()
        .into_iter()
        .filter(|(_, methods)| !methods.is_empty())
        .map(|(name, _)| name)
        .filter(|name| !blanket.contains(&name.as_str()))
        .collect();
    checked.sort();
    declared.sort();
    assert_eq!(checked, declared);
}
