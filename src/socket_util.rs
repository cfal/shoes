use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};

#[cfg(unix)]
use std::mem::ManuallyDrop;

#[cfg(unix)]
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd};

use socket2::{Domain, Protocol, SockAddr, Socket, Type};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UdpBufferSizes {
    pub recv: usize,
    pub send: usize,
}

impl UdpBufferSizes {
    pub const fn symmetric(size: usize) -> Self {
        Self {
            recv: size,
            send: size,
        }
    }
}

pub fn new_udp_socket(
    is_ipv6: bool,
    bind_interface: Option<String>,
) -> std::io::Result<tokio::net::UdpSocket> {
    let socket = new_outbound_socket2_udp_socket(
        is_ipv6,
        bind_interface,
        Some(get_unspecified_socket_addr(is_ipv6)),
    )?;

    into_tokio_udp_socket(socket)
}

pub fn new_hostname_udp_socket(
    bind_interface: Option<String>,
) -> std::io::Result<tokio::net::UdpSocket> {
    new_hostname_udp_socket_with_buffers(bind_interface, None)
}

pub fn new_hostname_udp_socket_with_buffers(
    bind_interface: Option<String>,
    buffers: Option<UdpBufferSizes>,
) -> std::io::Result<tokio::net::UdpSocket> {
    let socket = prefer_ipv6_socket(|ipv6| {
        new_socket2_udp_socket_with_buffers(
            ipv6,
            None,
            Some(get_unspecified_socket_addr(ipv6)),
            false,
            buffers,
        )
    })?;
    crate::socket_policy::apply(socket2::SockRef::from(&socket), bind_interface.as_deref())?;
    bind_socket_interface(socket2::SockRef::from(&socket), bind_interface.as_deref())?;
    #[cfg(any(target_os = "android", target_os = "ios", all(unix, feature = "ffi")))]
    crate::socket_protector::protect_socket(socket.as_raw_fd())?;
    into_tokio_udp_socket(socket)
}

fn prefer_ipv6_socket(
    mut create: impl FnMut(bool) -> std::io::Result<Socket>,
) -> std::io::Result<Socket> {
    match create(true) {
        Err(error) if ipv6_unavailable(&error) => create(false),
        result => result,
    }
}

fn ipv6_unavailable(error: &std::io::Error) -> bool {
    #[cfg(unix)]
    let codes = [
        libc::EAFNOSUPPORT,
        libc::EPROTONOSUPPORT,
        libc::ENOPROTOOPT,
        libc::EADDRNOTAVAIL,
    ];
    // WSAENOPROTOOPT, WSAEPROTONOSUPPORT, WSAEAFNOSUPPORT, WSAEADDRNOTAVAIL.
    #[cfg(windows)]
    let codes = [10042, 10043, 10047, 10049];
    error
        .raw_os_error()
        .is_some_and(|code| codes.contains(&code))
}

fn bind_socket_interface(
    socket: socket2::SockRef<'_>,
    interface: Option<&str>,
) -> std::io::Result<()> {
    let Some(interface) = interface else {
        return Ok(());
    };

    #[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
    {
        socket
            .bind_device(Some(interface.as_bytes()))
            .map_err(|error| {
                if error.raw_os_error() == Some(libc::ENODEV) {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("interface not found: {interface}"),
                    )
                } else {
                    error
                }
            })
    }

    #[cfg(target_os = "macos")]
    {
        let c_interface = std::ffi::CString::new(interface).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("invalid interface name: {interface:?}"),
            )
        })?;
        let index = unsafe { libc::if_nametoindex(c_interface.as_ptr()) };
        let Some(index) = std::num::NonZeroU32::new(index) else {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::ENXIO) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("interface not found: {interface}"),
                ));
            }
            return Err(error);
        };
        if socket.local_addr()?.is_ipv6() {
            socket.bind_device_by_index_v6(Some(index))
        } else {
            socket.bind_device_by_index_v4(Some(index))
        }
    }

    #[cfg(not(any(
        target_os = "android",
        target_os = "fuchsia",
        target_os = "linux",
        target_os = "macos"
    )))]
    {
        let _ = (socket, interface);
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "binding sockets to an interface is unsupported",
        ))
    }
}

pub fn new_outbound_socket2_udp_socket(
    is_ipv6: bool,
    bind_interface: Option<String>,
    bind_address: Option<SocketAddr>,
) -> std::io::Result<Socket> {
    new_outbound_socket2_udp_socket_with_buffers(is_ipv6, bind_interface, bind_address, None)
}

pub fn new_outbound_socket2_udp_socket_with_buffers(
    is_ipv6: bool,
    bind_interface: Option<String>,
    bind_address: Option<SocketAddr>,
    buffers: Option<UdpBufferSizes>,
) -> std::io::Result<Socket> {
    let socket =
        new_socket2_udp_socket_with_buffers(is_ipv6, bind_interface, bind_address, false, buffers)?;
    #[cfg(any(target_os = "android", target_os = "ios", all(unix, feature = "ffi")))]
    crate::socket_protector::protect_socket(socket.as_raw_fd())?;
    Ok(socket)
}

fn get_unspecified_socket_addr(is_ipv6: bool) -> SocketAddr {
    if !is_ipv6 {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)), 0)
    } else {
        "[::]:0".parse().unwrap()
    }
}

pub fn new_socket2_udp_socket_with_buffer_size(
    is_ipv6: bool,
    bind_interface: Option<String>,
    bind_address: Option<SocketAddr>,
    reuse_port: bool,
    buffer_size: Option<usize>,
) -> std::io::Result<socket2::Socket> {
    let socket = new_socket2_udp_socket_with_buffers(
        is_ipv6,
        bind_interface,
        bind_address,
        reuse_port,
        buffer_size.map(UdpBufferSizes::symmetric),
    )?;
    // DNS and NTP bypass this listener wrapper to retain ICMP reports for fast failure.
    #[cfg(windows)]
    disable_udp_icmp_errors(&socket)?;
    Ok(socket)
}

// Prevents ICMP for one destination from failing an unrelated receive.
#[cfg(windows)]
pub(crate) fn disable_udp_icmp_errors(
    socket: &impl std::os::windows::io::AsRawSocket,
) -> std::io::Result<()> {
    use std::ptr::null_mut;
    use windows_sys::Win32::Networking::WinSock::{
        SIO_UDP_CONNRESET, SIO_UDP_NETRESET, WSAGetLastError, WSAIoctl,
    };

    let disabled = 0u32;
    for code in [SIO_UDP_CONNRESET, SIO_UDP_NETRESET] {
        let mut returned = 0;
        // SAFETY: The synchronous call borrows a live socket and two DWORDs for its duration.
        unsafe {
            if WSAIoctl(
                socket.as_raw_socket() as usize,
                code,
                (&raw const disabled).cast(),
                size_of::<u32>() as u32,
                null_mut(),
                0,
                &mut returned,
                null_mut(),
                None,
            ) != 0
            {
                return Err(std::io::Error::from_raw_os_error(WSAGetLastError()));
            }
        }
    }
    Ok(())
}

fn new_socket2_udp_socket_with_buffers(
    is_ipv6: bool,
    bind_interface: Option<String>,
    bind_address: Option<SocketAddr>,
    reuse_port: bool,
    buffers: Option<UdpBufferSizes>,
) -> std::io::Result<socket2::Socket> {
    let domain = if is_ipv6 { Domain::IPV6 } else { Domain::IPV4 };
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    crate::socket_policy::apply(socket2::SockRef::from(&socket), bind_interface.as_deref())?;

    if is_ipv6 {
        socket.set_only_v6(false)?;
    }

    socket.set_nonblocking(true)?;

    if let Some(buffers) = buffers {
        set_udp_socket_buffer_sizes(socket2::SockRef::from(&socket), buffers);
    }

    if reuse_port {
        #[cfg(all(unix, not(any(target_os = "solaris", target_os = "illumos"))))]
        socket.set_reuse_port(true)?;

        #[cfg(any(not(unix), target_os = "solaris", target_os = "illumos"))]
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "UDP port reuse is unsupported on this platform",
        ));
    }

    bind_socket_interface(socket2::SockRef::from(&socket), bind_interface.as_deref())?;

    if let Some(bind_address) = bind_address {
        socket.bind(&SockAddr::from(bind_address))?;
    }

    Ok(socket)
}

pub(crate) fn set_udp_socket_buffers(socket: socket2::SockRef<'_>, size: usize) {
    set_udp_socket_buffer_sizes(socket, UdpBufferSizes::symmetric(size));
}

fn set_udp_socket_buffer_sizes(socket: socket2::SockRef<'_>, buffers: UdpBufferSizes) {
    static RECEIVE_WARNING: AtomicBool = AtomicBool::new(false);
    static SEND_WARNING: AtomicBool = AtomicBool::new(false);

    let receive_result = socket.set_recv_buffer_size(buffers.recv);
    let receive_actual = socket.recv_buffer_size();
    let send_result = socket.set_send_buffer_size(buffers.send);
    let send_actual = socket.send_buffer_size();

    for (direction, requested, result, actual, warned) in [
        (
            "receive",
            buffers.recv,
            receive_result,
            receive_actual,
            &RECEIVE_WARNING,
        ),
        (
            "send",
            buffers.send,
            send_result,
            send_actual,
            &SEND_WARNING,
        ),
    ] {
        // Linux reports twice the requested capacity for kernel accounting.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let actual = actual.map(|bytes| bytes / 2);
        if result.is_ok() && actual.as_ref().is_ok_and(|bytes| *bytes >= requested) {
            continue;
        }
        if !warned.swap(true, Ordering::Relaxed) {
            log::warn!(
                "UDP {direction} buffer request of {requested} bytes was not satisfied \
                 (set: {result:?}, effective bytes: {actual:?}); \
                 continuing with OS buffers (further {direction} buffer warnings suppressed)"
            );
        }
    }
}

fn into_tokio_udp_socket(socket: socket2::Socket) -> std::io::Result<tokio::net::UdpSocket> {
    #[cfg(unix)]
    {
        let raw_fd = socket.into_raw_fd();
        let std_udp_socket = unsafe { std::net::UdpSocket::from_raw_fd(raw_fd) };
        tokio::net::UdpSocket::from_std(std_udp_socket)
    }
    #[cfg(windows)]
    {
        let std_udp_socket: std::net::UdpSocket = socket.into();
        tokio::net::UdpSocket::from_std(std_udp_socket)
    }
}

pub fn new_tcp_socket(
    bind_interface: Option<String>,
    is_ipv6: bool,
) -> std::io::Result<tokio::net::TcpSocket> {
    let tcp_socket = if is_ipv6 {
        tokio::net::TcpSocket::new_v6()?
    } else {
        tokio::net::TcpSocket::new_v4()?
    };
    crate::socket_policy::apply(
        socket2::SockRef::from(&tcp_socket),
        bind_interface.as_deref(),
    )?;
    #[cfg(any(target_os = "android", target_os = "ios", all(unix, feature = "ffi")))]
    crate::socket_protector::protect_socket(tcp_socket.as_raw_fd())?;

    bind_socket_interface(
        socket2::SockRef::from(&tcp_socket),
        bind_interface.as_deref(),
    )?;

    Ok(tcp_socket)
}

pub fn set_tcp_keepalive(
    tcp_stream: &tokio::net::TcpStream,
    idle_time: std::time::Duration,
    send_interval: std::time::Duration,
) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        let raw_fd = tcp_stream.as_raw_fd();
        let socket2_socket = ManuallyDrop::new(unsafe { Socket::from_raw_fd(raw_fd) });
        if idle_time.is_zero() && send_interval.is_zero() {
            socket2_socket.set_keepalive(false)?;
        } else {
            let keepalive = socket2::TcpKeepalive::new()
                .with_time(idle_time)
                .with_interval(send_interval);
            socket2_socket.set_keepalive(true)?;
            socket2_socket.set_tcp_keepalive(&keepalive)?;
        }
        Ok(())
    }
    #[cfg(windows)]
    {
        let _ = (tcp_stream, idle_time, send_interval);
        Ok(())
    }
}

// TODO: change backlog to Option<u32> and make configuration, backlog -1 uses somaxconn on linux
// https://github.com/rust-lang/rust/blob/3534594029ed1495290e013647a1f53da561f7f1/library/std/src/os/unix/net/listener.rs#L93
pub fn new_tcp_listener(
    bind_address: SocketAddr,
    backlog: u32,
    bind_interface: Option<String>,
) -> std::io::Result<tokio::net::TcpListener> {
    let domain = if bind_address.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    crate::socket_policy::apply(socket2::SockRef::from(&socket), bind_interface.as_deref())?;

    // Windows accepts only IPv6 on `[::]` unless told otherwise; other platforms accept both.
    #[cfg(windows)]
    if bind_address.is_ipv6() {
        socket.set_only_v6(false)?;
    }

    socket.set_nonblocking(true)?;
    #[cfg(not(windows))]
    socket.set_reuse_address(true)?;

    if let Some(ref interface) = bind_interface {
        #[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
        socket.bind_device(Some(interface.as_bytes()))?;

        // This should be handled during config validation.
        #[cfg(not(any(target_os = "android", target_os = "fuchsia", target_os = "linux")))]
        {
            let _ = interface;
            panic!("Could not bind to device, unsupported platform.")
        }
    }

    socket.bind(&SockAddr::from(bind_address))?;

    let backlog = backlog.try_into().unwrap_or(4096);
    socket.listen(backlog)?;

    let std_listener: std::net::TcpListener = socket.into();
    tokio::net::TcpListener::from_std(std_listener)
}

#[cfg(test)]
fn new_socket2_udp_socket(
    is_ipv6: bool,
    bind_interface: Option<String>,
    bind_address: Option<SocketAddr>,
    reuse_port: bool,
) -> std::io::Result<socket2::Socket> {
    new_socket2_udp_socket_with_buffer_size(is_ipv6, bind_interface, bind_address, reuse_port, None)
}

#[cfg(test)]
pub(crate) fn assert_udp_buffers_match_reference(
    socket: socket2::SockRef<'_>,
    requested: UdpBufferSizes,
) {
    let reference = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).unwrap();
    let _ = reference.set_recv_buffer_size(requested.recv);
    let _ = reference.set_send_buffer_size(requested.send);
    assert_eq!(
        socket.recv_buffer_size().unwrap(),
        reference.recv_buffer_size().unwrap()
    );
    assert_eq!(
        socket.send_buffer_size().unwrap(),
        reference.send_buffer_size().unwrap()
    );
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use shoes_test_support::HANG_LIMIT;

    pub(crate) fn udp_listener() -> std::io::Result<tokio::net::UdpSocket> {
        into_tokio_udp_socket(new_socket2_udp_socket(
            false,
            None,
            Some("127.0.0.1:0".parse().unwrap()),
            false,
        )?)
    }

    pub(crate) async fn send_to_closed_port(socket: &tokio::net::UdpSocket) {
        #[cfg(windows)]
        let control = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let closed = std::net::UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        socket.send_to(b"probe", closed).await.unwrap();
        #[cfg(windows)]
        wait_for_port_unreachable(control, closed).await;
    }

    #[cfg(windows)]
    pub(crate) async fn wait_for_port_unreachable(
        control: tokio::net::UdpSocket,
        closed: std::net::SocketAddr,
    ) {
        control.send_to(b"control", closed).await.unwrap();
        let error = tokio::time::timeout(HANG_LIMIT, control.recv_from(&mut [0; 8]))
            .await
            .expect("default UDP socket received no ICMP port unreachable")
            .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset);
    }

    #[tokio::test]
    async fn survives_port_unreachable() {
        let socket = udp_listener().unwrap();
        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        send_to_closed_port(&socket).await;
        peer.send_to(b"ok", socket.local_addr().unwrap())
            .await
            .unwrap();
        let mut buf = [0; 8];
        let (len, from) = tokio::time::timeout(HANG_LIMIT, socket.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(from, peer.local_addr().unwrap());
        assert_eq!(&buf[..len], b"ok");
    }

    #[test]
    fn udp_buffer_requests_match_os_supported_sizes() {
        for buffers in [
            UdpBufferSizes::symmetric(65536),
            UdpBufferSizes::symmetric(8 << 20),
            UdpBufferSizes {
                recv: 4 << 20,
                send: 65536,
            },
        ] {
            let socket = new_socket2_udp_socket_with_buffers(
                false,
                None,
                Some("0.0.0.0:0".parse().unwrap()),
                false,
                Some(buffers),
            )
            .unwrap();
            assert_udp_buffers_match_reference(socket2::SockRef::from(&socket), buffers);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn capped_udp_buffers_do_not_prevent_socket_use() {
        let receive_max: usize = std::fs::read_to_string("/proc/sys/net/core/rmem_max")
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let send_max: usize = std::fs::read_to_string("/proc/sys/net/core/wmem_max")
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let cap = receive_max.max(send_max);
        if cap >= 16 << 20 {
            // No allowed QUIC buffer request exceeds both of this host's ceilings.
            return;
        }
        let request = (cap + 1).max(8 << 20);
        let socket = new_socket2_udp_socket_with_buffer_size(
            false,
            None,
            Some("0.0.0.0:0".parse().unwrap()),
            false,
            Some(request),
        )
        .unwrap();
        assert_eq!(socket.recv_buffer_size().unwrap(), receive_max * 2);
        assert_eq!(socket.send_buffer_size().unwrap(), send_max * 2);
        socket.set_nonblocking(false).unwrap();
        let server: std::net::UdpSocket = socket.into();
        let client = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
        let timeout = Some(std::time::Duration::from_secs(2));
        server.set_read_timeout(timeout).unwrap();
        client.set_read_timeout(timeout).unwrap();
        let address = SocketAddr::from(([127, 0, 0, 1], server.local_addr().unwrap().port()));
        client.send_to(b"ping", address).unwrap();
        let mut buffer = [0; 16];
        let (len, peer) = server.recv_from(&mut buffer).unwrap();
        assert_eq!(&buffer[..len], b"ping");
        server.send_to(b"pong", peer).unwrap();
        let (len, _) = client.recv_from(&mut buffer).unwrap();
        assert_eq!(&buffer[..len], b"pong");
    }

    #[test]
    fn hostname_socket_fallback_is_limited_to_family_errors() {
        #[cfg(unix)]
        let unavailable = libc::EAFNOSUPPORT;
        #[cfg(windows)]
        let unavailable = 10047;
        let mut attempts = Vec::new();
        let socket = prefer_ipv6_socket(|ipv6| {
            attempts.push(ipv6);
            if ipv6 {
                Err(std::io::Error::from_raw_os_error(unavailable))
            } else {
                new_socket2_udp_socket(false, None, Some("0.0.0.0:0".parse().unwrap()), false)
            }
        })
        .unwrap();
        assert_eq!(attempts, [true, false]);
        assert!(socket.local_addr().unwrap().as_socket().unwrap().is_ipv4());

        attempts.clear();
        let error = prefer_ipv6_socket(|ipv6| {
            attempts.push(ipv6);
            Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "denied",
            ))
        })
        .unwrap_err();
        assert_eq!(attempts, [true]);
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
    }

    #[tokio::test]
    async fn hostname_socket_prefers_dual_stack_and_enforces_interface_binding() {
        let ipv6_available =
            match new_socket2_udp_socket(true, None, Some("[::]:0".parse().unwrap()), false) {
                Ok(_) => true,
                Err(error) if ipv6_unavailable(&error) => false,
                Err(error) => panic!("IPv6 socket probe failed: {error}"),
            };
        let socket = new_hostname_udp_socket(None).unwrap();
        assert_eq!(socket.local_addr().unwrap().is_ipv6(), ipv6_available);
        assert!(new_hostname_udp_socket(Some("shoes-missing-interface".into())).is_err());
    }

    #[tokio::test]
    async fn ipv6_udp_listener_accepts_both_address_families() {
        let socket =
            match new_socket2_udp_socket(true, None, Some("[::]:0".parse().unwrap()), false) {
                Ok(socket) => socket,
                Err(error) if ipv6_unavailable(&error) => return,
                Err(error) => panic!("IPv6 socket creation failed: {error}"),
            };
        assert!(!socket.only_v6().unwrap());
        let socket = into_tokio_udp_socket(socket).unwrap();
        let port = socket.local_addr().unwrap().port();
        for (bind, destination) in [
            ("127.0.0.1:0", format!("127.0.0.1:{port}")),
            ("[::1]:0", format!("[::1]:{port}")),
        ] {
            tokio::time::timeout(HANG_LIMIT, async {
                let peer = match tokio::net::UdpSocket::bind(bind).await {
                    Ok(peer) => peer,
                    Err(error) if bind == "[::1]:0" && ipv6_unavailable(&error) => return,
                    Err(error) => panic!("UDP peer bind failed: {error}"),
                };
                peer.send_to(b"request", destination).await.unwrap();
                let mut buf = [0; 16];
                let (len, sender) = socket.recv_from(&mut buf).await.unwrap();
                assert_eq!(&buf[..len], b"request");
                socket.send_to(b"reply", sender).await.unwrap();
                let len = peer.recv(&mut buf).await.unwrap();
                assert_eq!(&buf[..len], b"reply");
            })
            .await
            .unwrap();
        }
    }

    #[cfg(target_os = "macos")]
    mod macos {
        use super::*;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        fn lo0_index() -> u32 {
            let name = std::ffi::CString::new("lo0").unwrap();
            let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
            assert_ne!(
                index,
                0,
                "lo0 lookup failed: {}",
                std::io::Error::last_os_error()
            );
            index
        }

        fn assert_lo0(socket: socket2::SockRef<'_>, is_ipv6: bool) {
            let index = if is_ipv6 {
                socket.device_index_v6()
            } else {
                socket.device_index_v4()
            };
            assert_eq!(
                index.unwrap().map(std::num::NonZeroU32::get),
                Some(lo0_index())
            );
        }

        #[tokio::test]
        async fn interface_binding_is_visible_on_tcp_and_udp() {
            for is_ipv6 in [false, true] {
                let tcp = new_tcp_socket(Some("lo0".into()), is_ipv6).unwrap();
                assert_lo0(socket2::SockRef::from(&tcp), is_ipv6);

                let udp = new_socket2_udp_socket(
                    is_ipv6,
                    Some("lo0".into()),
                    Some(get_unspecified_socket_addr(is_ipv6)),
                    false,
                )
                .unwrap();
                assert_lo0(socket2::SockRef::from(&udp), is_ipv6);
            }

            let hostname = new_hostname_udp_socket(Some("lo0".into())).unwrap();
            assert!(hostname.local_addr().unwrap().is_ipv6());
            let socket = socket2::SockRef::from(&hostname);
            assert!(!socket.only_v6().unwrap());
            assert_lo0(socket, true);
        }

        #[tokio::test]
        async fn bound_sockets_exchange_loopback_data() {
            tokio::time::timeout(HANG_LIMIT, async {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let address = listener.local_addr().unwrap();
                let socket = new_tcp_socket(Some("lo0".into()), false).unwrap();
                let mut client = socket.connect(address).await.unwrap();
                let (mut server, _) = listener.accept().await.unwrap();
                client.write_all(b"tcp request").await.unwrap();
                let mut buffer = [0; 16];
                server.read_exact(&mut buffer[..11]).await.unwrap();
                assert_eq!(&buffer[..11], b"tcp request");
                server.write_all(b"tcp reply").await.unwrap();
                client.read_exact(&mut buffer[..9]).await.unwrap();
                assert_eq!(&buffer[..9], b"tcp reply");

                let server = new_udp_socket(false, Some("lo0".into())).unwrap();
                let address =
                    SocketAddr::from(([127, 0, 0, 1], server.local_addr().unwrap().port()));
                let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
                peer.send_to(b"udp request", address).await.unwrap();
                let (len, sender) = server.recv_from(&mut buffer).await.unwrap();
                assert_eq!(&buffer[..len], b"udp request");
                server.send_to(b"udp reply", sender).await.unwrap();
                let len = peer.recv(&mut buffer).await.unwrap();
                assert_eq!(&buffer[..len], b"udp reply");

                let server = new_hostname_udp_socket(Some("lo0".into())).unwrap();
                assert!(server.local_addr().unwrap().is_ipv6());
                let address =
                    SocketAddr::from(([127, 0, 0, 1], server.local_addr().unwrap().port()));
                peer.send_to(b"dual request", address).await.unwrap();
                let (len, sender) = server.recv_from(&mut buffer).await.unwrap();
                assert_eq!(&buffer[..len], b"dual request");
                assert!(sender.is_ipv6());
                assert_eq!(sender.ip().to_canonical(), address.ip());
                server.send_to(b"dual reply", sender).await.unwrap();
                let len = peer.recv(&mut buffer).await.unwrap();
                assert_eq!(&buffer[..len], b"dual reply");
            })
            .await
            .unwrap();
        }

        #[tokio::test]
        async fn interface_binding_rejects_unknown_and_nul_names() {
            let missing = "shoes-missing-interface";
            let error = new_hostname_udp_socket(Some(missing.into())).err().unwrap();
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
            assert!(error.to_string().contains(missing));

            let error = new_tcp_socket(Some("lo0\0invalid".into()), false)
                .err()
                .unwrap();
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
        }
    }
}

#[cfg(all(test, unix, feature = "ffi"))]
mod protection_tests {
    use super::*;
    use std::sync::Arc;

    #[tokio::test]
    async fn outbound_protection_fails_closed_without_affecting_listeners() {
        struct Restore(Arc<dyn crate::tun::SocketProtector>);
        impl Drop for Restore {
            fn drop(&mut self) {
                crate::tun::set_global_socket_protector(self.0.clone());
            }
        }
        let _restore = Restore(crate::tun::get_global_socket_protector());
        let owner = std::thread::current().id();
        crate::tun::set_global_socket_protector(Arc::new(crate::tun::FnSocketProtector::new(
            move |_| {
                if std::thread::current().id() == owner {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "protection denied",
                    ))
                } else {
                    Ok(())
                }
            },
        )));
        assert!(new_tcp_socket(None, false).is_err());
        assert!(new_udp_socket(false, None).is_err());
        assert!(new_hostname_udp_socket(None).is_err());
        assert!(
            new_outbound_socket2_udp_socket(false, None, Some("0.0.0.0:0".parse().unwrap()))
                .is_err()
        );
        assert!(new_tcp_listener("0.0.0.0:0".parse().unwrap(), 10, None).is_ok());
        assert!(
            new_socket2_udp_socket(false, None, Some("0.0.0.0:0".parse().unwrap()), false).is_ok()
        );
    }
}
