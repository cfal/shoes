use super::*;
use shoes_test_support::HANG_LIMIT;

#[test]
fn tun_routes_tcp_and_udp_through_wireguard_to_a_kernel_peer() -> io::Result<()> {
    isolated_test(
        "wireguard_kernel::network::tun_routes_tcp_and_udp_through_wireguard_to_a_kernel_peer",
        async {
            for offload in [false, true] {
                let kernel = KernelPeer::start(false, 1408, true, 0)?;
                let name = if offload { "shwgt1" } else { "shwgt0" };
                let tun = json!({
                    "device_name": name, "address": "10.90.0.2",
                    "netmask": "255.255.255.255", "mtu": 1500,
                    "segmentation_offload": offload,
                    "rules": [
                        {"masks": "198.18.0.77/32", "action": "allow", "override_address": "10.77.0.1:0",
                         "client_chain": "wg"},
                        {"masks": "fd88::77/128", "action": "allow", "override_address": "[fd77::1]:0",
                         "client_chain": "wg"},
                    ],
                });
                let (_process, _config) = start_shoes_server(
                    &serde_yaml::to_string(&json!([config::client(kernel.port()?), tun,])).unwrap(),
                )?;
                timeout(HANG_LIMIT, async {
                    loop {
                        if let Ok(addresses) =
                            run("ip", &["-j", "-4", "address", "show", "dev", name])
                        {
                            let addresses: Value = serde_json::from_str(&addresses)?;
                            if addresses[0]["addr_info"].as_array().is_some_and(|items| {
                                items.iter().any(|address| address["local"] == "10.90.0.2")
                            }) {
                                return io::Result::Ok(());
                            }
                        }
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                })
                .await??;
                run(
                    "ip",
                    &["-6", "address", "add", "fd90::2/128", "dev", name, "nodad"],
                )?;
                for (family, route) in [("-4", "198.18.0.77/32"), ("-6", "fd88::77/128")] {
                    run("ip", &[family, "route", "add", route, "dev", name])?;
                    let destination = route.split_once('/').unwrap().0;
                    let lookup: Value = serde_json::from_str(&run(
                        "ip",
                        &["-j", family, "route", "get", destination],
                    )?)?;
                    assert_eq!(lookup[0]["dev"], name);
                    assert_ne!(lookup[0]["type"], "local");
                }
                for ipv6 in [false, true] {
                    timeout(Duration::from_secs(25), async {
                        let echo = EchoTargets::new(ipv6).await?;
                        let before = kernel.counters()?;
                        let target: IpAddr = if ipv6 { "fd88::77" } else { "198.18.0.77" }
                            .parse()
                            .unwrap();
                        bulk_echo(
                            TcpStream::connect(SocketAddr::new(target, echo.tcp().port())).await?,
                        )
                        .await?;
                        let udp = UdpSocket::bind(if ipv6 { "[fd90::2]:0" } else { "10.90.0.2:0" })
                            .await?;
                        udp.connect(SocketAddr::new(target, echo.udp().port()))
                            .await?;
                        for size in [0, 1, 1200] {
                            let payload = vec![0x73; size];
                            udp.send(&payload).await?;
                            let mut reply = [0; 1500];
                            let length = udp.recv(&mut reply).await?;
                            assert_eq!(&reply[..length], payload);
                        }
                        kernel.assert_transfer(before, TCP_BYTES)
                    })
                    .await??;
                }
            }
            Ok(())
        },
    )
}

#[test]
fn native_ipv6_outer_transport_interoperates_with_kernel_in_both_roles() -> io::Result<()> {
    isolated_test(
        "wireguard_kernel::network::native_ipv6_outer_transport_interoperates_with_kernel_in_both_roles",
        async {
            for shoes_server in [false, true] {
                let reservation = std::net::UdpSocket::bind("[::1]:0")?;
                let port = reservation.local_addr()?.port();
                let kernel = KernelPeer::configured(
                    1408,
                    true,
                    KernelConfig {
                        name: "wg0",
                        local_key_seed: if shoes_server { 42 } else { 41 },
                        peer_key_seed: if shoes_server { 41 } else { 42 },
                        addresses: if shoes_server {
                            ["10.77.0.2/32", "fd77::2/128"]
                        } else {
                            ["10.77.0.1/32", "fd77::1/128"]
                        },
                        routes: if shoes_server {
                            ["10.88.0.1/32", "fd88::1/128"]
                        } else {
                            ["10.77.0.2/32", "fd77::2/128"]
                        },
                        endpoint: shoes_server
                            .then(|| SocketAddr::new("::1".parse().unwrap(), port)),
                    },
                )?;
                let mut endpoint = if shoes_server {
                    config::server(port)
                } else {
                    config::client(kernel.port()?)
                };
                if shoes_server {
                    endpoint["address"] = json!(format!("[::1]:{port}"));
                } else {
                    endpoint["client_chains"][0]["address"] =
                        json!(format!("[::1]:{}", kernel.port()?));
                }
                let mut ports = PortHelper::new();
                let (_, entry) = ports.get_localhost_listener_port();
                let mut socks = config::socks(entry);
                if shoes_server {
                    socks["rules"] = json!("allow-all-direct");
                }
                drop(reservation);
                let (_process, _config) =
                    start_shoes_server(&serde_yaml::to_string(&json!([endpoint, socks])).unwrap())?;
                ports.wait_for_all_ports().await?;
                for ipv6 in [false, true] {
                    let echo = EchoTargets::new(ipv6).await?;
                    let before = kernel.counters()?;
                    if shoes_server {
                        let target: IpAddr =
                            if ipv6 { "fd88::1" } else { "10.88.0.1" }.parse().unwrap();
                        timeout(HANG_LIMIT, async {
                            bulk_echo(
                                TcpStream::connect(SocketAddr::new(target, echo.tcp().port()))
                                    .await?,
                            )
                            .await?;
                            let udp =
                                UdpSocket::bind(if ipv6 { "[fd77::2]:0" } else { "10.77.0.2:0" })
                                    .await?;
                            udp.send_to(b"ipv6 outer", SocketAddr::new(target, echo.udp().port()))
                                .await?;
                            let mut bytes = [0; 100];
                            let length = udp.recv(&mut bytes).await?;
                            assert_eq!(&bytes[..length], b"ipv6 outer");
                            io::Result::Ok(())
                        })
                        .await??;
                        kernel.assert_transfer(before, TCP_BYTES)?;
                    } else {
                        let target = if ipv6 { "fd77::1" } else { "10.77.0.1" }.parse().unwrap();
                        echo.check(entry, Some(target)).await?;
                        kernel.assert_transfer(before, ECHO_TCP_BYTES)?;
                    }
                    assert!(wg(&["show", kernel.name, "endpoints"])?.contains("[::1]:"));
                }
            }
            Ok(())
        },
    )
}

enum PeerNamespaceRequest {
    Run {
        program: OsString,
        args: Vec<String>,
        stdin: Option<Vec<u8>>,
        reply: std::sync::mpsc::Sender<io::Result<String>>,
    },
    TcpSocketV4 {
        reply: std::sync::mpsc::Sender<io::Result<std::os::fd::OwnedFd>>,
    },
    TcpListenerV4 {
        address: SocketAddr,
        reply: std::sync::mpsc::Sender<io::Result<std::net::TcpListener>>,
    },
}

/// Runs commands and allocates sockets inside a child network namespace.
struct PeerNamespace {
    netns_path: std::path::PathBuf,
    tx: Option<std::sync::mpsc::Sender<PeerNamespaceRequest>>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl PeerNamespace {
    fn new() -> io::Result<Self> {
        let main_netns = std::fs::read_link("/proc/self/ns/net")?;
        let (ready_tx, ready_rx) = std::sync::mpsc::channel::<io::Result<std::path::PathBuf>>();
        let (req_tx, req_rx) = std::sync::mpsc::channel::<PeerNamespaceRequest>();
        let handle = std::thread::spawn(move || {
            if unsafe { libc::unshare(libc::CLONE_NEWNET) } < 0 {
                let _ = ready_tx.send(Err(io::Error::last_os_error()));
                return;
            }
            let thread_self = match std::fs::read_link("/proc/thread-self") {
                Ok(path) => path,
                Err(error) => {
                    let _ = ready_tx.send(Err(error));
                    return;
                }
            };
            let netns_path = std::path::Path::new("/proc")
                .join(thread_self)
                .join("ns/net");
            let peer_netns = match std::fs::read_link(&netns_path) {
                Ok(path) => path,
                Err(error) => {
                    let _ = ready_tx.send(Err(error));
                    return;
                }
            };
            if peer_netns == main_netns {
                let _ = ready_tx.send(Err(io::Error::other(
                    "peer thread remained in main network namespace",
                )));
                return;
            }
            if ready_tx.send(Ok(netns_path)).is_err() {
                return;
            }
            for request in req_rx {
                match request {
                    PeerNamespaceRequest::Run {
                        program,
                        args,
                        stdin,
                        reply,
                    } => {
                        let result = (|| -> io::Result<String> {
                            let mut command = Command::new(&program);
                            command.args(&args);
                            if stdin.is_some() {
                                command.stdin(Stdio::piped());
                            }
                            command.stdout(Stdio::piped()).stderr(Stdio::piped());
                            let mut child = command.spawn()?;
                            let write_result = if let Some(input) = stdin {
                                child.stdin.take().unwrap().write_all(&input)
                            } else {
                                Ok(())
                            };
                            let output = child.wait_with_output()?;
                            if !output.status.success() {
                                return Err(io::Error::other(format!(
                                    "{program:?} {args:?}: {}",
                                    String::from_utf8_lossy(&output.stderr)
                                )));
                            }
                            write_result?;
                            Ok(String::from_utf8_lossy(&output.stdout).into_owned())
                        })();
                        let _ = reply.send(result);
                    }
                    PeerNamespaceRequest::TcpSocketV4 { reply } => {
                        let result = (|| -> io::Result<std::os::fd::OwnedFd> {
                            let socket = socket2::Socket::new(
                                socket2::Domain::IPV4,
                                socket2::Type::STREAM,
                                Some(socket2::Protocol::TCP),
                            )?;
                            socket.set_nonblocking(true)?;
                            Ok(socket.into())
                        })();
                        let _ = reply.send(result);
                    }
                    PeerNamespaceRequest::TcpListenerV4 { address, reply } => {
                        let result = (|| -> io::Result<std::net::TcpListener> {
                            let listener = std::net::TcpListener::bind(address)?;
                            listener.set_nonblocking(true)?;
                            Ok(listener)
                        })();
                        let _ = reply.send(result);
                    }
                }
            }
        });
        let netns_path = ready_rx
            .recv()
            .map_err(|_| io::Error::other("peer namespace thread exited during setup"))??;
        Ok(Self {
            netns_path,
            tx: Some(req_tx),
            handle: Some(handle),
        })
    }

    fn netns_path(&self) -> &std::path::Path {
        &self.netns_path
    }

    fn run(&self, program: impl AsRef<OsStr>, args: &[&str]) -> io::Result<String> {
        self.run_with_stdin(program, args, None)
    }

    fn run_with_stdin(
        &self,
        program: impl AsRef<OsStr>,
        args: &[&str],
        stdin: Option<Vec<u8>>,
    ) -> io::Result<String> {
        let (reply_tx, reply_rx) = std::sync::mpsc::channel();
        self.tx
            .as_ref()
            .unwrap()
            .send(PeerNamespaceRequest::Run {
                program: program.as_ref().to_os_string(),
                args: args.iter().map(|arg| (*arg).to_string()).collect(),
                stdin,
                reply: reply_tx,
            })
            .map_err(|_| io::Error::other("peer namespace thread stopped"))?;
        reply_rx
            .recv()
            .map_err(|_| io::Error::other("peer namespace command dropped"))?
    }

    fn wg(&self, args: &[&str]) -> io::Result<String> {
        self.run(
            std::env::var_os("SHOES_TEST_WG_BIN").unwrap_or_else(|| "wg".into()),
            args,
        )
    }

    fn wg_with_input(&self, args: &[&str], input: &[u8]) -> io::Result<()> {
        self.run_with_stdin(
            std::env::var_os("SHOES_TEST_WG_BIN").unwrap_or_else(|| "wg".into()),
            args,
            Some(input.to_vec()),
        )?;
        Ok(())
    }

    fn wg_port(&self, name: &str) -> io::Result<u16> {
        self.wg(&["show", name, "listen-port"])?
            .trim()
            .parse()
            .map_err(io::Error::other)
    }

    fn wg_transfer(&self, name: &str) -> io::Result<[u64; 2]> {
        let output = self.wg(&["show", name, "transfer"])?;
        let fields: Vec<_> = output.split_whitespace().collect();
        assert_eq!(
            fields.len(),
            3,
            "expected exactly one kernel peer: {output}"
        );
        Ok([fields[1].parse().unwrap(), fields[2].parse().unwrap()])
    }

    fn tcp_socket_v4(&self) -> io::Result<TcpSocket> {
        use std::os::fd::{FromRawFd, IntoRawFd};

        let (reply_tx, reply_rx) = std::sync::mpsc::channel();
        self.tx
            .as_ref()
            .unwrap()
            .send(PeerNamespaceRequest::TcpSocketV4 { reply: reply_tx })
            .map_err(|_| io::Error::other("peer namespace thread stopped"))?;
        let fd = reply_rx
            .recv()
            .map_err(|_| io::Error::other("peer namespace socket request dropped"))??;
        // Linux binds each socket permanently to the network namespace active at creation.
        Ok(unsafe { TcpSocket::from_raw_fd(fd.into_raw_fd()) })
    }

    fn bind_tcp_listener(&self, address: SocketAddr) -> io::Result<tokio::net::TcpListener> {
        let (reply_tx, reply_rx) = std::sync::mpsc::channel();
        self.tx
            .as_ref()
            .unwrap()
            .send(PeerNamespaceRequest::TcpListenerV4 {
                address,
                reply: reply_tx,
            })
            .map_err(|_| io::Error::other("peer namespace thread stopped"))?;
        let listener = reply_rx
            .recv()
            .map_err(|_| io::Error::other("peer namespace listener request dropped"))??;
        tokio::net::TcpListener::from_std(listener)
    }

    async fn connect_tcp(&self, target: SocketAddr) -> io::Result<TcpStream> {
        self.tcp_socket_v4()?.connect(target).await
    }
}

impl Drop for PeerNamespace {
    fn drop(&mut self) {
        drop(self.tx.take());
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn parse_tc_overlimits(stats: &str) -> u64 {
    stats
        .split_whitespace()
        .skip_while(|token| *token != "overlimits")
        .nth(1)
        .and_then(|value| value.trim_end_matches(',').parse().ok())
        .unwrap_or(0)
}

async fn exchange_probe_nonce(stream: &mut TcpStream, nonce: [u8; 16]) -> io::Result<()> {
    stream.write_all(&nonce).await?;
    let mut reply = [0u8; 16];
    stream.read_exact(&mut reply).await?;
    if reply != nonce {
        return Err(io::Error::other("probe reply mismatch"));
    }
    Ok(())
}

async fn run_shaped_bulk_starvation_case(shoes_server: bool) -> io::Result<()> {
    use std::sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    };
    use tokio::{net::TcpListener, sync::watch, task::JoinSet};

    let peer_ns = PeerNamespace::new()?;
    run(
        "ip",
        &[
            "link",
            "add",
            "veth_shoes",
            "type",
            "veth",
            "peer",
            "name",
            "veth_peer",
        ],
    )?;
    // Passes the explicit procfs path so iproute2 cannot match a numeric name under /run/netns.
    run(
        "ip",
        &[
            "link",
            "set",
            "veth_peer",
            "netns",
            peer_ns.netns_path().to_str().unwrap(),
        ],
    )?;
    run(
        "ip",
        &["-4", "address", "add", "10.200.0.1/30", "dev", "veth_shoes"],
    )?;
    run("ip", &["link", "set", "veth_shoes", "up"])?;
    // Shapes outer UDP egress from Shoes so SO_SNDBUF backpressures into TxGate and FQ-CoDel.
    run(
        "tc",
        &[
            "qdisc",
            "add",
            "dev",
            "veth_shoes",
            "root",
            "tbf",
            "rate",
            "10mbit",
            "burst",
            "16kb",
            "limit",
            "1500kb",
        ],
    )?;

    peer_ns.run("ip", &["link", "set", "lo", "up"])?;
    peer_ns.run(
        "ip",
        &["-4", "address", "add", "10.200.0.2/30", "dev", "veth_peer"],
    )?;
    peer_ns.run("ip", &["link", "set", "veth_peer", "up"])?;
    peer_ns.run(
        "tc",
        &[
            "qdisc",
            "add",
            "dev",
            "veth_peer",
            "root",
            "netem",
            "delay",
            "50ms",
            "limit",
            "2000",
        ],
    )?;

    let reservation = if shoes_server {
        Some(std::net::UdpSocket::bind("10.200.0.1:0")?)
    } else {
        None
    };
    let shoes_port = reservation
        .as_ref()
        .map(|socket| socket.local_addr().map(|addr| addr.port()))
        .transpose()?;

    peer_ns.run("ip", &["link", "add", "wg0", "type", "wireguard"])?;
    let (local_key, peer_key, wg_addr, wg_route, wg_endpoint) = if shoes_server {
        (
            42,
            41,
            "10.77.0.2/32",
            "10.88.0.1/32",
            Some(format!("10.200.0.1:{}", shoes_port.unwrap())),
        )
    } else {
        (41, 42, "10.77.0.1/32", "10.77.0.2/32", None)
    };
    let mut wg_conf = format!(
        "[Interface]\nPrivateKey={}\n[Peer]\nPublicKey={}\nPresharedKey={}\nAllowedIPs={wg_route}\n",
        config::key(local_key),
        config::public(peer_key),
        config::key(43),
    );
    if let Some(endpoint) = wg_endpoint {
        wg_conf.push_str(&format!("Endpoint={endpoint}\n"));
    }
    peer_ns.wg_with_input(&["setconf", "wg0", "/dev/stdin"], wg_conf.as_bytes())?;
    peer_ns.run("ip", &["link", "set", "wg0", "mtu", "1408", "up"])?;
    peer_ns.run("ip", &["-4", "address", "add", wg_addr, "dev", "wg0"])?;
    peer_ns.run("ip", &["-4", "route", "add", wg_route, "dev", "wg0"])?;

    let (stop_tx, stop_rx) = watch::channel(false);
    let transferred = Arc::new(AtomicU64::new(0));
    let mut servers = JoinSet::new();

    let (bulk_target, probe_target, socks_port, _shoes) = if shoes_server {
        let bulk_listener = TcpListener::bind("127.0.0.1:0").await?;
        let bulk_port = bulk_listener.local_addr()?.port();
        let probe_listener = TcpListener::bind("127.0.0.1:0").await?;
        let probe_port = probe_listener.local_addr()?.port();

        let mut bulk_stop = stop_rx.clone();
        servers.spawn(async move {
            let chunk = vec![0x5au8; 64 * 1024];
            loop {
                tokio::select! {
                    _ = bulk_stop.changed() => break,
                    accepted = bulk_listener.accept() => {
                        let Ok((mut stream, _)) = accepted else {
                            break;
                        };
                        let mut conn_stop = bulk_stop.clone();
                        let chunk = chunk.clone();
                        tokio::spawn(async move {
                            loop {
                                tokio::select! {
                                    _ = conn_stop.changed() => break,
                                    result = stream.write_all(&chunk) => {
                                        if result.is_err() {
                                            break;
                                        }
                                    }
                                }
                            }
                        });
                    }
                }
            }
        });
        let mut probe_stop = stop_rx.clone();
        servers.spawn(async move {
            loop {
                tokio::select! {
                    _ = probe_stop.changed() => break,
                    accepted = probe_listener.accept() => {
                        let Ok((mut stream, _)) = accepted else {
                            break;
                        };
                        tokio::spawn(async move {
                            let mut nonce = [0u8; 16];
                            if stream.read_exact(&mut nonce).await.is_ok() {
                                let _ = stream.write_all(&nonce).await;
                                let _ = stream.shutdown().await;
                            }
                        });
                    }
                }
            }
        });

        let mut ports = PortHelper::new();
        let (_, socks_port) = ports.get_localhost_listener_port();
        let mut endpoint = config::server(shoes_port.unwrap());
        endpoint["address"] = json!(format!("10.200.0.1:{}", shoes_port.unwrap()));
        // Large TCP buffers allow a single bulk download to saturate the shaped WAN link.
        endpoint["protocol"]["resource_limits"] = json!({
            "tcp_buffer_size": 2 * 1024 * 1024,
            "tcp_memory_bytes": 256 * 1024 * 1024,
        });
        let mut socks = config::socks(socks_port);
        socks["rules"] = json!("allow-all-direct");
        drop(reservation);
        let shoes = start_shoes_server(&serde_yaml::to_string(&json!([endpoint, socks])).unwrap())?;
        ports.wait_for_all_ports().await?;
        let target_ip: IpAddr = "10.88.0.1".parse().unwrap();
        (
            SocketAddr::new(target_ip, bulk_port),
            SocketAddr::new(target_ip, probe_port),
            socks_port,
            shoes,
        )
    } else {
        let kernel_port = peer_ns.wg_port("wg0")?;
        let wg_ip: IpAddr = "10.77.0.1".parse().unwrap();
        let bulk_listener = peer_ns.bind_tcp_listener(SocketAddr::new(wg_ip, 0))?;
        let bulk_port = bulk_listener.local_addr()?.port();
        let probe_listener = peer_ns.bind_tcp_listener(SocketAddr::new(wg_ip, 0))?;
        let probe_port = probe_listener.local_addr()?.port();

        let mut bulk_stop = stop_rx.clone();
        let sink_bytes = Arc::clone(&transferred);
        servers.spawn(async move {
            loop {
                tokio::select! {
                    _ = bulk_stop.changed() => break,
                    accepted = bulk_listener.accept() => {
                        let Ok((mut stream, _)) = accepted else {
                            break;
                        };
                        let mut conn_stop = bulk_stop.clone();
                        let sink_bytes = Arc::clone(&sink_bytes);
                        tokio::spawn(async move {
                            let mut buf = vec![0u8; 64 * 1024];
                            loop {
                                tokio::select! {
                                    _ = conn_stop.changed() => break,
                                    result = stream.read(&mut buf) => {
                                        match result {
                                            Ok(0) | Err(_) => break,
                                            Ok(n) => {
                                                sink_bytes.fetch_add(n as u64, Ordering::Relaxed);
                                            }
                                        }
                                    }
                                }
                            }
                        });
                    }
                }
            }
        });
        let mut probe_stop = stop_rx.clone();
        servers.spawn(async move {
            loop {
                tokio::select! {
                    _ = probe_stop.changed() => break,
                    accepted = probe_listener.accept() => {
                        let Ok((mut stream, _)) = accepted else {
                            break;
                        };
                        tokio::spawn(async move {
                            let mut nonce = [0u8; 16];
                            if stream.read_exact(&mut nonce).await.is_ok() {
                                let _ = stream.write_all(&nonce).await;
                                let _ = stream.shutdown().await;
                            }
                        });
                    }
                }
            }
        });

        let mut ports = PortHelper::new();
        let (_, socks_port) = ports.get_localhost_listener_port();
        let mut client = config::client(kernel_port);
        client["client_chains"][0]["address"] = json!(format!("10.200.0.2:{kernel_port}"));
        client["client_chains"][0]["protocol"]["resource_limits"] = json!({
            "tcp_buffer_size": 2 * 1024 * 1024,
            "tcp_memory_bytes": 256 * 1024 * 1024,
        });
        let shoes = start_shoes_server(
            &serde_yaml::to_string(&json!([client, config::socks(socks_port)])).unwrap(),
        )?;
        ports.wait_for_all_ports().await?;
        (
            SocketAddr::new(wg_ip, bulk_port),
            SocketAddr::new(wg_ip, probe_port),
            socks_port,
            shoes,
        )
    };

    // Completes the WireGuard handshake before measuring concurrent probe latency.
    let mut warmup = if shoes_server {
        timeout(Duration::from_secs(5), peer_ns.connect_tcp(probe_target)).await??
    } else {
        timeout(Duration::from_secs(5), connect(socks_port, probe_target)).await??
    };
    timeout(
        Duration::from_secs(5),
        exchange_probe_nonce(&mut warmup, *b"warmup-handshake"),
    )
    .await??;
    drop(warmup);

    let before_transfer = peer_ns.wg_transfer("wg0")?;
    let mut bulk_stop = stop_rx.clone();
    let bulk_task = if shoes_server {
        let bulk_stream =
            timeout(Duration::from_secs(5), peer_ns.connect_tcp(bulk_target)).await??;
        let bulk_transferred = Arc::clone(&transferred);
        tokio::spawn(async move {
            let mut stream = bulk_stream;
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                tokio::select! {
                    _ = bulk_stop.changed() => break,
                    result = stream.read(&mut buf) => {
                        match result {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                bulk_transferred.fetch_add(n as u64, Ordering::Relaxed);
                            }
                        }
                    }
                }
            }
        })
    } else {
        let bulk_stream =
            timeout(Duration::from_secs(5), connect(socks_port, bulk_target)).await??;
        tokio::spawn(async move {
            let mut stream = bulk_stream;
            let chunk = vec![0x5au8; 64 * 1024];
            loop {
                tokio::select! {
                    _ = bulk_stop.changed() => break,
                    result = stream.write_all(&chunk) => {
                        if result.is_err() {
                            break;
                        }
                    }
                }
            }
        })
    };

    // Waits for the bulk transfer to finish slow start and saturate the 10 Mbit/s link.
    timeout(Duration::from_secs(10), async {
        while transferred.load(Ordering::Relaxed) < 2_500_000 {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await?;

    const PROBE_TIMEOUT: Duration = Duration::from_secs(2);
    const PROBE_WAVES: u8 = 6;
    const PROBES_PER_WAVE: u8 = 3;

    let overlimits_before_probes =
        parse_tc_overlimits(&run("tc", &["-s", "qdisc", "show", "dev", "veth_shoes"])?);
    let mut active_probe_bytes = 0u64;
    let mut probe_latencies = Vec::new();
    let mut probe_failures = Vec::new();

    for wave in 0..PROBE_WAVES {
        let wave_before = transferred.load(Ordering::Relaxed);
        let mut wave_set = JoinSet::new();
        for slot in 0..PROBES_PER_WAVE {
            let id = wave * PROBES_PER_WAVE + slot;
            let nonce = [id; 16];
            if shoes_server {
                let socket = peer_ns.tcp_socket_v4()?;
                wave_set.spawn(async move {
                    let started = std::time::Instant::now();
                    let result = timeout(PROBE_TIMEOUT, async {
                        let mut stream = socket.connect(probe_target).await?;
                        exchange_probe_nonce(&mut stream, nonce).await
                    })
                    .await;
                    (id, started.elapsed(), result)
                });
            } else {
                wave_set.spawn(async move {
                    let started = std::time::Instant::now();
                    let result = timeout(PROBE_TIMEOUT, async {
                        let mut stream = connect(socks_port, probe_target).await?;
                        exchange_probe_nonce(&mut stream, nonce).await
                    })
                    .await;
                    (id, started.elapsed(), result)
                });
            }
        }
        while let Some(joined) = wave_set.join_next().await {
            let (id, elapsed, outcome) = joined.map_err(io::Error::other)?;
            match outcome {
                Ok(Ok(())) if elapsed <= PROBE_TIMEOUT => probe_latencies.push(elapsed),
                Ok(Ok(())) => {
                    probe_failures.push(format!("probe {id} exceeded timeout after {elapsed:?}"));
                }
                Ok(Err(error)) => {
                    probe_failures.push(format!("probe {id} failed after {elapsed:?}: {error}"));
                }
                Err(_) => {
                    probe_failures.push(format!("probe {id} timed out after {elapsed:?}"));
                }
            }
        }
        active_probe_bytes += transferred
            .load(Ordering::Relaxed)
            .saturating_sub(wave_before);
        if wave + 1 < PROBE_WAVES {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    let bytes_after_probes = transferred.load(Ordering::Relaxed);
    let qdisc_stats = run("tc", &["-s", "qdisc", "show", "dev", "veth_shoes"])?;
    let overlimits_delta =
        parse_tc_overlimits(&qdisc_stats).saturating_sub(overlimits_before_probes);
    let after_transfer = peer_ns.wg_transfer("wg0")?;

    let _ = stop_tx.send(true);
    let _ = bulk_task.await;
    servers.abort_all();

    eprintln!(
        "shaped WireGuard shoes_server={shoes_server}: transferred={bytes_after_probes} active_probe_bytes={active_probe_bytes} ok={} fail={} max_probe={:?} overlimits_delta={overlimits_delta}\n{qdisc_stats}",
        probe_latencies.len(),
        probe_failures.len(),
        probe_latencies.iter().max(),
    );
    assert!(
        probe_failures.is_empty(),
        "concurrent TCP connections starved under bulk transfer (shoes_server={shoes_server}, {} failures): {:?}\n{}",
        probe_failures.len(),
        probe_failures,
        qdisc_stats,
    );
    assert_eq!(
        probe_latencies.len(),
        usize::from(PROBE_WAVES * PROBES_PER_WAVE)
    );
    assert!(
        active_probe_bytes >= 200_000,
        "bulk transfer did not sustain saturation during probe waves: {active_probe_bytes} bytes"
    );
    assert!(
        overlimits_delta > 0,
        "shaped veth qdisc did not throttle outer UDP traffic during probes:\n{qdisc_stats}"
    );
    assert!(
        after_transfer[0] >= before_transfer[0] + bytes_after_probes,
        "bulk transfer bypassed WireGuard: {:?} -> {:?}, transferred={bytes_after_probes}",
        before_transfer,
        after_transfer,
    );
    Ok(())
}

#[test]
fn shaped_bulk_download_does_not_starve_concurrent_connections() -> io::Result<()> {
    isolated_test(
        "wireguard_kernel::network::shaped_bulk_download_does_not_starve_concurrent_connections",
        run_shaped_bulk_starvation_case(true),
    )
}

#[test]
fn shaped_bulk_upload_does_not_starve_concurrent_connections() -> io::Result<()> {
    isolated_test(
        "wireguard_kernel::network::shaped_bulk_upload_does_not_starve_concurrent_connections",
        run_shaped_bulk_starvation_case(false),
    )
}
