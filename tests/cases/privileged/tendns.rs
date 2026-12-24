use crate::wireguard_support as wg;
use serde_json::{Value, json};
use shoes_test_support::{
    isolated::assert_one_test_passed,
    socks5::Socks5UdpAssociation,
    test_fixture::TEST_UUID,
    test_servers::{start_tcp_stream_echo_server, start_udp_echo_server_with_suffix},
    vless::{
        VlessDestination, XUDP_OPTION_DATA, XUDP_STATUS_NEW, XudpClient, XudpFrame,
        encode_vless_udp_packet, encode_vless_udp_request, parse_uuid,
    },
};
use std::{
    io,
    net::Ipv4Addr,
    process::{Command, Stdio},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tendns::{
    hickory_proto::{
        op::{Message, Query},
        rr::{
            Name, RData, Record, RecordType,
            rdata::{A as Address, TXT as Text},
        },
    },
    names::canonical_name,
    protocol::{Entry, Publication, Secret, Value as Answer, encrypt},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, Lines},
    net::{TcpListener, TcpStream, UdpSocket},
    process::{Child, ChildStderr, ChildStdout},
    time::timeout,
};

const LOCAL: &str = "127.0.0.1";
const TRAP: &str = "127.0.0.2";
const HOST: &str = "hidden.private.test";
const OWNER: &str = "private.test.";
const CONTROL: &str = "ordinary.test";
const INNER: &str = "SHOES_PRIVATE_DNS_NAMESPACE";

// Hides local resolver sockets as well as disabling non-DNS NSS modules.
// Some distributions link resolv.conf into /run.
const SETUP: &str = r#"
set -eu
ip link set lo up
ip route add local default dev lo
target=$(readlink -f /etc/resolv.conf)
mount -t tmpfs tmpfs /run
case "$target" in
    /run/*) mkdir -p "$(dirname "$target")"; touch "$target";;
esac
printf 'nameserver 127.0.0.1\noptions attempts:1 timeout:3\n' >/run/resolv.test
printf 'hosts: dns\n' >/run/nss.test
mount --bind /run/resolv.test /etc/resolv.conf
mount --bind /run/nss.test /etc/nsswitch.conf
export SHOES_PRIVATE_DNS_NAMESPACE=1
exec "$1" --exact tendns_leaks::private_names --nocapture
"#;

#[tokio::test]
async fn private_names() {
    if std::env::var_os(INNER).is_none() {
        let output = Command::new("sudo")
            .args([
                "-n",
                "unshare",
                "-m",
                "-n",
                "--propagation",
                "private",
                "sh",
                "-c",
                SETUP,
                "sh",
            ])
            .arg(std::env::current_exe().unwrap())
            .output()
            .unwrap();
        assert_one_test_passed(&output);
        return;
    }
    use Case::*;
    for case in [
        Control, Proxy, Tcp, System, Udp, ProxyUdp, Intercept, Fake, Hosts, Bootstrap, Wireguard,
        Acme, Rules, Reload, Missing, Expired, Unanswered, SecondHop, Xudp,
    ] {
        eprintln!("Private DNS case {case:?}");
        let deadline = if matches!(case, Unanswered) { 30 } else { 20 };
        timeout(Duration::from_secs(deadline), case.check())
            .await
            .expect("case timed out")
            .unwrap();
    }
}

#[derive(Clone, Copy, Debug)]
enum Case {
    Control,
    Tcp,
    System,
    Udp,
    ProxyUdp,
    Intercept,
    Fake,
    Hosts,
    Bootstrap,
    Wireguard,
    Acme,
    Rules,
    Reload,
    Missing,
    Expired,
    Unanswered,
    Proxy,
    SecondHop,
    Xudp,
}

fn dns_socket(ip: Ipv4Addr) -> io::Result<UdpSocket> {
    let socket = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, None)?;
    socket.set_reuse_address(true)?;
    socket.set_nonblocking(true)?;
    socket.bind(&std::net::SocketAddr::from((ip, 53)).into())?;
    UdpSocket::from_std(socket.into())
}

fn quiet<T: std::fmt::Debug>(result: io::Result<T>) {
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::WouldBlock);
}

impl Case {
    async fn check(self) -> io::Result<()> {
        use Case::*;
        use RecordType::{A, AAAA, TXT};
        let other = dns_socket(Ipv4Addr::UNSPECIFIED)?;
        let dns = dns_socket(Ipv4Addr::LOCALHOST)?;
        let tcp_dns = TcpListener::bind((LOCAL, 53)).await?;
        let mut stray = [0; 512];
        let allowed: &[(&str, RecordType)] = match self {
            Control => &[("ordinary.test.", A), ("ordinary.test.", AAAA)],
            Missing => &[(OWNER, TXT), ("hidden.private.test.", TXT)],
            Bootstrap => &[(OWNER, TXT), ("ordinary.test.", A)],
            _ => &[(OWNER, TXT)],
        };
        let key = Secret::generate().unwrap();
        let owner = canonical_name(OWNER).unwrap();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let publication = Publication {
            issued_at: now - 120,
            expires_at: if matches!(self, Expired) {
                now - 60
            } else {
                now + 600
            },
            entries: vec![Entry {
                subdomain: "hidden".into(),
                value: Answer::A(Ipv4Addr::LOCALHOST),
            }],
        };
        let txt = encrypt(&publication, &Secret::decode(&key).unwrap(), &owner).unwrap();
        let mut observed = Vec::new();
        let mut buffer = [0; 4096];
        let run = self.exercise(&key);
        tokio::pin!(run);
        let mut finished = false;
        // Reads the kernel queue directly after reaping, even if Tokio has no readiness event yet.
        let queue: std::net::UdpSocket = socket2::SockRef::from(&dns).try_clone()?.into();
        loop {
            let (n, from) = if finished {
                match queue.recv_from(&mut buffer) {
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    packet => packet?,
                }
            } else {
                tokio::select! {
                    _ = tcp_dns.accept() => panic!("unexpected TCP DNS"),
                    _ = other.recv(&mut stray) => panic!("unexpected DNS destination"),
                    packet = dns.recv_from(&mut buffer) => packet?,
                    result = &mut run => {
                        result?;
                        finished = true;
                        continue;
                    }
                }
            };
            let request = Message::from_vec(&buffer[..n]).unwrap();
            assert_eq!(request.queries.len(), 1);
            let question = &request.queries[0];
            let name = question.name().clone();
            let kind = question.query_type();
            let host = name.to_ascii().to_ascii_lowercase();
            eprintln!("record: {host} {kind}");
            observed.push((host.clone(), kind));
            let data = match kind {
                A => Some(RData::A(Address(if host == "ordinary.test." {
                    Ipv4Addr::LOCALHOST
                } else {
                    TRAP.parse().unwrap()
                }))),
                TXT if host == OWNER => match self {
                    Missing => None,
                    Unanswered => continue,
                    _ => Some(RData::TXT(Text::new(vec![txt.clone()]))),
                },
                _ => None,
            };
            let mut response = request.into_response();
            if let Some(data) = data {
                response.answers.push(Record::from_rdata(name, 0, data));
            }
            if !finished {
                dns.send_to(&response.to_vec().unwrap(), from).await?;
            }
        }
        quiet(tcp_dns.into_std()?.accept());
        quiet(other.into_std()?.recv(&mut stray));
        assert!(
            observed
                .iter()
                .all(|(name, kind)| allowed.contains(&(name, *kind))),
            "{self:?} leaked {observed:?}"
        );
        for &(name, kind) in allowed {
            if kind != AAAA {
                assert!(
                    observed.contains(&(name.to_owned(), kind)),
                    "{self:?} missing {name} {kind}: {observed:?}"
                );
            }
        }
        Ok(())
    }
}

struct Shoes {
    child: Child,
    out: Lines<BufReader<ChildStdout>>,
    err: Lines<BufReader<ChildStderr>>,
    path: tempfile::NamedTempFile,
}

impl Shoes {
    async fn start(config: Value) -> io::Result<Self> {
        let path = tempfile::Builder::new().suffix(".yaml").tempfile()?;
        std::fs::write(path.path(), config.to_string())?;
        let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_shoes"))
            .args(["-t", "1", "--no-reload"])
            .arg(path.path())
            .kill_on_drop(true)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let mut process = Self {
            out: BufReader::new(child.stdout.take().unwrap()).lines(),
            err: BufReader::new(child.stderr.take().unwrap()).lines(),
            child,
            path,
        };
        process.wait("Servers ready").await?;
        Ok(process)
    }

    async fn wait(&mut self, marker: &str) -> io::Result<()> {
        loop {
            let line = tokio::select! {
                line = self.out.next_line() => line?,
                line = self.err.next_line() => line?,
            }
            .ok_or_else(|| io::Error::other(format!("Shoes exited before {marker}")))?;

            if line.contains(marker) {
                return Ok(());
            }
        }
    }

    async fn stop(mut self) -> io::Result<()> {
        assert!(
            Command::new("kill")
                .arg("-TERM")
                .arg(self.child.id().unwrap().to_string())
                .status()?
                .success()
        );
        assert!(self.child.wait().await?.success());
        Ok(())
    }

    async fn reload(&mut self, config: &Value, marker: &str) -> io::Result<()> {
        std::fs::write(self.path.path(), config.to_string())?;
        assert!(
            Command::new("kill")
                .arg("-HUP")
                .arg(self.child.id().unwrap().to_string())
                .status()?
                .success()
        );
        self.wait(marker).await
    }
}

async fn socks(entry: u16, host: &str, port: u16, success: bool) -> io::Result<()> {
    let mut stream = TcpStream::connect((LOCAL, entry)).await?;
    stream.write_all(&[5, 1, 0]).await?;
    assert_eq!(stream.read_u16().await?, 0x0500);
    let mut request = vec![5, 1, 0, 3, host.len() as u8];
    request.extend(host.as_bytes());
    request.extend(port.to_be_bytes());
    stream.write_all(&request).await?;
    let mut response = [0; 10];
    stream.read_exact(&mut response).await?;
    assert_eq!(response[0], 5);
    assert_eq!(response[1] == 0, success, "SOCKS reply {response:?}");
    if success {
        echo(stream).await?;
    }
    Ok(())
}

async fn echo(mut stream: TcpStream) -> io::Result<()> {
    stream.write_all(b"test").await?;
    let mut reply = [0; 4];
    stream.read_exact(&mut reply).await?;
    assert_eq!(&reply, b"test");
    Ok(())
}

async fn proxy(listener: &TcpListener, port: u16) -> io::Result<()> {
    let (mut stream, _) = listener.accept().await?;
    let mut greeting = [0; 3];
    stream.read_exact(&mut greeting).await?;
    assert_eq!(greeting, [5, 1, 0]);
    stream.write_all(&[5, 0]).await?;
    let mut request = [0; 8];
    stream.read_exact(&mut request).await?;
    assert_eq!(request, [5, 1, 0, 1, 127, 0, 0, 1]);
    assert_eq!(stream.read_u16().await?, port);
    let mut upstream = TcpStream::connect((LOCAL, port)).await?;
    stream.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
    tokio::io::copy_bidirectional(&mut stream, &mut upstream).await?;
    Ok(())
}

async fn udp_proxy(listener: &TcpListener, port: u16) -> io::Result<()> {
    let (mut stream, _) = listener.accept().await?;
    let target = VlessDestination::Ip(([127, 0, 0, 1], port).into());
    let mut expected = encode_vless_udp_request(parse_uuid(TEST_UUID)?, &target)?;
    let packet = encode_vless_udp_packet(b"test")?;
    expected.extend_from_slice(&packet);
    let mut request = vec![0; expected.len()];
    stream.read_exact(&mut request).await?;
    assert_eq!(request, expected);
    stream.write_all(&[0, 0]).await?;
    stream.write_all(&packet).await
}

async fn intercepted(entry: u16, fake: bool, port: u16) -> io::Result<()> {
    let mut query = Message::query();
    query.metadata.id = 77;
    query.add_query(Query::query(Name::from_ascii(HOST).unwrap(), RecordType::A));
    let bytes = query.to_vec().unwrap();
    let answer = if fake {
        Socks5UdpAssociation::connect(LOCAL, entry)
            .await?
            .send_to("198.18.0.1:53".parse().unwrap(), &bytes)
            .await?
    } else {
        assert!(
            Command::new("ip")
                .args(["route", "add", "10.77.1.2/32", "dev", "private0"])
                .status()?
                .success()
        );
        let socket = UdpSocket::bind("10.77.1.1:0").await?;
        socket.connect("10.77.1.2:53").await?;
        socket.send(&bytes).await?;
        let mut answer = vec![0; 4096];
        let n = socket.recv(&mut answer).await?;
        answer.truncate(n);
        answer
    };
    let response = Message::from_vec(&answer).unwrap();
    assert_eq!(response.metadata.id, 77);
    let RData::A(ip) = &response.answers[0].data else {
        panic!("missing address")
    };
    if fake {
        assert_eq!(ip.0.octets()[0], 198);
        echo(shoes_test_support::wireguard::connect(entry, (ip.0, port).into()).await?).await?;
    } else {
        assert_eq!(ip.0, Ipv4Addr::LOCALHOST);
    }
    Ok(())
}

async fn rules(origin: &TcpListener) -> io::Result<()> {
    let (mut stream, _) = origin.accept().await?;
    let mut request = vec![];
    while !request.ends_with(b"\r\n\r\n") {
        request.push(stream.read_u8().await?);
        assert!(request.len() < 16384);
    }
    assert!(request.starts_with(b"GET /rules.json "));
    let body = r#"{"version":1,"rules":[{"ip_cidr":["192.0.2.0/24"]}]}"#;
    stream
        .write_all(
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
            .as_bytes(),
        )
        .await
}

async fn xudp(entry: u16, port: u16) -> io::Result<()> {
    let mut client = XudpClient::connect(
        TcpStream::connect((LOCAL, entry)).await?,
        parse_uuid(TEST_UUID)?,
    )
    .await?;
    client
        .send_frame(&XudpFrame {
            session_id: 1,
            status: XUDP_STATUS_NEW,
            options: XUDP_OPTION_DATA,
            destination: Some(VlessDestination::Domain(HOST.into(), port)),
            payload: Some(b"test".to_vec()),
        })
        .await?;
    let reply = client.recv_frame(Duration::from_secs(10)).await?;
    assert_eq!(reply.payload.as_deref(), Some(b"test".as_slice()));
    Ok(())
}

impl Case {
    async fn exercise(self, key: &str) -> io::Result<()> {
        // Separate ports prevent delayed traffic from reaching the next fixture.
        let port = 9090 + self as u16;
        let trap = TcpListener::bind((TRAP, port)).await?;
        let udp_trap = UdpSocket::bind((TRAP, port)).await?;
        let mut bytes = [0; 512];
        tokio::select! {
            biased;
            _ = trap.accept() => panic!("TCP reached the ordinary DNS trap"),
            _ = udp_trap.recv(&mut bytes) => panic!("UDP reached the ordinary DNS trap"),
            result = self.run(key, port) => result?,
        }
        quiet(trap.into_std()?.accept());
        quiet(udp_trap.into_std()?.recv(&mut bytes));
        Ok(())
    }

    async fn run(self, key: &str, port: u16) -> io::Result<()> {
        use Case::*;
        let dir = tempfile::tempdir()?;
        let entry = 1080 + self as u16;
        let policy = json!({"global_settings":{"tendns":{"discovery":[{"domain":"private.test","key":key}]}}});
        let mut listener = json!({"address":format!("0.0.0.0:{entry}"),"protocol":{"type":"socks","udp_enabled":true}});
        let mut config = vec![policy];
        let first = TcpListener::bind((LOCAL, 0)).await?;
        let second = TcpListener::bind((LOCAL, 0)).await?;
        let failure = matches!(self, Missing | Expired | Unanswered);
        let mut server = None;
        match self {
            Intercept => config.push(json!({"device_name":"private0","address":"10.77.1.1",
                "netmask":"255.255.255.255","dns_hijack":true,"rules":"allow-all-direct"})),
            System => listener["dns"] = json!({"servers":"system"}),
            ProxyUdp => listener["rules"] = json!([{"masks":{"any_destination":true},"action":"allow",
                "client_chain":[{"address":first.local_addr()?.to_string(),"protocol":{"type":"vless","user_id":TEST_UUID}}]}]),
            Fake => listener["dns"] = json!({"fake_ip":true}),
            Hosts => listener["dns"] = json!({"hosts":{"other.test":"192.0.2.10"}}),
            Bootstrap => listener["dns"] = json!({"servers":[{"url":format!("udp://{HOST}:53"),"ip_strategy":"ipv4_only"}]}),
            Wireguard => {
                let mut remote = wg::server(port);
                remote["address"] = json!(format!("{LOCAL}:{port}"));
                server = Some(Shoes::start(json!([remote])).await?);
                let mut client = wg::client(port);
                client["client_chains"][0]["address"] = json!(format!("{HOST}:{port}"));
                config.push(client);
                listener = wg::socks(entry);
            }
            Acme => config.push(json!({"certificate_source":"managed","type":"acme","domains":["server.test"],
                "directory_url":format!("https://{HOST}:{port}/directory"),"state_dir":dir.path().join("acme"),
                "challenge":{"type":"http01","listen":["127.0.0.1:8080"]}})),
            Rules => listener["rules"] = json!([
                {"url":format!("http://{HOST}:{port}/rules.json"),"update_interval":"7d",
                "download":{"client_chain":"direct","bootstrap_url":"system"},"action":"block"},
                {"masks":{"any_destination":true},"action":"allow"}]),
            Xudp => listener["protocol"] = wg::vless_protocol(),
            Proxy | SecondHop | Missing | Expired | Unanswered => {
                let mut chain = vec![json!({"address":first.local_addr()?.to_string(),"protocol":{"type":"socks"}})];
                if matches!(self, SecondHop) {
                    chain.push(json!({"address":format!("{HOST}:{}",second.local_addr()?.port()),"protocol":{"type":"socks"}}));
                }
                listener["rules"] = json!([{"masks":{"any_destination":true},"action":"allow","client_chain":chain}]);
            }
            _ => {}
        }
        config.push(listener);
        let mut config = Value::Array(config);

        if matches!(self, Rules | Acme) {
            let origin = TcpListener::bind((LOCAL, port)).await?;
            if matches!(self, Rules) {
                let (shoes, ()) = tokio::try_join!(Shoes::start(config), rules(&origin))?;
                shoes.stop().await?;
            } else {
                let shoes = Shoes::start(config).await?;
                let (mut tls, _) = origin.accept().await?;
                assert_eq!(tls.read_u8().await?, 22);
                shoes.stop().await?;
            }
            return Ok(());
        }
        let initial = if matches!(self, Reload) {
            json!([config[1]])
        } else {
            config.clone()
        };
        let mut shoes = Shoes::start(initial).await?;
        if matches!(self, Udp | ProxyUdp | Xudp) {
            let _echo = start_udp_echo_server_with_suffix(LOCAL, port, b"").await?;
            if matches!(self, Xudp) {
                xudp(entry, port).await?;
                return shoes.stop().await;
            }
            let udp = Socks5UdpAssociation::connect(LOCAL, entry).await?;
            let request = udp.send_to_hostname(HOST, port, b"test");
            let reply = if matches!(self, ProxyUdp) {
                tokio::try_join!(request, udp_proxy(&first, port))?.0
            } else {
                request.await?
            };
            assert_eq!(reply, b"test");
            drop(udp);
            return shoes.stop().await;
        }
        let _echo = start_tcp_stream_echo_server(LOCAL, port).await?;
        match self {
            Control | Bootstrap => socks(entry, CONTROL, port, true).await?,
            Intercept | Fake => intercepted(entry, matches!(self, Fake), port).await?,
            Wireguard => {
                echo(
                    shoes_test_support::wireguard::connect(entry, ([10, 77, 0, 1], port).into())
                        .await?,
                )
                .await?;
            }
            Reload => {
                shoes.reload(&config, "Servers ready").await?;
                socks(entry, HOST, port, true).await?;
                config[0]["global_settings"]["tendns"]["discovery"][0]["key"] =
                    json!(Secret::generate().unwrap());
                config.as_array_mut().unwrap().push(json!({"path":dir.path().join("missing/listener.sock"),"protocol":{"type":"socks"}}));
                shoes.reload(&config, "Reload rejected").await?;
                socks(entry, HOST, port, true).await?;
            }
            Proxy => {
                tokio::try_join!(socks(entry, HOST, port, true), proxy(&first, port))?;
            }
            SecondHop => {
                tokio::try_join!(
                    socks(entry, HOST, port, true),
                    proxy(&first, second.local_addr()?.port()),
                    proxy(&second, port)
                )?;
            }
            _ if failure => {
                tokio::select! {
                    biased;
                    _ = first.accept() => panic!("proxy contacted for failed publication"),
                    result = async {
                        socks(entry, HOST, port, false).await?;
                        shoes.stop().await
                    } => result?,
                }
                quiet(first.into_std()?.accept());
                return Ok(());
            }
            _ => socks(entry, HOST, port, true).await?,
        }
        shoes.stop().await?;
        if let Some(server) = server {
            server.stop().await?;
        }
        Ok(())
    }
}
