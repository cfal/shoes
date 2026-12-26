//! MASQUE request routing shared by the HTTP/2 and HTTP/3 listeners.
mod auth;
mod capsules;
mod h2;
mod h3;
mod ip_pool;
#[cfg(test)]
mod tests;

pub(crate) use h2::MasqueH2Server;
pub(crate) use h3::MasqueH3Server;

use bytes::Bytes;
use futures::StreamExt;
use http::StatusCode;
use std::{future::poll_fn, io, net::SocketAddr, pin::Pin, sync::Arc};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::{
    address::{Address, NetLocation},
    async_stream::AsyncMessageStream,
    client_proxy_selector::{ClientProxySelector, ConnectDecision},
    config::MasqueServerConfig,
    control::flows::FlowInfo,
    resolver::Resolver,
    tcp::ingress::PreparedTcp,
    util::timeout_stream_setup,
};

const CHALLENGE: &str = "Basic realm=\"masque\"";

pub(crate) fn validate(config: &mut MasqueServerConfig) -> io::Result<()> {
    let invalid = |msg| io::Error::new(io::ErrorKind::InvalidInput, msg);
    for user in config.users.iter() {
        auth::Credential::new(user)?;
    }
    if !(1280..=1500).contains(config.mtu.get_or_insert(1280)) {
        return Err(invalid("MASQUE mtu must be in 1280..=1500"));
    }
    for (prefix, default) in [
        (&mut config.udp_path_prefix, "/.well-known/masque/udp/"),
        (&mut config.tcp_path_prefix, "/.well-known/masque/tcp/"),
        (&mut config.ip_path_prefix, "/.well-known/masque/ip/"),
    ] {
        let prefix = prefix.get_or_insert_with(|| default.to_owned());
        if !prefix.starts_with('/') || !prefix.ends_with('/') || prefix.contains(['?', '#']) {
            return Err(invalid("MASQUE path prefix must begin and end with /"));
        }
    }
    ip_pool::networks(config)?;
    if config.connect_ip || config.resource_limits.is_some() {
        let limits = crate::config::wireguard::device_limits(
            &config.resource_limits.take().unwrap_or_default(),
        );
        limits.validate()?;
        config.resource_limits = Some(limits);
    }
    Ok(())
}

struct Service {
    config: MasqueServerConfig,
    users: Vec<auth::Credential>,
    selector: Arc<ClientProxySelector>,
    resolver: Arc<dyn Resolver>,
    #[cfg(unix)]
    pool: Arc<ip_pool::IpPool>,
    #[cfg(unix)]
    routes: Bytes,
}

struct Request<'a> {
    method: &'a str,
    authority: &'a str,
    path: &'a str,
    protocol: Option<&'a str>,
    authorization: Option<&'a str>,
    peer: Option<SocketAddr>,
}

enum Target {
    Tcp(NetLocation),
    Udp(NetLocation),
    #[cfg(unix)]
    Ip,
}

trait Response {
    type Stream: AsyncRead + AsyncWrite + Send + Unpin;
    async fn respond(self, status: StatusCode, extended: bool) -> io::Result<Option<Self::Stream>>;
}

fn path_target(path: &str, prefix: &str) -> Option<NetLocation> {
    let (host, port) = path
        .strip_prefix(prefix)?
        .strip_suffix('/')?
        .split_once('/')?;
    if !port.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let port = port.parse().ok()?;
    let host = percent_encoding::percent_decode_str(host)
        .decode_utf8()
        .ok()?;
    if port == 0
        || host.is_empty()
        || host.contains(['/', '@', '%', '?', '#'])
        || host.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return None;
    }
    let address = Address::from(&host).ok()?;
    if host.contains([':', '[', ']']) && !address.is_ipv6() {
        return None;
    }
    Some(NetLocation::new(address, port))
}

impl Service {
    fn new(
        mut config: MasqueServerConfig,
        selector: Arc<ClientProxySelector>,
        resolver: Arc<dyn Resolver>,
    ) -> io::Result<Arc<Self>> {
        validate(&mut config)?;
        let users = config
            .users
            .iter()
            .map(auth::Credential::new)
            .collect::<io::Result<_>>()?;
        #[cfg(unix)]
        let (pools, routes) = ip_pool::networks(&config)?;
        Ok(Arc::new(Self {
            config,
            users,
            selector,
            resolver,
            #[cfg(unix)]
            pool: ip_pool::IpPool::new(pools),
            #[cfg(unix)]
            routes: capsules::routes(&routes)?,
        }))
    }

    fn target(&self, request: &Request<'_>) -> Result<Target, StatusCode> {
        let identity = auth::authenticate(&self.users, request.authorization)
            .ok_or(StatusCode::PROXY_AUTHENTICATION_REQUIRED)?;
        log::debug!(
            "MASQUE user {identity:?} from {:?} requested {:?}",
            request.peer,
            request.protocol
        );
        if request.method != "CONNECT" {
            return Err(StatusCode::METHOD_NOT_ALLOWED);
        }
        let config = &self.config;
        let path = request.path.split('?').next().unwrap();
        let bad = StatusCode::BAD_REQUEST;
        match request.protocol {
            None if config.connect_tcp => {
                if !request.path.is_empty() || request.authority.contains('@') {
                    return Err(bad);
                }
                let target =
                    NetLocation::from_authority(request.authority, None).map_err(|_| bad)?;
                if target.port() == 0 {
                    return Err(bad);
                }
                Ok(Target::Tcp(target))
            }
            Some("connect-tcp") if config.connect_tcp => {
                path_target(path, config.tcp_path_prefix.as_deref().unwrap())
                    .map(Target::Tcp)
                    .ok_or(bad)
            }
            Some("connect-udp") if config.connect_udp => {
                path_target(path, config.udp_path_prefix.as_deref().unwrap())
                    .map(Target::Udp)
                    .ok_or(bad)
            }
            Some("connect-ip" | "cf-connect-ip") if config.connect_ip => {
                if path != "/" && !path.starts_with(config.ip_path_prefix.as_deref().unwrap()) {
                    return Err(bad);
                }
                #[cfg(unix)]
                return Ok(Target::Ip);
                #[cfg(not(unix))]
                return Err(StatusCode::NOT_IMPLEMENTED);
            }
            None | Some("connect-tcp" | "connect-udp" | "connect-ip" | "cf-connect-ip") => {
                Err(StatusCode::FORBIDDEN)
            }
            _ => Err(StatusCode::NOT_IMPLEMENTED),
        }
    }

    async fn serve(
        &self,
        request: Request<'_>,
        response: impl Response,
        datagrams: impl Datagrams,
    ) -> io::Result<()> {
        let extended = request.protocol.is_some();
        let target = match self.target(&request) {
            Ok(target) => target,
            Err(status) => return response.respond(status, false).await.map(drop),
        };
        match target {
            Target::Tcp(target) => {
                let prepared = match PreparedTcp::new(&self.selector, target, Vec::new()) {
                    Ok(p) => p.with_source(request.peer),
                    Err(_) => {
                        return response
                            .respond(StatusCode::BAD_GATEWAY, false)
                            .await
                            .map(drop);
                    }
                };
                // Sniffing needs the first tunneled bytes. Otherwise dial before returning 200.
                let (mut stream, routed) = if prepared.needs_sniff_read() {
                    let mut stream = response.respond(StatusCode::OK, extended).await?.unwrap();
                    let route = timeout_stream_setup(prepared.route(
                        &mut stream,
                        &self.selector,
                        &self.resolver,
                    ))
                    .await?;
                    (
                        stream,
                        timeout_stream_setup(route.connect(&self.resolver)).await?,
                    )
                } else {
                    let routed = timeout_stream_setup(async {
                        prepared
                            .route(&mut tokio::io::empty(), &self.selector, &self.resolver)
                            .await?
                            .connect(&self.resolver)
                            .await
                    })
                    .await;
                    let routed = match routed {
                        Ok(r) if r.setup.is_some() => r,
                        Ok(_) => {
                            return response
                                .respond(StatusCode::FORBIDDEN, false)
                                .await
                                .map(drop);
                        }
                        Err(_) => {
                            return response
                                .respond(StatusCode::BAD_GATEWAY, false)
                                .await
                                .map(drop);
                        }
                    };
                    (
                        response.respond(StatusCode::OK, extended).await?.unwrap(),
                        routed,
                    )
                };
                let Some(mut upstream) = routed.setup else {
                    return Ok(());
                };
                crate::tcp::relay::exchange_separately(
                    &mut stream,
                    &mut upstream.client_stream,
                    upstream.early_data.take(),
                    &routed.prefix,
                )
                .await?;
                tokio::io::copy_bidirectional(&mut stream, &mut upstream.client_stream).await?;
                Ok(())
            }
            Target::Udp(target) => {
                let upstream = timeout_stream_setup(async {
                    match self
                        .selector
                        .judge(target.clone().into(), &self.resolver)
                        .await?
                    {
                        ConnectDecision::Block => Ok(None),
                        ConnectDecision::Allow {
                            chain_group,
                            remote_location,
                        } => chain_group
                            .connect_udp_with_info(
                                &self.resolver,
                                remote_location,
                                FlowInfo {
                                    source: request.peer,
                                    inbound_type: self.selector.inbound_type(),
                                    original: Some(target),
                                    ..Default::default()
                                },
                            )
                            .await
                            .map(Some),
                    }
                })
                .await;
                let udp = match upstream {
                    Ok(Some(udp)) => udp,
                    Ok(None) => {
                        return response
                            .respond(StatusCode::FORBIDDEN, false)
                            .await
                            .map(drop);
                    }
                    Err(_) => {
                        return response
                            .respond(StatusCode::BAD_GATEWAY, false)
                            .await
                            .map(drop);
                    }
                };
                let stream = response.respond(StatusCode::OK, true).await?.unwrap();
                relay_udp(stream, datagrams, udp).await
            }
            #[cfg(unix)]
            Target::Ip => self.serve_ip(response, datagrams).await,
        }
    }
}

trait Datagrams {
    async fn receive(&mut self) -> Bytes;
    fn send(&self, packet: &[u8]) -> io::Result<bool>;
}

struct Packets<D, W> {
    datagrams: D,
    writer: W,
}

impl<D: Datagrams, W: AsyncWrite + Unpin> Packets<D, W> {
    async fn send(&mut self, packet: &[u8]) -> io::Result<()> {
        if !self.datagrams.send(packet)? {
            self.writer
                .write_all(&capsules::encode(capsules::DATAGRAM, packet)?)
                .await?;
            self.writer.flush().await?;
        }
        Ok(())
    }
}

// Keep partially read capsules across select! iterations and interleaved QUIC datagrams.
fn incoming(
    reader: impl AsyncRead + Unpin,
) -> impl futures::Stream<Item = io::Result<(u64, Bytes)>> {
    futures::stream::try_unfold(reader, |mut reader| async move {
        Ok(capsules::read(&mut reader)
            .await?
            .map(|frame| (frame, reader)))
    })
}

fn payload(frame: &Bytes) -> io::Result<Option<&[u8]>> {
    let mut data = &frame[..];
    Ok((capsules::take(&mut data)? == 0).then_some(data))
}

async fn relay_udp(
    stream: impl AsyncRead + AsyncWrite + Unpin,
    datagrams: impl Datagrams,
    mut udp: Box<dyn AsyncMessageStream>,
) -> io::Result<()> {
    let (reader, writer) = tokio::io::split(stream);
    let mut packets = Packets { datagrams, writer };
    let mut frames = std::pin::pin!(incoming(reader));
    let mut buf = vec![0; 65536];
    poll_fn(|cx| Pin::new(&mut *udp).poll_flush_message(cx)).await?;
    loop {
        let mut read = ReadBuf::new(&mut buf);
        let frame = tokio::select! {
            frame = frames.next() => match frame.transpose()? {
                None => return packets.writer.shutdown().await,
                Some((capsules::DATAGRAM,data)) => data,
                _ => continue,
            },
            data = packets.datagrams.receive() => data,
            result = poll_fn(|cx| Pin::new(&mut *udp).poll_read_message(cx,&mut read)) => {
                result?;
                if read.filled().is_empty() && udp.read_message_eof_on_empty() { return packets.writer.shutdown().await; }
                packets.send(read.filled()).await?;
                continue;
            }
        };
        if let Some(data) = payload(&frame)? {
            poll_fn(|cx| Pin::new(&mut *udp).poll_write_message(cx, data)).await?;
            poll_fn(|cx| Pin::new(&mut *udp).poll_flush_message(cx)).await?;
        }
    }
}

#[cfg(unix)]
mod ip {
    use super::*;
    use crate::ip_stack::{driver::PacketStack, packet::PacketBuffer};
    use std::net::IpAddr;
    use tokio::task::JoinSet;

    // Cancellation also runs Drop. Joining the packet thread must never block a Tokio worker.
    struct StackOwner(Option<PacketStack>);
    impl Drop for StackOwner {
        fn drop(&mut self) {
            let stack = self.0.take();
            tokio::task::spawn_blocking(move || drop(stack));
        }
    }

    fn source(data: &[u8]) -> Option<IpAddr> {
        match data.first()? >> 4 {
            4 if data.len() >= 20 => {
                Some(IpAddr::from(<[u8; 4]>::try_from(&data[12..16]).unwrap()))
            }
            6 if data.len() >= 40 => {
                Some(IpAddr::from(<[u8; 16]>::try_from(&data[8..24]).unwrap()))
            }
            _ => None,
        }
    }

    impl Service {
        pub(super) async fn serve_ip(
            &self,
            response: impl Response,
            datagrams: impl Datagrams,
        ) -> io::Result<()> {
            let Some(mut lease) = self.pool.lease() else {
                return response
                    .respond(StatusCode::SERVICE_UNAVAILABLE, false)
                    .await
                    .map(drop);
            };
            let mtu = self.config.mtu.unwrap();
            let limits = self.config.resource_limits.clone().unwrap();
            let mut owner = StackOwner(Some(PacketStack::new(
                self.pool.gateways(),
                mtu as u16,
                true,
                limits.clone(),
            )?));
            let stack = owner.0.as_mut().unwrap();
            let mut stream = response.respond(StatusCode::OK, true).await?.unwrap();
            stream
                .write_all(&capsules::assignment(&mut lease, None)?)
                .await?;
            stream.write_all(&self.routes).await?;
            stream.flush().await?;

            let (reader, writer) = crate::tun::udp_handler::UdpHandler::new(
                stack.udp.take().unwrap(),
                stack.replies.clone(),
                stack.handle.wake.clone(),
            )
            .split();
            let udp = crate::tun::udp_manager::TunUdpManager::new(
                reader,
                writer,
                self.selector.clone(),
                self.resolver.clone(),
                limits,
            );
            let mut tcp = stack.tcp.take().unwrap();
            let mut flows = JoinSet::new();
            let mut manager = std::pin::pin!(udp.run());
            let (reader, writer) = tokio::io::split(stream);
            let mut packets = Packets { datagrams, writer };
            let mut frames = std::pin::pin!(incoming(reader));
            let mut output = stack.output.take().unwrap();
            let mut batch = Vec::with_capacity(32);
            loop {
                let frame = tokio::select! {
                    result = &mut manager => return result,
                    _ = &mut stack.done => return Ok(()),
                    _ = flows.join_next(), if !flows.is_empty() => continue,
                    accepted = tcp.recv() => {
                        let Some(flow) = accepted else { return Ok(()); };
                        let selector = self.selector.clone();
                        let resolver = self.resolver.clone();
                        crate::network_tasks::spawn_in(&mut flows,async move {
                            let target = NetLocation::from_ip_addr(flow.target.ip(),flow.target.port());
                            let _ = crate::tun::handle_tcp_connection(flow.connection,target,selector,resolver,Some(flow.source)).await;
                        });
                        continue;
                    }
                    count = output.recv_batch(&mut batch,32) => {
                        if count == 0 { return Ok(()); }
                        for packet in batch.drain(..) { packets.send(&packet).await?; }
                        continue;
                    }
                    frame = frames.next() => match frame.transpose()? {
                        None => return packets.writer.shutdown().await,
                        Some((capsules::DATAGRAM,data)) => data,
                        Some((capsules::ADDRESS_REQUEST,request)) => {
                            let reply = capsules::assignment(&mut lease,Some(&request))?;
                            packets.writer.write_all(&reply).await?;
                            packets.writer.flush().await?;
                            continue;
                        }
                        _ => continue,
                    },
                    data = packets.datagrams.receive() => data,
                };
                if let Some(data) = payload(&frame)?
                    && data.len() <= mtu
                    && source(data).is_some_and(|ip| lease.addresses.contains(&ip))
                    && stack
                        .input
                        .try_send(PacketBuffer::copy_from_slice(data))
                        .is_ok()
                {
                    stack.handle.wake.notify();
                }
            }
        }
    }
}
