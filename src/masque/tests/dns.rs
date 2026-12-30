use std::{net::IpAddr, sync::Arc, time::Duration};

use futures::{StreamExt, stream::FuturesUnordered};
use hickory_resolver::proto::{
    op::{Message, MessageType},
    rr::{
        Name, RData, Record, RecordType,
        rdata::{A, AAAA, SOA},
    },
};
use tokio::time::{Instant, sleep, timeout};

use super::{h3, pair, stack};
use crate::masque::dns::Cache;

const HOST: &str = "inside.test";

fn soa(message: &mut Message, ttl: u32, minimum: u32) {
    message.add_authority(Record::from_rdata(
        Name::from_ascii("test.").unwrap(),
        ttl,
        RData::SOA(SOA::new(Name::root(), Name::root(), 1, 60, 60, 60, minimum)),
    ));
}

fn address(message: &mut Message) {
    let query = &message.queries[0];
    let data = match query.query_type {
        RecordType::A => RData::A(A("192.0.2.42".parse().unwrap())),
        RecordType::AAAA => RData::AAAA(AAAA("2001:db8::42".parse().unwrap())),
        _ => panic!("unexpected query"),
    };
    message.add_answer(Record::from_rdata(query.name.clone(), 300, data));
}

fn dns_reply(ip: &[u8], msg: &Message) -> Vec<u8> {
    let mut data = Vec::new();
    etherparse::PacketBuilder::ipv4(
        ip[16..20].try_into().unwrap(),
        ip[12..16].try_into().unwrap(),
        64,
    )
    .udp(53, u16::from_be_bytes([ip[20], ip[21]]))
    .write(&mut data, &msg.to_vec().unwrap())
    .unwrap();
    data
}

// Delay replies independently so both families can be in flight at once.
async fn serve_until<F: Future>(
    peer: &quinn::Connection,
    lookup: F,
    mut respond: impl FnMut(u8, &mut Message) -> Option<Duration>,
) -> F::Output {
    let mut replies = FuturesUnordered::new();
    tokio::pin!(lookup);
    let deadline = sleep(Duration::from_secs(3));
    tokio::pin!(deadline);
    loop {
        tokio::select! {
            result = &mut lookup => return result,
            _ = &mut deadline => panic!("DNS lookup timed out"),
            Some(reply) = replies.next(), if !replies.is_empty() => {
                peer.send_datagram(reply).unwrap();
            }
            frame = peer.read_datagram() => {
                let frame = frame.unwrap();
                let ip = h3::decode(&frame).unwrap();
                assert_eq!(&ip[22..24], &53u16.to_be_bytes());
                let mut msg = crate::dns::decode_message(&ip[28..]).unwrap();
                msg.metadata.message_type = MessageType::Response;
                if let Some(delay) = respond(ip[19], &mut msg) {
                    let data = dns_reply(ip, &msg);
                    replies.push(async move {
                        if !delay.is_zero() {
                            sleep(delay).await;
                        }
                        h3::encode(&data)
                    });
                }
            }
        }
    }
}

#[tokio::test]
async fn single_family_answers_are_cached() {
    let (_client, _server, conn, peer) = pair().await;
    let assigned = ["192.0.2.1".parse().unwrap(), "2001:db8::1".parse().unwrap()];
    let stack = Arc::new(stack::start(stack::Tunnel::H3(conn), &assigned, 1280).unwrap());
    let servers = [2, 3, 4, 5].map(|n| IpAddr::from([192, 0, 2, n]));
    for (kind, expected) in [
        (RecordType::A, "192.0.2.42"),
        (RecordType::AAAA, "2001:db8::42"),
    ] {
        let cache = Cache::default();
        let mut queries = Vec::new();
        for attempt in 1..=3 {
            let start = Instant::now();
            let ips = serve_until(
                &peer,
                cache.lookup(&stack, &servers, &assigned, HOST),
                |server, msg| {
                    let qtype = msg.queries[0].query_type;
                    queries.push((server, qtype));
                    if qtype == kind {
                        address(msg);
                    } else {
                        soa(msg, 300, 300);
                    }
                    Some(Duration::from_millis(50))
                },
            )
            .await
            .unwrap();
            eprintln!(
                "{kind} lookup {attempt}: {:?}, {} total queries",
                start.elapsed(),
                queries.len()
            );
            assert_eq!(ips, [expected.parse::<IpAddr>().unwrap()]);
        }
        assert_eq!(queries.len(), 2);
        assert!(queries.contains(&(2, RecordType::A)));
        assert!(queries.contains(&(2, RecordType::AAAA)));
    }
}

#[tokio::test]
async fn negative_answers_stop_failover_and_require_soa_for_caching() {
    use hickory_resolver::proto::{op::ResponseCode, rr::rdata::CNAME};

    let (_client, _server, conn, peer) = pair().await;
    let assigned = ["192.0.2.1".parse().unwrap()];
    let stack = Arc::new(stack::start(stack::Tunnel::H3(conn), &assigned, 1280).unwrap());
    let servers = [2, 3].map(|n| IpAddr::from([192, 0, 2, n]));
    for (code, ttls, alias_ttl) in [
        (ResponseCode::NXDomain, None, None),
        (ResponseCode::NoError, None, None),
        (ResponseCode::NXDomain, Some((1, 300)), None),
        (ResponseCode::NoError, Some((300, 1)), None),
        (ResponseCode::NoError, Some((300, 300)), Some(1)),
    ] {
        let cache = Cache::default();
        let mut queries = 0;
        for _ in 0..2 {
            let result = serve_until(
                &peer,
                cache.lookup(&stack, &servers, &assigned, HOST),
                |server, msg| {
                    assert_eq!(server, 2);
                    assert_eq!(msg.queries[0].query_type, RecordType::A);
                    queries += 1;
                    msg.metadata.response_code = code;
                    if let Some(ttl) = alias_ttl {
                        let mut owner = msg.queries[0].name.clone();
                        for (alias, ttl) in [("one.test.", ttl), ("two.test.", 60)] {
                            let alias = Name::from_ascii(alias).unwrap();
                            msg.add_answer(Record::from_rdata(
                                owner,
                                ttl,
                                RData::CNAME(CNAME(alias.clone())),
                            ));
                            owner = alias;
                        }
                    }
                    if let Some((ttl, minimum)) = ttls {
                        soa(msg, ttl, minimum);
                    }
                    Some(Duration::ZERO)
                },
            )
            .await;
            assert_eq!(
                result.unwrap_err().to_string(),
                "MASQUE DNS returned no addresses"
            );
        }
        assert_eq!(queries, if ttls.is_some() { 1 } else { 2 });

        // Each cacheable case has a different one-second limit.
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::time::resume();
        let ips = serve_until(
            &peer,
            cache.lookup(&stack, &servers, &assigned, HOST),
            |server, msg| {
                assert_eq!(server, 2);
                address(msg);
                Some(Duration::ZERO)
            },
        )
        .await
        .unwrap();
        assert_eq!(ips, [IpAddr::from([192, 0, 2, 42])]);
    }
}

#[tokio::test]
async fn invalid_replies_and_server_errors_try_the_next_server() {
    use hickory_resolver::proto::{op::ResponseCode, rr::rdata::CNAME};

    let (_client, _server, conn, peer) = pair().await;
    let assigned = ["192.0.2.1".parse().unwrap()];
    let stack = Arc::new(stack::start(stack::Tunnel::H3(conn), &assigned, 1280).unwrap());
    let servers = [2, 3, 4, 5, 6, 7].map(|n| IpAddr::from([192, 0, 2, n]));
    let cache = Cache::default();
    let mut queried = Vec::new();
    let result = serve_until(
        &peer,
        cache.lookup(&stack, &servers, &assigned, HOST),
        |server, msg| {
            queried.push(server);
            match server {
                2 => msg.metadata.response_code = ResponseCode::ServFail,
                3 => msg.metadata.response_code = ResponseCode::Refused,
                4 => msg.metadata.id ^= 1,
                5 => msg.queries[0].query_type = RecordType::AAAA,
                6 => {
                    let name = msg.queries[0].name.clone();
                    msg.add_answer(Record::from_rdata(
                        name.clone(),
                        60,
                        RData::CNAME(CNAME(name)),
                    ));
                }
                7 => address(msg),
                _ => unreachable!(),
            }
            Some(Duration::ZERO)
        },
    )
    .await;
    assert_eq!(result.unwrap(), [IpAddr::from([192, 0, 2, 42])]);
    assert_eq!(queried, [2, 3, 4, 5, 6, 7]);
}

#[tokio::test]
async fn usable_answer_does_not_wait_for_a_silent_family() {
    let (_client, _server, conn, peer) = pair().await;
    let assigned = ["192.0.2.1".parse().unwrap(), "2001:db8::1".parse().unwrap()];
    let stack = Arc::new(stack::start(stack::Tunnel::H3(conn), &assigned, 1280).unwrap());
    let servers = [IpAddr::from([192, 0, 2, 2])];
    for kind in [RecordType::A, RecordType::AAAA] {
        let cache = Cache::default();
        let mut queries = Vec::new();
        let lookup = serve_until(
            &peer,
            cache.lookup(&stack, &servers, &assigned, HOST),
            |_, msg| {
                let qtype = msg.queries[0].query_type;
                queries.push(qtype);
                if qtype == kind {
                    address(msg);
                    Some(Duration::ZERO)
                } else {
                    None
                }
            },
        );
        let ips = timeout(Duration::from_millis(500), lookup)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ips.len(), 1);
        assert_eq!(ips[0].is_ipv4(), kind == RecordType::A);
        assert_eq!(queries.len(), 2);
    }
}

#[tokio::test]
async fn cancelling_one_lookup_preserves_shared_queries_and_address_order() {
    let (_client, _server, conn, peer) = pair().await;
    let assigned = ["192.0.2.1".parse().unwrap(), "2001:db8::1".parse().unwrap()];
    let stack = Arc::new(stack::start(stack::Tunnel::H3(conn), &assigned, 1280).unwrap());
    let servers = [IpAddr::from([192, 0, 2, 2])];
    let cache = Cache::default();
    let lookup = || cache.lookup(&stack, &servers, &assigned, HOST);
    let mut queries = Vec::new();
    let (cancelled, result) = serve_until(
        &peer,
        async { tokio::join!(biased; timeout(Duration::from_millis(5), lookup()), lookup()) },
        |_, msg| {
            let kind = msg.queries[0].query_type;
            queries.push(kind);
            address(msg);
            Some(Duration::from_millis(if kind == RecordType::A {
                30
            } else {
                20
            }))
        },
    )
    .await;
    assert!(cancelled.is_err());
    let expected: [IpAddr; 2] = [
        "192.0.2.42".parse().unwrap(),
        "2001:db8::42".parse().unwrap(),
    ];
    assert_eq!(result.unwrap(), expected);
    assert_eq!(queries.len(), 2);
}

#[tokio::test]
async fn large_udp_answer_is_not_truncated() {
    let (_client, _server, conn, peer) = pair().await;
    let assigned = ["192.0.2.1".parse().unwrap()];
    let stack = Arc::new(stack::start(stack::Tunnel::H3(conn), &assigned, 1350).unwrap());
    let servers = [IpAddr::from([192, 0, 2, 2])];
    let ips = serve_until(
        &peer,
        Cache::default().lookup(&stack, &servers, &assigned, HOST),
        |_, msg| {
            for _ in 0..79 {
                address(msg);
            }
            assert!(msg.to_vec().unwrap().len() > 1280);
            Some(Duration::ZERO)
        },
    )
    .await
    .unwrap();
    assert_eq!(ips.len(), 79);
}

#[tokio::test]
async fn tcp_reuses_late_family_after_first_address_refuses() {
    use crate::{
        address::NetLocation, masque::http2_tests, tcp::socket_connector::SocketConnector,
    };

    let (_client, _server, conn, peer) = pair().await;
    let assigned = ["192.0.2.1".parse().unwrap(), "2001:db8::1".parse().unwrap()];
    let stack = stack::start(stack::Tunnel::H3(conn), &assigned, 1280).unwrap();
    let (mut connector, _) = http2_tests::setup(true).await;
    connector.session.get_mut().stack = Some(Arc::new(stack));
    connector.config.dns = Some(vec![IpAddr::from([192, 0, 2, 2])]);
    connector.outer = Arc::new(super::NoDns);
    let target = NetLocation::from_str("inside.test:443", None)
        .unwrap()
        .into();

    let serve = async {
        let mut late = None;
        for _ in 0..2 {
            let frame = peer.read_datagram().await.unwrap();
            let ip = h3::decode(&frame).unwrap();
            let mut msg = crate::dns::decode_message(&ip[28..]).unwrap();
            msg.metadata.message_type = MessageType::Response;
            address(&mut msg);
            let reply = h3::encode(&dns_reply(ip, &msg));
            if msg.queries[0].query_type == RecordType::A {
                peer.send_datagram(reply).unwrap();
            } else {
                late = Some(reply);
            }
        }

        // Withhold AAAA until the first SYN proves the grace period elapsed.
        let frame = peer.read_datagram().await.unwrap();
        let ip = h3::decode(&frame).unwrap();
        let v4 = etherparse::Ipv4HeaderSlice::from_slice(ip).unwrap();
        assert_eq!(v4.destination(), [192, 0, 2, 42]);
        let syn = etherparse::TcpHeaderSlice::from_slice(&ip[v4.slice().len()..]).unwrap();
        let mut reset = Vec::new();
        etherparse::PacketBuilder::ipv4(v4.destination(), v4.source(), 64)
            .tcp(443, syn.source_port(), 0, 4096)
            .rst()
            .ack(syn.sequence_number().wrapping_add(1))
            .write(&mut reset, &[])
            .unwrap();
        peer.send_datagram(h3::encode(&reset)).unwrap();
        sleep(Duration::from_millis(20)).await;
        peer.send_datagram(late.unwrap()).unwrap();

        let frame = peer.read_datagram().await.unwrap();
        let ip = h3::decode(&frame).unwrap();
        let v6 = etherparse::Ipv6HeaderSlice::from_slice(ip).unwrap();
        assert_eq!(
            IpAddr::from(v6.destination()),
            "2001:db8::42".parse::<IpAddr>().unwrap()
        );
        let syn = etherparse::TcpHeaderSlice::from_slice(&ip[40..]).unwrap();
        assert_eq!(syn.destination_port(), 443);
        let mut reply = Vec::new();
        etherparse::PacketBuilder::ipv6(v6.destination(), v6.source(), 64)
            .tcp(443, syn.source_port(), 1234, 4096)
            .syn()
            .ack(syn.sequence_number().wrapping_add(1))
            .write(&mut reply, &[])
            .unwrap();
        peer.send_datagram(h3::encode(&reply)).unwrap();
    };
    timeout(Duration::from_secs(3), async {
        let (opened, ()) = tokio::join!(connector.connect(&connector.outer, &target), serve);
        opened.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn late_family_warms_cache_after_grace() {
    let (_client, _server, conn, peer) = pair().await;
    let assigned = ["192.0.2.1".parse().unwrap(), "2001:db8::1".parse().unwrap()];
    let stack = Arc::new(stack::start(stack::Tunnel::H3(conn), &assigned, 1280).unwrap());
    let servers = [IpAddr::from([192, 0, 2, 2])];
    let cache = Cache::default();
    let mut queries = 0;
    serve_until(
        &peer,
        async {
            let first = cache
                .lookup(&stack, &servers, &assigned, HOST)
                .await
                .unwrap();
            assert_eq!(first, [IpAddr::from([192, 0, 2, 42])]);
            sleep(Duration::from_millis(150)).await;
            let both = cache
                .lookup(&stack, &servers, &assigned, HOST)
                .await
                .unwrap();
            assert_eq!(
                both,
                [
                    "192.0.2.42".parse::<IpAddr>().unwrap(),
                    "2001:db8::42".parse().unwrap()
                ]
            );
        },
        |_, msg| {
            queries += 1;
            address(msg);
            Some(if msg.queries[0].query_type == RecordType::A {
                Duration::ZERO
            } else {
                Duration::from_millis(100)
            })
        },
    )
    .await;
    assert_eq!(queries, 2);
}

#[tokio::test]
async fn positive_ttl_expires_after_one_day() {
    let (_client, _server, conn, peer) = pair().await;
    let assigned = ["192.0.2.1".parse().unwrap()];
    let stack = Arc::new(stack::start(stack::Tunnel::H3(conn), &assigned, 1280).unwrap());
    let servers = [IpAddr::from([192, 0, 2, 2])];
    let cache = Cache::default();
    let ips = serve_until(
        &peer,
        cache.lookup(&stack, &servers, &assigned, HOST),
        |_, msg| {
            address(msg);
            msg.answers[0].ttl = 172_800;
            Some(Duration::ZERO)
        },
    )
    .await
    .unwrap();

    // No servers on the second and third lookups, so only cache hits succeed.
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(86_399)).await;
    assert_eq!(
        cache.lookup(&stack, &[], &assigned, HOST).await.unwrap(),
        ips
    );
    tokio::time::advance(Duration::from_secs(1)).await;
    assert!(cache.lookup(&stack, &[], &assigned, HOST).await.is_err());
}
