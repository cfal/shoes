use super::*;
use crate::config::ExpandedDnsSpec;
use crate::dns::parsed::IpStrategy;
use shoes_test_support::HANG_LIMIT;

#[test]
fn dot_keeps_the_certificate_name_without_sending_sni() {
    let server = ParsedDnsServer::Tls {
        addr: "192.0.2.1:8853".parse().unwrap(),
        server_name: "dns.example.org".into(),
    };
    let (_, config) = server_to_ns_config(&server).unwrap();
    assert_eq!(config.port, 8853);
    assert!(matches!(
        config.protocol,
        hickory_resolver::net::ProtocolConfig::Tls { server_name, disable_sni: true }
            if &*server_name == "dns.example.org"
    ));
}

async fn test_registry(
    groups: DnsGroups,
    limits: GlobalLimits,
    previous: Option<&DnsRegistry>,
) -> std::io::Result<DnsRegistry> {
    build_dns_registry_for_runtime(groups, limits, previous, &[], false).await
}

fn make_spec(url: &str) -> ExpandedDnsSpec {
    ExpandedDnsSpec {
        url: url.to_string(),
        server_name: None,
        client_chains: vec![],
        bootstrap_url: None,
        ip_strategy: IpStrategy::default(),
        timeout_secs: 5,
        connect_timeout_secs: 5,
        attempts: 1,
        native_cache_secs: 0,
        cache_min_ttl_secs: 0,
    }
}

#[tokio::test]
async fn dns_client_chain_resolves_proxy_through_configured_bootstrap() {
    use hickory_resolver::net::runtime::RuntimeProvider;

    #[derive(Debug)]
    struct Bootstrap(tokio::sync::mpsc::UnboundedSender<String>);
    impl Resolver for Bootstrap {
        fn resolve_location(
            &self,
            location: &crate::address::NetLocation,
        ) -> crate::resolver::ResolveFuture {
            self.0.send(location.to_string()).unwrap();
            Box::pin(std::future::pending())
        }
    }
    let configs = serde_json::from_value(serde_json::json!([
        {
            "client_group": "out",
            "client_chains": [{
                "address": "private-proxy.invalid:80",
                "protocol": {"type": "http"}
            }]
        },
        {
            "dns_group": "dns",
            "dns_servers": [{
                "url": "tcp://192.0.2.53",
                "bootstrap_url": "system",
                "client_chain": "out"
            }]
        }
    ]))
    .unwrap();
    let validated = crate::config::create_server_configs(configs).unwrap();
    let (sent, mut calls) = tokio::sync::mpsc::unbounded_channel();
    let mut registry = DnsRegistry::new();
    registry.register("system".into(), Arc::new(Bootstrap(sent)));
    let spec = &validated
        .dns_groups
        .iter()
        .find(|group| group.name == "dns")
        .unwrap()
        .specs[0];
    let (_, plan) = build_entry_and_plan(spec, &registry, &mut FxHashMap::default())
        .await
        .unwrap();
    let plan = plan.unwrap();
    let provider = crate::dns::proxy_runtime::ProxyRuntimeProvider::with_bootstrap(
        plan.chain_group,
        plan.bootstrap_resolver,
        Duration::from_secs(2),
    );
    tokio::select! {
        result = provider.connect_tcp("192.0.2.53:53".parse().unwrap(), None, None) => {
            panic!("connection finished before using configured bootstrap: {:?}", result.err());
        }
        call = tokio::time::timeout(HANG_LIMIT, calls.recv()) => {
            assert_eq!(call.unwrap().unwrap(), "private-proxy.invalid:80");
        }
    }
}

#[tokio::test]
async fn dns_whole_path_choices_pin_connections_and_reselect_on_reconnect() {
    use hickory_resolver::proto::op::{Message, Query};
    use hickory_resolver::proto::rr::{Name, RData, Record, RecordType, rdata};
    use serde_json::json;
    use std::net::SocketAddr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_util::task::AbortOnDropHandle;

    async fn peer(listener: TcpListener, hops: Vec<SocketAddr>, names: &[&str], tag: u8) {
        let (mut stream, _) = listener.accept().await.unwrap();
        for hop in hops {
            let mut greeting = [0; 3];
            stream.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [5, 1, 0]);
            stream.write_all(&[5, 0]).await.unwrap();
            let mut connect = [0; 10];
            stream.read_exact(&mut connect).await.unwrap();
            let std::net::IpAddr::V4(ip) = hop.ip() else {
                panic!()
            };
            assert_eq!(&connect[..4], &[5, 1, 0, 1]);
            assert_eq!(&connect[4..8], &ip.octets());
            assert_eq!(&connect[8..], &hop.port().to_be_bytes());
            stream
                .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
                .await
                .unwrap();
        }
        for name in names {
            let size = stream.read_u16().await.unwrap();
            let mut bytes = vec![0; size as usize];
            stream.read_exact(&mut bytes).await.unwrap();
            let mut reply = Message::from_vec(&bytes).unwrap().into_response();
            assert_eq!(reply.queries[0].name.to_ascii(), *name);
            assert_eq!(reply.queries[0].query_type, RecordType::A);
            reply.add_answer(Record::from_rdata(
                reply.queries[0].name.clone(),
                0,
                RData::A(rdata::A::new(203, 0, 113, tag)),
            ));
            let bytes = reply.to_vec().unwrap();
            stream.write_u16(bytes.len() as u16).await.unwrap();
            stream.write_all(&bytes).await.unwrap();
        }
    }

    async fn query(resolver: &Arc<dyn Resolver>, name: &str, tag: u8) {
        let mut request = Message::query();
        request.add_query(Query::new(Name::from_ascii(name).unwrap(), RecordType::A));
        let bytes = resolver.exchange(request.to_vec().unwrap()).await.unwrap();
        let reply = Message::from_vec(&bytes).unwrap();
        assert_eq!(reply.answers.len(), 1);
        assert_eq!(
            reply.answers[0].data,
            RData::A(rdata::A::new(203, 0, 113, tag))
        );
    }

    tokio::time::timeout(HANG_LIMIT, async {
        let trap = TcpListener::bind("0.0.0.0:0").await.unwrap();
        let short = TcpListener::bind("0.0.0.0:0").await.unwrap();
        let long = TcpListener::bind("0.0.0.0:0").await.unwrap();
        let address = |listener: &TcpListener| SocketAddr::from(([127, 0, 0, 1], listener.local_addr().unwrap().port()));
        let target = address(&trap);
        let downstream: SocketAddr = "192.0.2.2:1080".parse().unwrap();
        let mut validated = crate::config::create_server_configs(serde_json::from_value(json!([
            {"client_group":"dns-route", "type":"selector", "default":"short", "client_chains":[
                {"name":"short", "chain":[{"address":address(&short).to_string(), "protocol":{"type":"socks"}}]},
                {"name":"long", "chain":[
                    {"address":address(&long).to_string(), "protocol":{"type":"socks"}},
                    {"address":downstream.to_string(), "protocol":{"type":"socks"}}
                ]}
            ]},
            {"dns_group":"dns", "dns_servers":[{
                "url":format!("tcp://{target}"), "client_chain":"dns-route", "attempts":1, "timeout_secs":2
            }]}
        ])).unwrap()).unwrap();
        let mut owner = crate::control::selection::SelectionOwner::new(None).unwrap();
        owner.activate(validated.catalog.take().unwrap().selection).unwrap();
        let registry = build_dns_registry(validated.dns_groups).await.unwrap();
        let resolver = registry.get_by_name("dns").unwrap();
        let short_peer = AbortOnDropHandle::new(tokio::spawn(async move {
            peer(short, vec![target], &["before.test.", "pinned.test."], 1).await;
        }));
        let long_peer = AbortOnDropHandle::new(tokio::spawn(async move {
            peer(long, vec![downstream, target], &["reconnected.test."], 2).await;
        }));
        query(&resolver, "before.test.", 1).await;
        owner.select("dns-route", "long").unwrap();
        query(&resolver, "pinned.test.", 1).await;
        short_peer.await.unwrap();
        query(&resolver, "reconnected.test.", 2).await;
        long_peer.await.unwrap();
        assert!(tokio::time::timeout(Duration::from_millis(20), trap.accept()).await.is_err());
    }).await.unwrap();
}

fn fake_groups(enabled: bool) -> DnsGroups {
    DnsGroups {
        private: None,
        groups: vec![ExpandedDnsGroup {
            hosts: Default::default(),
            name: "fake".into(),
            specs: vec![make_spec("system")],
            fake_ip: enabled.then(FakeIpOptions::default),
            use_default_resolver: false,
        }],
    }
}

#[tokio::test]
async fn native_cache_policy_distinguishes_implicit_and_explicit_system() {
    for (dns, window) in [
        ("", Some(60)),
        ("dns: {}", Some(60)),
        ("dns: {servers: []}", Some(60)),
        ("dns: {servers: system}", None),
        ("dns: {servers: {url: system}}", None),
        ("dns: {servers: {url: system, native_cache_secs: 0}}", None),
        (
            "dns: {servers: {url: system, native_cache_secs: 7}}",
            Some(7),
        ),
    ] {
        let yaml = format!("- address: '127.0.0.1:1080'\n  protocol: {{type: socks}}\n  {dns}\n");
        let configs =
            crate::config::create_server_configs(serde_yaml::from_str(&yaml).unwrap()).unwrap();
        let mut registry = build_dns_registry(configs.dns_groups).await.unwrap();
        let crate::config::ResolvedConfig::Server(server) = &configs.configs[0] else {
            panic!("expected server")
        };
        let resolver = registry.get_for_server(server.dns.as_ref());
        let debug = format!("{resolver:?}");
        assert!(debug.contains("SystemResolver"), "{debug}");
        match window {
            Some(seconds) => {
                let expected =
                    format!("CachingNativeResolver {{ result_timeout_secs: {seconds} }}");
                assert!(debug.contains(&expected), "{dns}: {debug}");
            }
            None => assert!(!debug.contains("CachingNativeResolver"), "{dns}: {debug}"),
        }
        let literal = crate::address::NetLocation::from_str("127.0.0.1:443", None).unwrap();
        assert_eq!(
            resolver.resolve_location(&literal).await.unwrap(),
            vec!["127.0.0.1:443".parse::<std::net::SocketAddr>().unwrap()]
        );
    }
}

#[tokio::test]
async fn rule_system_bootstrap_checks_current_and_retained_forbidden_upstreams() {
    let forbidden: Arc<[IpNetwork]> =
        Arc::from(["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()]);
    let guard = DnsRegistry {
        forbidden: forbidden.clone(),
        ..DnsRegistry::new()
    };
    assert!(
        guard
            .rule_bootstrap("system")
            .await
            .err()
            .unwrap()
            .to_string()
            .contains("system DNS")
    );
    let mut cached = build_dns_registry(fake_groups(false)).await.unwrap();
    cached.forbidden = forbidden;
    for bootstrap in ["system", "fake"] {
        let error = cached.rule_bootstrap(bootstrap).await.err().unwrap();
        assert!(
            error.to_string().contains("system DNS"),
            "{bootstrap}: {error}"
        );
    }
}

#[test]
fn system_bootstrap_dependencies_preserve_named_group_precedence() {
    let mut groups = fake_groups(false);
    let group = &mut groups[0];
    let mut known = std::collections::HashMap::from([("system".into(), false)]);
    group.specs[0] = make_spec("https://upstream.invalid/dns-query");
    assert!(group_uses_system(group, &known).unwrap());
    group.specs[0].bootstrap_url = Some("system".into());
    assert!(!group_uses_system(group, &known).unwrap());
    known.insert("system".into(), true);
    assert!(group_uses_system(group, &known).unwrap());
    group.specs[0] = make_spec("udp://127.0.0.1:53");
    assert!(!group_uses_system(group, &known).unwrap());
    group.specs[0].client_chains = vec![
        crate::config::test_support::from_json(serde_json::json!({
            "address": "proxy.invalid:1080", "protocol": {"type": "socks"}
        }))
        .unwrap(),
    ];
    assert!(group_uses_system(group, &known).unwrap());
    group.specs[0].bootstrap_url = Some("udp://127.0.0.1:53".into());
    assert!(!group_uses_system(group, &known).unwrap());
    group.specs[0].bootstrap_url = Some("system".into());
    assert!(group_uses_system(group, &known).unwrap());
    known.insert("system".into(), false);
    assert!(!group_uses_system(group, &known).unwrap());
}

#[tokio::test]
async fn explicit_proxy_bootstrap_does_not_require_native_dns_preflight() {
    let mut groups = fake_groups(false);
    let spec = &mut groups[0].specs[0];
    spec.url = "tcp://127.0.0.1:53".into();
    spec.bootstrap_url = Some("udp://127.0.0.1:54".into());
    spec.client_chains = vec![
        crate::config::test_support::from_json(serde_json::json!({
            "address": "proxy.invalid:1080", "protocol": {"type": "socks"}
        }))
        .unwrap(),
    ];
    let mut registry = build_dns_registry(groups).await.unwrap();
    registry.forbidden = Arc::from(["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()]);
    assert!(registry.rule_bootstrap("fake").await.is_ok());
    assert!(registry.rule_bootstrap("system").await.is_err());
}

#[tokio::test]
async fn omitted_servers_keeps_default_cache_and_retired_pools_freeze_on_shutdown() {
    let configs = crate::config::create_server_configs(
        serde_yaml::from_str(
            "- address: '0.0.0.0:1080'\n  protocol: {type: socks}\n  dns: {fake_ip: false}\n",
        )
        .unwrap(),
    )
    .unwrap();
    assert!(configs.dns_groups[0].use_default_resolver);
    let name = configs.dns_groups[0].name.clone();
    let mut registry = build_dns_registry(configs.dns_groups).await.unwrap();
    assert!(Arc::ptr_eq(
        &registry.get_by_name(&name).unwrap(),
        &registry.get_or_create_default()
    ));

    let initial = build_dns_registry(fake_groups(true)).await.unwrap();
    let old = initial
        .get_by_name("fake")
        .unwrap()
        .fake_dns_context()
        .unwrap();
    old.allocate("before.test", false).unwrap();
    let removed = test_registry(DnsGroups::default(), initial.limits, Some(&initial))
        .await
        .unwrap();
    assert_eq!(removed.pools.len(), 1);
    removed.shutdown_checkpoint().await.unwrap();
    assert_eq!(
        old.allocate("after.test", false).unwrap_err().kind(),
        std::io::ErrorKind::BrokenPipe
    );
}

#[tokio::test]
async fn failed_pool_checkpoint_does_not_skip_other_pools() {
    let directory = tempfile::tempdir().unwrap();
    let mut pools = Vec::new();
    for index in 0..2 {
        let options = FakeIpOptions {
            state_file: Some(directory.path().join(format!("{index}.json"))),
            ..Default::default()
        };
        pools.push(Arc::new(FakeIpPool::new(&options).unwrap()));
    }
    std::fs::create_dir(directory.path().join("0.json")).unwrap();
    assert!(checkpoint_pools(pools).is_err());
    assert!(directory.path().join("1.json").is_file());
}

#[test]
fn snapshot_task_needs_persistent_pools() {
    let mut registry = DnsRegistry::new();
    assert!(registry.snapshot_task().0.is_none());
    let options = FakeIpOptions::default();
    registry.pools.insert(
        "memory".into(),
        PoolState {
            pool: Arc::new(FakeIpPool::new(&options).unwrap()),
            options,
        },
    );
    assert!(registry.snapshot_task().0.is_none());
}

#[tokio::test]
async fn disabling_and_removing_contexts_retains_real_only_guards() {
    let mut groups = fake_groups(true);
    groups[0].specs = vec![make_spec("udp://192.0.2.53")];
    let initial = build_dns_registry_for_runtime(
        groups,
        crate::resources::limits(),
        None,
        &["10.99.0.1".parse().unwrap()],
        false,
    )
    .await
    .unwrap();
    let disabled = test_registry(fake_groups(false), initial.limits, Some(&initial))
        .await
        .unwrap();
    let mut removed = test_registry(DnsGroups::default(), initial.limits, Some(&disabled))
        .await
        .unwrap();
    assert_eq!(initial.forbidden_ranges(), removed.forbidden_ranges());
    let resolver = removed.get_or_create_default();
    for address in ["198.18.0.5:443", "10.99.0.1:443"] {
        assert_eq!(
            resolver
                .resolve_location(&crate::address::NetLocation::from_str(address, None).unwrap())
                .await
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidData
        );
    }
    for endpoint in ["udp://198.18.0.5", "udp://10.99.0.1"] {
        let mut groups = fake_groups(false);
        groups[0].specs = vec![make_spec(endpoint)];
        assert_eq!(
            test_registry(groups, initial.limits, Some(&removed))
                .await
                .err()
                .unwrap()
                .kind(),
            std::io::ErrorKind::InvalidInput
        );
    }
}

#[tokio::test]
async fn literal_upstreams_cannot_target_tun_endpoints_outside_the_pool() {
    for endpoint in ["10.99.0.1", "::ffff:10.99.0.1"] {
        let mut groups = fake_groups(true);
        groups[0].specs = vec![make_spec("udp://10.99.0.1:53")];
        let failure = build_dns_registry_for_runtime(
            groups,
            crate::resources::limits(),
            None,
            &[endpoint.parse().unwrap()],
            false,
        )
        .await
        .err()
        .unwrap();
        assert_eq!(failure.kind(), std::io::ErrorKind::InvalidInput);
    }
}

#[tokio::test]
async fn real_only_tun_endpoints_are_guarded_only_when_intercepting() {
    for intercept in [false, true] {
        let mut groups = fake_groups(false);
        groups[0].specs = vec![make_spec("udp://10.99.0.1:53")];
        let result = build_dns_registry_for_runtime(
            groups,
            crate::resources::limits(),
            None,
            &["10.99.0.1".parse().unwrap()],
            intercept,
        )
        .await;
        if intercept {
            assert_eq!(
                result.err().unwrap().kind(),
                std::io::ErrorKind::InvalidInput
            );
        } else {
            assert!(result.unwrap().forbidden_ranges().is_empty());
        }
    }
}

#[tokio::test]
async fn fake_context_reload_sharing_disable_and_reenable_keep_pool_identity() {
    let initial = build_dns_registry(fake_groups(true)).await.unwrap();
    let context = initial
        .get_by_name("fake")
        .unwrap()
        .fake_dns_context()
        .unwrap();
    let ip = context.allocate("stable.test", false).unwrap();
    assert!(Arc::ptr_eq(
        &context,
        &initial
            .get_by_name("fake")
            .unwrap()
            .fake_dns_context()
            .unwrap()
    ));
    let mut updated = fake_groups(true);
    updated[0]
        .fake_ip
        .as_mut()
        .unwrap()
        .bypass_domains
        .push("new.test".into());
    let next = test_registry(updated, initial.limits, Some(&initial))
        .await
        .unwrap();
    assert_eq!(
        next.get_by_name("fake")
            .unwrap()
            .fake_dns_context()
            .unwrap()
            .restore(ip)
            .unwrap()
            .as_deref(),
        Some("stable.test")
    );
    let disabled = test_registry(fake_groups(false), initial.limits, Some(&next))
        .await
        .unwrap();
    assert!(
        disabled
            .get_by_name("fake")
            .unwrap()
            .fake_dns_context()
            .is_none()
    );
    let enabled = test_registry(fake_groups(true), initial.limits, Some(&disabled))
        .await
        .unwrap();
    assert_eq!(
        enabled
            .get_by_name("fake")
            .unwrap()
            .fake_dns_context()
            .unwrap()
            .restore(ip)
            .unwrap()
            .as_deref(),
        Some("stable.test")
    );
    let mut incompatible = fake_groups(true);
    incompatible[0].fake_ip.as_mut().unwrap().max_entries -= 1;
    assert!(
        test_registry(incompatible, initial.limits, Some(&enabled))
            .await
            .is_err()
    );
    assert_eq!(context.restore(ip).unwrap().as_deref(), Some("stable.test"));
}

#[tokio::test]
async fn network_rebuild_retires_resolvers_but_keeps_live_fake_ip_pools() {
    let old = crate::network_tasks::NetworkLifetime::default();
    let mut registry = old
        .scope(build_dns_registry(fake_groups(true)))
        .await
        .unwrap();
    let resolver = registry.get_by_name("fake").unwrap();
    let context = resolver.fake_dns_context().unwrap();
    let ip = context.allocate("network.test", false).unwrap();
    old.scope(async {
        registry.get_or_create_default();
    })
    .await;
    old.cancel();
    old.wait().await;
    registry.retire_network();
    assert!(registry.groups.is_empty());
    assert!(registry.system_groups.is_empty());
    assert!(registry.default_resolver.is_none());
    assert_eq!(
        resolver
            .resolve_location(
                &crate::address::NetLocation::from_str("network.test:80", None).unwrap()
            )
            .await
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::Interrupted
    );
    let fresh = crate::network_tasks::NetworkLifetime::default();
    let rebuilt = fresh
        .scope(test_registry(
            fake_groups(true),
            registry.limits,
            Some(&registry),
        ))
        .await
        .unwrap();
    assert!(Arc::ptr_eq(
        &registry.pools["fake"].pool,
        &rebuilt.pools["fake"].pool
    ));
    let next = rebuilt
        .get_by_name("fake")
        .unwrap()
        .fake_dns_context()
        .unwrap();
    assert_eq!(next.restore(ip).unwrap().as_deref(), Some("network.test"));
    assert_eq!(next.allocate("network.test", false).unwrap(), ip);
    assert!(next.allocate("after.test", false).is_ok());
}

#[tokio::test]
async fn equivalent_pool_ranges_reuse_live_mappings_on_reload() {
    let mut groups = fake_groups(true);
    groups[0].specs = vec![make_spec("udp://127.0.0.1:9")];
    groups[0].fake_ip.as_mut().unwrap().ipv6_range = Some("fd00::/64".into());
    let initial = build_dns_registry(groups.clone()).await.unwrap();
    let context = initial
        .get_by_name("fake")
        .unwrap()
        .fake_dns_context()
        .unwrap();
    let v4 = context.allocate("stable.test", false).unwrap();
    let v6 = context.allocate("stable.test", true).unwrap();
    groups[0].fake_ip.as_mut().unwrap().ipv6_range = Some("FD00:0::/64".into());
    let next = test_registry(groups.clone(), initial.limits, Some(&initial))
        .await
        .unwrap();
    assert!(Arc::ptr_eq(
        &initial.pools["fake"].pool,
        &next.pools["fake"].pool
    ));
    let next_context = next
        .get_by_name("fake")
        .unwrap()
        .fake_dns_context()
        .unwrap();
    for ip in [v4, v6] {
        assert_eq!(
            next_context.restore(ip).unwrap().as_deref(),
            Some("stable.test")
        );
    }
    let options = groups[0].fake_ip.as_ref().unwrap();
    for incompatible in [
        FakeIpOptions {
            ipv4_range: Some("198.19.0.0/16".into()),
            ..options.clone()
        },
        FakeIpOptions {
            ipv6_range: Some("fd01::/64".into()),
            ..options.clone()
        },
        FakeIpOptions {
            ipv6_range: None,
            ..options.clone()
        },
        FakeIpOptions {
            max_entries: 32,
            ..options.clone()
        },
    ] {
        let mut candidate = groups.clone();
        candidate[0].fake_ip = Some(incompatible);
        let error = test_registry(candidate, next.limits, Some(&next))
            .await
            .err()
            .unwrap();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
        assert!(error.to_string().contains("explicit restart required"));
    }
}

#[cfg(unix)]
#[tokio::test]
async fn equivalent_snapshot_parent_paths_reuse_the_open_store_on_reload() {
    let directory = tempfile::tempdir().unwrap();
    let parent = directory.path().join("parent");
    let alias = directory.path().join("alias");
    std::fs::create_dir(&parent).unwrap();
    std::os::unix::fs::symlink(&parent, &alias).unwrap();
    let path = parent.join("state.json");
    let mut groups = fake_groups(true);
    groups[0].specs = vec![make_spec("udp://127.0.0.1:9")];
    groups[0].fake_ip.as_mut().unwrap().state_file = Some(path.clone());
    let initial = build_dns_registry(groups.clone()).await.unwrap();
    let context = initial
        .get_by_name("fake")
        .unwrap()
        .fake_dns_context()
        .unwrap();
    let ip = context.allocate("stable.test", false).unwrap();
    groups[0].fake_ip.as_mut().unwrap().state_file = Some(alias.join("state.json"));
    let next = test_registry(groups.clone(), initial.limits, Some(&initial))
        .await
        .unwrap();
    assert!(Arc::ptr_eq(
        &initial.pools["fake"].pool,
        &next.pools["fake"].pool
    ));

    let file_alias = parent.join("alias.json");
    std::os::unix::fs::symlink(&path, &file_alias).unwrap();
    for state_file in [None, Some(parent.join("different.json")), Some(file_alias)] {
        let mut candidate = groups.clone();
        candidate[0].fake_ip.as_mut().unwrap().state_file = state_file;
        let error = test_registry(candidate, next.limits, Some(&next))
            .await
            .err()
            .unwrap();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
        assert!(error.to_string().contains("explicit restart required"));
    }

    let other = directory.path().join("other");
    std::fs::create_dir(&other).unwrap();
    std::fs::remove_file(&alias).unwrap();
    std::os::unix::fs::symlink(&other, &alias).unwrap();
    assert!(
        test_registry(groups, next.limits, Some(&next))
            .await
            .is_err()
    );
    assert_eq!(context.restore(ip).unwrap().as_deref(), Some("stable.test"));
    next.checkpoint().await.unwrap();
    assert!(path.is_file());
    assert!(!other.join("state.json").exists());
}

#[tokio::test]
async fn named_fake_dns_fallback_uses_configured_exchange_and_refresh_wrapper() {
    use hickory_resolver::proto::op::{Message, Query, ResponseCode};
    use hickory_resolver::proto::rr::{Name, RecordType};
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut groups = fake_groups(true);
    groups[0].specs = vec![make_spec(&format!(
        "udp://{}",
        socket.local_addr().unwrap()
    ))];
    let registry = build_dns_registry(groups).await.unwrap();
    let server = tokio::spawn(async move {
        let mut bytes = [0; 2048];
        let (len, peer) = socket.recv_from(&mut bytes).await.unwrap();
        let mut answer = Message::from_vec(&bytes[..len]).unwrap().into_response();
        assert_eq!(answer.queries[0].query_type, RecordType::MX);
        answer.metadata.response_code = ResponseCode::NXDomain;
        socket
            .send_to(&answer.to_vec().unwrap(), peer)
            .await
            .unwrap();
    });
    let context = registry
        .get_by_name("fake")
        .unwrap()
        .fake_dns_context()
        .unwrap();
    let mut request = Message::query();
    request.add_query(Query::new(
        Name::from_ascii("mail.test").unwrap(),
        RecordType::MX,
    ));
    let reply = context
        .exchange(request.to_vec().unwrap(), true)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        Message::from_vec(&reply).unwrap().metadata.response_code,
        ResponseCode::NXDomain
    );
    server.await.unwrap();
}

#[tokio::test]
async fn heterogeneous_group_retries_truncated_udp_over_configured_tcp() {
    use hickory_resolver::proto::op::{Message, Query, ResponseCode};
    use hickory_resolver::proto::rr::{Name, RecordType};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let (tcp, udp) = crate::dns::bind_tcp_and_udp().await;
    let address = udp.local_addr().unwrap();
    let mut groups = fake_groups(true);
    let mut tcp_spec = make_spec(&format!("tcp://{address}"));
    tcp_spec.attempts = 2;
    groups[0].specs = vec![make_spec(&format!("udp://{address}")), tcp_spec];
    let registry = build_dns_registry(groups).await.unwrap();
    let server = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
        let mut bytes = [0; 2048];
        let (length, peer) = udp.recv_from(&mut bytes).await.unwrap();
        let mut answer = Message::from_vec(&bytes[..length]).unwrap().into_response();
        answer.metadata.truncation = true;
        udp.send_to(&answer.to_vec().unwrap(), peer).await.unwrap();

        let (mut stream, _) = tcp.accept().await.unwrap();
        let length = stream.read_u16().await.unwrap() as usize;
        let mut bytes = vec![0; length];
        stream.read_exact(&mut bytes).await.unwrap();
        let mut answer = Message::from_vec(&bytes).unwrap().into_response();
        answer.metadata.response_code = ResponseCode::NXDomain;
        let bytes = answer.to_vec().unwrap();
        stream.write_u16(bytes.len() as u16).await.unwrap();
        stream.write_all(&bytes).await.unwrap();
    }));
    let context = registry
        .get_by_name("fake")
        .unwrap()
        .fake_dns_context()
        .unwrap();
    let mut request = Message::query();
    request.add_query(Query::new(
        Name::from_ascii("mail.test").unwrap(),
        RecordType::MX,
    ));
    let bytes = context
        .exchange(request.to_vec().unwrap(), true)
        .await
        .unwrap()
        .unwrap();
    let response = Message::from_vec(&bytes).unwrap();
    assert!(!response.metadata.truncation);
    assert_eq!(response.metadata.response_code, ResponseCode::NXDomain);
    server.await.unwrap();
}

#[tokio::test]
async fn dns_bootstrap_uses_live_quic_admission_before_activation() {
    if std::env::var_os("SHOES_DNS_ADMISSION_TEST_CHILD").is_none() {
        shoes_test_support::isolated::run_isolated(
            "dns::builder::tests::dns_bootstrap_uses_live_quic_admission_before_activation",
            "SHOES_DNS_ADMISSION_TEST_CHILD",
            "1",
        );
        return;
    }
    let blackhole = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = blackhole.local_addr().unwrap();
    let live = GlobalLimits {
        quic_memory_bytes: Some(1),
        ..Default::default()
    };
    let candidate = GlobalLimits {
        quic_memory_bytes: Some(64 << 20),
        ..live
    };
    crate::resources::configure(live).unwrap();
    for server in [
        format!("url: h3://{address}/dns-query"),
        format!(
            "url: tcp://127.0.0.1\n      client_chain:\n        address: '{address}'\n        transport: quic\n        protocol: {{type: socks}}"
        ),
    ] {
        let config = format!(
            "- dns_group: bootstrap\n  dns_servers:\n    - {server}\n      timeout_secs: 1\n      attempts: 1\n- dns_group: candidate\n  dns_servers:\n    - url: https://candidate.test/dns-query\n      bootstrap_url: bootstrap\n"
        );
        let validated =
            crate::config::create_server_configs(serde_yaml::from_str(&config).unwrap()).unwrap();
        let rejected = crate::resources::snapshot().quic_buffer_bytes.rejected;
        assert!(
            tokio::time::timeout(
                Duration::from_secs(5),
                test_registry(validated.dns_groups, candidate, None)
            )
            .await
            .unwrap()
            .is_err()
        );
        assert!(crate::resources::snapshot().quic_buffer_bytes.rejected > rejected);
        assert_eq!(crate::resources::snapshot().quic_buffer_bytes.active, 0);
        assert_eq!(
            crate::resources::limits().quic_memory_bytes,
            live.quic_memory_bytes
        );
        assert!(blackhole.try_recv(&mut [0; 1500]).is_err());
    }
}

#[tokio::test]
async fn prepared_dns_chains_use_candidate_quic_windows() {
    if std::env::var_os("SHOES_DNS_CANDIDATE_TEST_CHILD").is_none() {
        shoes_test_support::isolated::run_isolated(
            "dns::builder::tests::prepared_dns_chains_use_candidate_quic_windows",
            "SHOES_DNS_CANDIDATE_TEST_CHILD",
            "1",
        );
        return;
    }
    let blackhole = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let config = format!(
        "- dns_group: candidate\n  dns_servers:\n    - url: tcp://127.0.0.1\n      client_chain:\n        address: '{}'\n        transport: quic\n        protocol: {{type: socks}}\n",
        blackhole.local_addr().unwrap()
    );
    crate::resources::configure(GlobalLimits {
        quic_memory_bytes: Some(1 << 20),
        ..Default::default()
    })
    .unwrap();
    for window in [65536, 131072] {
        let previous = crate::resources::limits();
        let candidate = GlobalLimits {
            quic_receive_window: window,
            quic_send_window: window,
            quic_stream_window: 16384,
            ..previous
        };
        let configs =
            crate::config::create_server_configs(serde_yaml::from_str(&config).unwrap()).unwrap();
        let registry = test_registry(configs.dns_groups, candidate, None)
            .await
            .unwrap();
        assert_eq!(
            crate::resources::limits().quic_receive_window,
            previous.quic_receive_window
        );
        let resolver = registry.get_by_name("candidate").unwrap();
        {
            let target = crate::address::NetLocation::from_str("candidate.test:80", None).unwrap();
            let lookup = resolver.resolve_location(&target);
            tokio::pin!(lookup);
            let mut packet = [0; 1500];
            tokio::select! {
                result = &mut lookup => panic!("lookup completed before QUIC packet: {result:?}"),
                result = tokio::time::timeout(HANG_LIMIT, blackhole.recv(&mut packet)) => { result.unwrap().unwrap(); }
            }
            assert_eq!(
                crate::resources::snapshot().quic_buffer_bytes.active,
                window * 2 + (512 << 10)
            );
        }
        drop((resolver, registry));
        tokio::time::timeout(HANG_LIMIT, async {
            while crate::resources::snapshot().quic_buffer_bytes.active != 0 {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        crate::resources::configure(candidate).unwrap();
        while blackhole.try_recv(&mut [0; 1500]).is_ok() {}
    }
}

async fn test_plan(url: &str) -> HickoryResolverPlan {
    build_entry_and_plan(
        &make_spec(url),
        &DnsRegistry::new(),
        &mut FxHashMap::default(),
    )
    .await
    .unwrap()
    .1
    .unwrap()
}

async fn test_plans(specs: &[ExpandedDnsSpec]) -> Vec<HickoryResolverPlan> {
    let registry = DnsRegistry::new();
    let mut bootstraps = FxHashMap::default();
    let mut plans = Vec::new();
    for spec in specs {
        plans.push(
            build_entry_and_plan(spec, &registry, &mut bootstraps)
                .await
                .unwrap()
                .1
                .unwrap(),
        );
    }
    plans
}

#[tokio::test]
async fn test_compatible_servers_are_pooled() {
    let plans = [
        test_plan("udp://8.8.8.8").await,
        test_plan("udp://8.8.4.4").await,
    ];
    let resolver = build_hickory_resolver_group(&plans).await.unwrap();
    let debug = format!("{:?}", resolver);
    assert!(
        debug.contains("pool["),
        "compatible entries should be pooled into one HickoryResolver, got: {}",
        debug
    );
    assert!(
        !debug.contains("CompositeResolver"),
        "compatible entries should NOT produce CompositeResolver, got: {}",
        debug
    );
}

#[tokio::test]
async fn incompatible_plans_use_composite_resolver() {
    async fn check(label: &str, change: impl FnOnce(&mut [HickoryResolverPlan; 2])) {
        let mut plans = [
            test_plan("udp://8.8.8.8").await,
            test_plan("udp://8.8.4.4").await,
        ];
        change(&mut plans);
        let resolver = build_hickory_resolver_group(&plans).await.unwrap();
        assert!(
            format!("{resolver:?}").contains("CompositeResolver"),
            "{label}: {resolver:?}"
        );
    }
    check("request timeout", |p| {
        p[1].options.request_timeout = Some(Duration::from_secs(10))
    })
    .await;
    check("connect timeout", |p| {
        p[1].options.connect_timeout = Duration::from_secs(2)
    })
    .await;
    check("IP strategy", |p| {
        p[0].options.ip_strategy = IpStrategy::Ipv4Only;
        p[1].options.ip_strategy = IpStrategy::Ipv6Only;
    })
    .await;
    check("chain", |p| {
        p[1].chain_key =
            crate::config::DnsChainKey::new(&[crate::config::ResolvedClientChain::default()])
    })
    .await;
    check("bootstrap", |p| p[1].bootstrap_key = Some("system".into())).await;
}

#[tokio::test]
async fn test_system_resolver_prevents_pooling() {
    let resolver = build_resolver_from_specs(
        &[make_spec("system"), make_spec("udp://8.8.8.8")],
        &DnsRegistry::new(),
        "mixed",
        &mut FxHashMap::default(),
    )
    .await
    .unwrap();
    assert_eq!(format!("{resolver:?}"), "CompositeResolver { count: 2 }");
}

#[tokio::test]
async fn test_single_entry_not_pooled() {
    let plans = [test_plan("udp://8.8.8.8").await];
    let resolver = build_hickory_resolver_group(&plans).await.unwrap();
    let debug = format!("{:?}", resolver);
    // Single entry should not go through pooling (no benefit).
    assert!(
        !debug.contains("pool["),
        "single entry should not be pooled, got: {}",
        debug
    );
    assert!(
        !debug.contains("CompositeResolver"),
        "single entry should not be composited, got: {}",
        debug
    );
}

#[tokio::test]
async fn test_three_compatible_servers_pooled() {
    let plans = [
        test_plan("udp://8.8.8.8").await,
        test_plan("udp://8.8.4.4").await,
        test_plan("tcp://1.1.1.1").await,
    ];
    let resolver = build_hickory_resolver_group(&plans).await.unwrap();
    let debug = format!("{:?}", resolver);
    assert!(
        debug.contains("pool["),
        "three compatible entries should be pooled, got: {}",
        debug
    );
}

#[tokio::test]
async fn test_plan_group_pools_equivalent_specs_with_distinct_runtime_objects() {
    let spec_a = make_spec("udp://8.8.8.8");
    let spec_b = make_spec("udp://8.8.4.4");

    let plans = test_plans(&[spec_a, spec_b]).await;
    let resolver = build_hickory_resolver_group(&plans).await.unwrap();
    let debug = format!("{:?}", resolver);
    assert!(
        debug.contains("pool["),
        "equivalent specs should pool through the refresh builder path, got: {}",
        debug
    );
    assert!(
        !debug.contains("CompositeResolver"),
        "equivalent specs should not de-pool into CompositeResolver, got: {}",
        debug
    );
}

#[cfg(any(
    target_os = "android",
    target_os = "fuchsia",
    target_os = "linux",
    target_os = "macos"
))]
#[tokio::test]
async fn selector_identity_prevents_dns_pooling_of_identical_members() {
    let configs = serde_yaml::from_str(
        r#"
- client_group: east
  client_chains: [{name: east-direct, protocol: {type: direct}, bind_interface: east}]
- client_group: west
  client_chains: [{name: west-direct, protocol: {type: direct}, bind_interface: west}]
- client_group: first
  type: selector
  default: east
  client_chains: [{chain: [east]}, {chain: [west]}]
- client_group: second
  type: selector
  default: west
  client_chains: [{chain: [east]}, {chain: [west]}]
- dns_group: selected
  dns_servers:
    - {url: 'udp://192.0.2.1', client_chain: first}
    - {url: 'udp://192.0.2.2', client_chain: second}
"#,
    )
    .unwrap();
    let validated = crate::config::create_server_configs(configs).unwrap();
    let specs = &validated.dns_groups[0].specs;
    assert_ne!(
        serde_yaml::to_string(&specs[0].client_chains).unwrap(),
        serde_yaml::to_string(&specs[1].client_chains).unwrap()
    );
    let plans = test_plans(specs).await;
    assert!(!plans[0].is_pool_compatible_with(&plans[1]));
    assert!(
        try_build_hickory_pool_from_plans(&plans)
            .await
            .unwrap()
            .is_none()
    );
    let resolver = build_hickory_resolver_group(&plans).await.unwrap();
    assert!(format!("{resolver:?}").contains("CompositeResolver"));
    assert_eq!(
        plans[0]
            .chain_group
            .select_bind_interface()
            .unwrap()
            .as_deref(),
        Some("east")
    );
    assert_eq!(
        plans[1]
            .chain_group
            .select_bind_interface()
            .unwrap()
            .as_deref(),
        Some("west")
    );
    let mut owner = crate::control::selection::SelectionOwner::new(None).unwrap();
    owner
        .activate(validated.catalog.unwrap().selection)
        .unwrap();
    owner.select("first", "west").unwrap();
    assert_eq!(
        plans[0]
            .chain_group
            .select_bind_interface()
            .unwrap()
            .as_deref(),
        Some("west")
    );
    assert_eq!(
        plans[1]
            .chain_group
            .select_bind_interface()
            .unwrap()
            .as_deref(),
        Some("west")
    );
    owner.select("second", "east").unwrap();
    assert_eq!(
        plans[0]
            .chain_group
            .select_bind_interface()
            .unwrap()
            .as_deref(),
        Some("west")
    );
    assert_eq!(
        plans[1]
            .chain_group
            .select_bind_interface()
            .unwrap()
            .as_deref(),
        Some("east")
    );
}

#[tokio::test]
async fn test_plan_group_falls_back_for_incompatible_specs() {
    let spec_a = make_spec("udp://8.8.8.8");
    let mut spec_b = make_spec("udp://8.8.4.4");
    spec_b.attempts = 3;

    let plans = test_plans(&[spec_a, spec_b]).await;
    let resolver = build_hickory_resolver_group(&plans).await.unwrap();
    let debug = format!("{:?}", resolver);
    assert!(
        debug.contains("CompositeResolver"),
        "incompatible specs should fall back to CompositeResolver, got: {}",
        debug
    );
}

#[tokio::test]
async fn test_dns_cache_min_ttl_pool_compatibility() {
    for seconds in [60, 3600] {
        let mut spec = make_spec("udp://192.0.2.1");
        spec.cache_min_ttl_secs = seconds;
        let (entry, plan) =
            build_entry_and_plan(&spec, &DnsRegistry::new(), &mut FxHashMap::default())
                .await
                .unwrap();
        assert_eq!(entry.cache_min_ttl_secs, seconds);
        assert_eq!(plan.unwrap().options.cache_min_ttl_secs, seconds);
    }
    for (first, second, pooled) in [(60, 60, true), (0, 60, false), (1, 60, false)] {
        let mut spec_a = make_spec("udp://192.0.2.1");
        let mut spec_b = make_spec("udp://192.0.2.2");
        spec_a.cache_min_ttl_secs = first;
        spec_b.cache_min_ttl_secs = second;
        let plans = test_plans(&[spec_a, spec_b]).await;
        assert_eq!(
            try_build_hickory_pool_from_plans(&plans)
                .await
                .unwrap()
                .is_some(),
            pooled,
            "first={first}, second={second}"
        );
    }
}

async fn assert_hex(resolver: Arc<dyn Resolver>) {
    let location = crate::address::NetLocation::from_str("c0000205.hex.test:443", None).unwrap();
    assert_eq!(
        resolver.resolve_location(&location).await.unwrap(),
        vec!["192.0.2.5:443".parse::<std::net::SocketAddr>().unwrap()]
    );
    // Without the adapter's own answer, chains would send private names to proxies.
    assert!(resolver.is_private_name("nas.hex.test").unwrap());
    assert!(resolver.is_private_name("-nas.HEX.test.").unwrap());
    assert!(resolver.is_private_name("a..hex.test").is_err());
    assert!(!resolver.is_private_name("-edge.lan").unwrap());
}

#[tokio::test]
async fn tendns_system_paths_keep_the_policy() {
    use serde_json::json;
    for dns in [
        json!({"hosts":{"c0000204.hex.test":"192.0.2.8"}}),
        json!({"fake_ip":true}),
        json!({"servers":"system"}),
    ] {
        let configs = crate::config::create_server_configs(
            serde_json::from_value(json!([
                {"global_settings": {"tendns": {"hex_zones": ["hex.test"]}}},
                {"address": "127.0.0.1:1080", "protocol": {"type": "socks"}, "dns": dns}
            ]))
            .unwrap(),
        )
        .unwrap();
        let name = configs.dns_groups[0].name.clone();
        let mut registry = build_dns_registry(configs.dns_groups).await.unwrap();
        assert_hex(registry.get_or_create_default()).await;
        let resolver = registry.get_by_name(&name).unwrap();
        assert_hex(resolver.clone()).await;
        if dns["hosts"].is_object() {
            let location =
                crate::address::NetLocation::from_str("c0000204.hex.test:443", None).unwrap();
            assert_eq!(
                resolver.resolve_location(&location).await.unwrap(),
                vec!["192.0.2.8:443".parse::<std::net::SocketAddr>().unwrap()]
            );
        }
        let (entry, _) = build_entry_and_plan(
            &make_spec("udp://127.0.0.1:9"),
            &registry,
            &mut FxHashMap::default(),
        )
        .await
        .unwrap();
        if dns["fake_ip"] == true {
            let target =
                crate::address::NetLocation::from_str("c6120005.hex.test:443", None).unwrap();
            for resolver in [
                registry.get_or_create_default(),
                entry.bootstrap_resolver.clone(),
            ] {
                let error = resolver.resolve_location(&target).await.unwrap_err();
                assert!(
                    error
                        .get_ref()
                        .unwrap()
                        .is::<crate::dns::SyntheticDnsAnswer>()
                );
            }
        }
        assert_hex(entry.bootstrap_resolver).await;
        registry.retire_network();
        assert_hex(registry.get_or_create_default()).await;
    }
}

#[tokio::test]
async fn expanded_specs_enforce_cache_min_ttl_limit() {
    for seconds in [3600, 3601, 86401] {
        let mut groups = fake_groups(false);
        let mut spec = make_spec("udp://192.0.2.1");
        spec.cache_min_ttl_secs = seconds;
        groups[0].specs = vec![spec];
        let result = build_dns_registry(groups).await;
        if seconds == 3600 {
            result.unwrap();
        } else {
            let error = result.err().unwrap();
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
            assert_eq!(
                error.to_string(),
                "cache_min_ttl_secs must not exceed 3600 seconds"
            );
        }
    }
}

async fn cache_test_resolver(
    cache_min_ttl_secs: Option<u32>,
    response_code: hickory_resolver::proto::op::ResponseCode,
    positive: bool,
    include_system: bool,
) -> (
    Arc<dyn Resolver>,
    Arc<std::sync::atomic::AtomicUsize>,
    tokio_util::task::AbortOnDropHandle<()>,
) {
    use hickory_resolver::proto::{
        op::Message,
        rr::{RData, Record, RecordType, rdata::A},
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::net::UdpSocket;

    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let cache_option = cache_min_ttl_secs
        .map(|seconds| format!("      cache_min_ttl_secs: {seconds}\n"))
        .unwrap_or_default();
    let system_server = if include_system {
        "    - url: system\n"
    } else {
        ""
    };
    let yaml = format!(
        "- dns_group: test-dns
  dns_servers:
    - url: udp://{}
      ip_strategy: ipv4_only
      timeout_secs: 2
      attempts: 1
{cache_option}{system_server}",
        socket.local_addr().unwrap()
    );
    let validated =
        crate::config::create_server_configs(serde_yaml::from_str(&yaml).unwrap()).unwrap();
    let registry = build_dns_registry(validated.dns_groups).await.unwrap();
    let resolver = registry.get_by_name("test-dns").unwrap();

    let queries = Arc::new(AtomicUsize::new(0));
    let server_queries = queries.clone();
    let server = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
        let mut bytes = [0; 2048];
        loop {
            let (len, peer) = socket.recv_from(&mut bytes).await.unwrap();
            let mut reply = Message::from_vec(&bytes[..len]).unwrap().into_response();
            assert_eq!(reply.queries[0].query_type, RecordType::A);
            if positive {
                reply.add_answer(Record::from_rdata(
                    reply.queries[0].name.clone(),
                    0,
                    RData::A(A::new(192, 0, 2, 42)),
                ));
            } else {
                reply.metadata.response_code = response_code;
            }
            server_queries.fetch_add(1, Ordering::Relaxed);
            socket
                .send_to(&reply.to_vec().unwrap(), peer)
                .await
                .unwrap();
        }
    }));
    (resolver, queries, server)
}

#[tokio::test]
async fn test_dns_cache_min_ttl_controls_positive_answer_reuse() {
    use crate::address::NetLocation;
    use std::sync::atomic::Ordering;

    for (cache_min_ttl_secs, include_system, expected_queries) in [
        (Some(60), false, 1),
        (None, false, 2),
        (Some(60), true, 1),
        (None, true, 2),
    ] {
        let (resolver, queries, _server) = cache_test_resolver(
            cache_min_ttl_secs,
            hickory_resolver::proto::op::ResponseCode::NoError,
            true,
            include_system,
        )
        .await;
        let location = NetLocation::from_str("cache.test.:443", None).unwrap();
        for _ in 0..2 {
            assert_eq!(
                resolver.resolve_location(&location).await.unwrap(),
                ["192.0.2.42:443".parse().unwrap()]
            );
        }
        assert_eq!(
            queries.load(Ordering::Relaxed),
            expected_queries,
            "cache_min_ttl_secs={cache_min_ttl_secs:?}, include_system={include_system}"
        );
    }
}

#[tokio::test]
async fn test_dns_cache_min_ttl_does_not_extend_empty_or_failed_answers() {
    use crate::address::NetLocation;
    use hickory_resolver::proto::op::ResponseCode;
    use std::sync::atomic::Ordering;

    for response_code in [ResponseCode::NoError, ResponseCode::NXDomain] {
        let (resolver, queries, _server) =
            cache_test_resolver(Some(60), response_code, false, false).await;
        let location = NetLocation::from_str("negative-cache.test.:443", None).unwrap();
        for _ in 0..2 {
            assert!(resolver.resolve_location(&location).await.is_err());
        }
        assert_eq!(
            queries.load(Ordering::Relaxed),
            2,
            "response_code={response_code:?}"
        );
    }
}

#[tokio::test]
async fn tendns_registry_reads_one_encrypted_owner_per_resolver() {
    use serde_json::json;
    use tendns::{
        hickory_proto::{
            op::Message,
            rr::{RData, Record, RecordType, rdata::TXT},
        },
        names::canonical_name,
        protocol::Secret,
    };
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let url = format!("udp://{}", socket.local_addr().unwrap());
    let owner = canonical_name("example.test").unwrap();
    let mut previous = None;
    for last in [1, 2] {
        let key = Secret::generate().unwrap();
        let configs: Vec<crate::config::Config> = serde_json::from_value(json!([
            {"global_settings": {"tendns": {"discovery": [{"domain": "example.test", "key": key}]}}},
            {"dns_group": "single", "dns_servers": url},
            {"dns_group": "bootstrap", "dns_servers": url},
            {"dns_group": "pooled", "dns_servers": ["single", url]},
            {"dns_group": "mixed", "dns_servers": [
                {"url": url, "ip_strategy": "ipv6_only"},
                {"url": url, "ip_strategy": "ipv4_only"}
            ]},
            {"dns_group": "via_url", "dns_servers": {"url": url, "bootstrap_url": url}},
            {"dns_group": "via_group", "dns_servers": {"url": url, "bootstrap_url": "bootstrap"}}
        ])).unwrap();
        let groups = crate::config::create_server_configs(configs.clone())
            .unwrap()
            .dns_groups;
        let mut resolvers = Vec::new();
        #[cfg(unix)]
        {
            let startup =
                DnsRegistry::for_rule_bootstrap(&configs, &[], crate::resources::limits()).unwrap();
            resolvers.push(("startup", startup.rule_bootstrap(&url).await.unwrap()));
        }
        let registry = test_registry(
            groups.clone(),
            crate::resources::limits(),
            previous.as_ref(),
        )
        .await
        .unwrap();
        for name in ["via_url", "via_group"] {
            let spec = &groups.iter().find(|g| g.name == name).unwrap().specs[0];
            let (entry, _) = build_entry_and_plan(spec, &registry, &mut FxHashMap::default())
                .await
                .unwrap();
            resolvers.push((name, entry.bootstrap_resolver));
        }
        for name in ["single", "pooled", "mixed"] {
            resolvers.push((name, registry.get_by_name(name).unwrap()));
        }
        let ip = std::net::Ipv4Addr::new(192, 0, 2, last);
        let v6 = std::net::Ipv6Addr::LOCALHOST;
        let (a, aaaa) = (format!("nas:A:{ip}"), format!("nas:AAAA:{v6}"));
        let encrypted = crate::cli::tendns_generator::generate_at(
            &["--name", "example.test", "--entry", &a, "--entry", &aaaa].map(String::from),
            &key,
            crate::clock::unix_seconds().unwrap(),
        )
        .unwrap();
        for (name, resolver) in resolvers {
            let location =
                crate::address::NetLocation::from_str("nas.example.test:443", None).unwrap();
            // Pooled servers race. Waits for both requests before answering either one.
            let queries = if name == "pooled" { 2 } else { 1 };
            let mut lookup = resolver.resolve_location(&location);
            let mut seen = Vec::new();
            let mut pending = Vec::new();
            let mut buf = [0; 4096];
            let result = loop {
                let (len, peer) = tokio::select! {
                    result = &mut lookup => break result.unwrap(),
                    received = socket.recv_from(&mut buf) => received.unwrap(),
                };
                let mut reply = Message::from_vec(&buf[..len]).unwrap().into_response();
                for q in &reply.queries {
                    seen.push((q.name.to_lowercase(), q.query_type));
                }
                reply.answers.push(Record::from_rdata(
                    owner.clone(),
                    60,
                    RData::TXT(TXT::try_from(encrypted.clone()).unwrap()),
                ));
                pending.push((reply, peer));
                if pending.len() == queries {
                    for (reply, peer) in pending.drain(..) {
                        socket
                            .send_to(&reply.to_vec().unwrap(), peer)
                            .await
                            .unwrap();
                    }
                }
            };
            let mut expected = vec![std::net::SocketAddr::new(ip.into(), 443)];
            let second = std::net::SocketAddr::new(v6.into(), 443);
            match name {
                "mixed" => expected = vec![second],
                "startup" | "via_url" => expected.push(second),
                _ => {}
            }
            assert_eq!(result, expected, "{name}");
            assert_eq!(
                seen,
                vec![(owner.clone(), RecordType::TXT); queries],
                "{name}"
            );
        }
        previous = Some(registry);
    }
}

/// Resolvers share the first server's route, so clients with different credentials must not pool.
#[tokio::test]
async fn compiled_security_settings_isolate_dns_pools() {
    use serde_json::json;
    let key = rcgen::KeyPair::generate().unwrap();
    let [first, second] = ["client.example", "other.example"].map(|name| {
        let params = rcgen::CertificateParams::new(vec![name.into()]).unwrap();
        params.self_signed(&key).unwrap().pem()
    });
    let public_key = || crate::reality::generate_keypair().unwrap().1;
    let tls = json!({"type":"tls","verify":true,"sni_hostname":"first.example",
        "cert":first,"key":key.serialize_pem(),"protocol":{"type":"socks"}});
    let reality = json!({"type":"reality","public_key":public_key(),"short_id":"ab",
        "protocol":{"type":"socks"}});
    for (protocol, field, value) in [
        (&tls, "verify", json!(false)),
        (&tls, "sni_hostname", json!("second.example")),
        (&tls, "cert", json!(second)),
        (&reality, "public_key", json!(public_key())),
    ] {
        let mut changed = protocol.clone();
        changed[field] = value;
        for (other, pooled) in [(protocol, true), (&changed, false)] {
            let specs = [protocol, other].map(|protocol| {
                json!({"url":"tcp://192.0.2.1","client_chain":{"address":"localhost:443","protocol":protocol}})
            });
            let configs =
                serde_json::from_value(json!([{"dns_group":"test","dns_servers":specs}])).unwrap();
            let validated = crate::config::create_server_configs(configs).unwrap();
            let plans = test_plans(&validated.dns_groups[0].specs).await;
            let pool = try_build_hickory_pool_from_plans(&plans).await.unwrap();
            assert_eq!(pool.is_some(), pooled, "{field}");
        }
    }
}

#[test]
fn tendns_rejects_private_native_settings() {
    for (extra, setting) in [
        (
            "- address: 'nas.hex.test:1080'\n  protocol: {type: socks}",
            "server address",
        ),
        (
            "- clash_api_address: 'nas.hex.test:9090'\n  secret: test",
            "clash_api",
        ),
        (
            "    ntp: {server: 'nas.hex.test:123'}",
            "global_settings.ntp.server",
        ),
    ] {
        let yaml = format!(
            "- global_settings:\n    tendns: {{hex_zones: [hex.test]}}\n{extra}\n- address: '127.0.0.1:1081'\n  protocol: {{type: socks}}"
        );
        let configs = serde_yaml::from_str(&yaml).unwrap();
        let error = crate::config::create_server_configs(configs).err().unwrap();
        assert!(error.to_string().contains(setting), "{error}");
    }
}

#[tokio::test]
async fn websocket_headers_pool_by_value_regardless_of_order() {
    use serde_json::json;
    for (last, pooled) in [("Bearer first", true), ("Bearer second", false)] {
        let specs = (1..=8)
            .map(|i| {
                let token = if i == 8 { last } else { "Bearer first" };
                // Each decoded map has its own hash seed, so equal headers iterate in different orders.
                json!({
                    "url":format!("tcp://192.0.2.{i}"),
                    "client_chain":{"address":"192.0.2.20:80","protocol":{"type":"websocket",
                        "matching_headers":{"Authorization":token,"b":"2","c":"3","d":"4","e":"5","f":"6"},
                        "protocol":{"type":"socks"}}}
                })
            })
            .collect::<Vec<_>>();
        let configs =
            serde_json::from_value(json!([{"dns_group":"test","dns_servers":specs}])).unwrap();
        let validated = crate::config::create_server_configs(configs).unwrap();
        let plans = test_plans(&validated.dns_groups[0].specs).await;
        assert_eq!(
            try_build_hickory_pool_from_plans(&plans)
                .await
                .unwrap()
                .is_some(),
            pooled
        );
    }
}

mod cache_lifetime {
    use super::*;
    use crate::address::NetLocation;
    use hickory_resolver::proto::{
        op::{Message, Query, ResponseCode},
        rr::{Name, RData, Record, RecordType, rdata::A},
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::net::UdpSocket;
    use tokio::sync::Notify;

    fn target() -> NetLocation {
        NetLocation::from_str("cached.example.org:443", None).unwrap()
    }

    async fn refreshing(plan: HickoryResolverPlan, max_idle: Duration) -> RefreshingResolver {
        RefreshingResolver::new(
            Arc::new(move || {
                let plan = plan.clone();
                Box::pin(async move { plan.build().await })
            }),
            RefreshPolicy { max_idle },
            "cache".into(),
        )
        .await
        .unwrap()
    }

    #[tokio::test(start_paused = true)]
    async fn silent_default_server_hits_caller_deadline() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let plan = test_plan(&format!("udp://{}", socket.local_addr().unwrap())).await;
        let resolver = refreshing(plan, Duration::from_secs(60)).await;
        let error = tokio::time::timeout(HANG_LIMIT, resolver.resolve_location(&target()))
            .await
            .unwrap()
            .unwrap_err();
        tokio::time::timeout(HANG_LIMIT, socket.recv(&mut [0; 512]))
            .await
            .unwrap()
            .unwrap();
        assert!(crate::resolver::dns_caller_deadline(&error), "{error:?}");
        assert_eq!(resolver.refresh_status(), (0, false));
    }

    #[tokio::test]
    async fn registry_rebuild_keeps_answers_after_raw_timeout() {
        let (bootstrap, builds, _) = answering_server(0, A::new(127, 0, 0, 1), false).await;
        let (mut spec, count, silent) = answering_server(300, A::new(192, 0, 2, 1), false).await;
        spec.url = spec.url.replace("127.0.0.1", "upstream.example.org");
        spec.bootstrap_url = Some("bootstrap".into());
        let mut groups = fake_groups(false);
        let mut upstream = groups[0].clone();
        upstream.specs = vec![spec];
        groups[0].name = "bootstrap".into();
        groups[0].specs = vec![bootstrap];
        groups.groups.push(upstream);
        let registry = build_dns_registry(groups).await.unwrap();
        let resolver = registry.get_by_name("fake").unwrap();
        resolver.resolve_location(&target()).await.unwrap();
        let initial = builds.load(Ordering::SeqCst);
        let mut request = Message::query();
        request.add_query(Query::new(
            Name::from_ascii("silent.example.org.").unwrap(),
            RecordType::A,
        ));
        let exchange = tokio::spawn(resolver.exchange(request.to_vec().unwrap()));
        tokio::time::timeout(HANG_LIMIT, silent.notified())
            .await
            .unwrap();
        tokio::time::pause();
        let error = tokio::time::timeout(HANG_LIMIT, exchange)
            .await
            .unwrap()
            .unwrap()
            .unwrap_err();
        tokio::time::resume();
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
        resolver.resolve_location(&target()).await.unwrap();
        assert_eq!(builds.load(Ordering::SeqCst), initial + 1);
        assert_eq!(count.load(Ordering::SeqCst), 1);
    }

    async fn server(ttl: u32) -> (ExpandedDnsSpec, Arc<AtomicUsize>) {
        let (spec, count, _) = answering_server(ttl, A::new(192, 0, 2, 1), false).await;
        (spec, count)
    }

    async fn answering_server(
        ttl: u32,
        answer: A,
        fail_first: bool,
    ) -> (ExpandedDnsSpec, Arc<AtomicUsize>, Arc<Notify>) {
        let silent = Arc::new(Notify::new());
        let received = silent.clone();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut spec = make_spec(&format!("udp://{}", socket.local_addr().unwrap()));
        spec.ip_strategy = IpStrategy::Ipv4Only;
        let count = Arc::new(AtomicUsize::new(0));
        let queries = count.clone();
        tokio::spawn(async move {
            let mut buf = [0; 2048];
            loop {
                let (n, peer) = socket.recv_from(&mut buf).await.unwrap();
                let mut response = Message::from_vec(&buf[..n]).unwrap().into_response();
                let name = response.queries[0].name.clone();
                if name == Name::from_ascii("silent.example.org.").unwrap() {
                    received.notify_one();
                    continue;
                }
                let first = queries.fetch_add(1, Ordering::SeqCst) == 0;
                if fail_first && first {
                    response.metadata.response_code = ResponseCode::NXDomain;
                } else {
                    response.add_answer(Record::from_rdata(name, ttl, RData::A(answer)));
                }
                socket
                    .send_to(&response.to_vec().unwrap(), peer)
                    .await
                    .unwrap();
            }
        });
        (spec, count, silent)
    }

    async fn wait_for_idle() {
        // A zero idle limit still requires positive elapsed time on coarse clocks.
        let start = std::time::Instant::now();
        while start.elapsed().is_zero() {
            tokio::task::yield_now().await;
        }
    }

    #[tokio::test]
    async fn idle_rebuild_preserves_original_expiry() {
        let (spec, count) = server(300).await;
        let plan = test_plans(&[spec]).await.pop().unwrap();
        let resolver = refreshing(plan.clone(), Duration::ZERO).await;
        let query = Query::new(
            Name::from_ascii("cached.example.org.").unwrap(),
            RecordType::A,
        );
        let mut response = Message::query().into_response();
        response.add_query(query.clone());
        response.add_answer(Record::from_rdata(
            query.name.clone(),
            300,
            RData::A(A::new(192, 0, 2, 42)),
        ));
        let cache = plan.cache.responses();
        let inserted = std::time::Instant::now() - Duration::from_secs(120);
        cache.insert(query.clone(), Ok(response.clone()), inserted);
        let cached = ["192.0.2.42:443".parse::<std::net::SocketAddr>().unwrap()];
        assert_eq!(resolver.resolve_location(&target()).await.unwrap(), cached);
        wait_for_idle().await;
        assert_eq!(resolver.resolve_location(&target()).await.unwrap(), cached);
        assert_eq!(resolver.refresh_status(), (1, false));
        assert_eq!(count.load(Ordering::SeqCst), 0);
        assert!(
            cache
                .get(&query, inserted + Duration::from_secs(299))
                .is_some()
        );
        assert!(
            cache
                .get(&query, inserted + Duration::from_secs(301))
                .is_none()
        );

        cache.insert(
            query,
            Ok(response),
            std::time::Instant::now() - Duration::from_secs(301),
        );
        wait_for_idle().await;
        assert_eq!(
            resolver.resolve_location(&target()).await.unwrap(),
            ["192.0.2.1:443".parse().unwrap()]
        );
        assert_eq!(resolver.refresh_status(), (2, false));
        assert_eq!(count.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn minimum_ttl_applies_across_rebuilds() {
        let (mut spec, count) = server(0).await;
        spec.cache_min_ttl_secs = 60;
        let plan = test_plans(&[spec]).await.pop().unwrap();
        let resolver = refreshing(plan, Duration::ZERO).await;
        resolver.resolve_location(&target()).await.unwrap();
        wait_for_idle().await;
        resolver.resolve_location(&target()).await.unwrap();
        assert_eq!(resolver.refresh_status(), (1, false));
        assert_eq!(count.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn suspend_clears_a_warm_cache() {
        use std::time::{Instant, SystemTime};
        let (spec, count) = server(300).await;
        let plan = test_plans(&[spec]).await.pop().unwrap();
        let resolver = plan.build().await.unwrap();
        resolver.resolve_location(&target()).await.unwrap();
        let gap = Duration::from_secs(90);
        plan.cache
            .set_previous_clocks(Instant::now() - gap, SystemTime::now() - gap);
        resolver.resolve_location(&target()).await.unwrap();
        assert_eq!(count.load(Ordering::SeqCst), 1);
        plan.cache
            .set_previous_clocks(Instant::now(), SystemTime::now() + gap);
        resolver.resolve_location(&target()).await.unwrap();
        assert_eq!(count.load(Ordering::SeqCst), 1);
        plan.cache
            .set_previous_clocks(Instant::now(), SystemTime::now() - gap);
        resolver.resolve_location(&target()).await.unwrap();
        assert_eq!(count.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn compatible_pool_keeps_answers() {
        let (first, count) = server(300).await;
        let plans = test_plans(&[first.clone(), first]).await;
        let lookup = || async {
            build_hickory_resolver_group(&plans)
                .await
                .unwrap()
                .resolve_location(&target())
                .await
                .unwrap();
        };
        lookup().await;
        let initial = count.load(Ordering::SeqCst);
        assert!(initial > 0);
        lookup().await;
        assert_eq!(count.load(Ordering::SeqCst), initial);
    }

    #[tokio::test]
    async fn fallback_servers_have_separate_caches() {
        let (first, a, _) = answering_server(300, A::new(192, 0, 2, 1), true).await;
        let (mut second, b, _) = answering_server(300, A::new(192, 0, 2, 2), false).await;
        second.attempts = 2;
        let plans = test_plans(&[first, second]).await;
        let resolver = build_hickory_resolver_group(&plans).await.unwrap();
        for expected in ["192.0.2.2:443", "192.0.2.1:443"] {
            assert_eq!(
                resolver.resolve_location(&target()).await.unwrap(),
                [expected.parse().unwrap()]
            );
        }
        assert_eq!(a.load(Ordering::SeqCst), 2);
        assert_eq!(b.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn registry_replacement_starts_empty() {
        let (spec, count) = server(300).await;
        let groups = || {
            let mut groups = fake_groups(false);
            groups[0].specs = vec![spec.clone()];
            groups
        };
        async fn lookup(registry: &DnsRegistry) {
            registry
                .get_by_name("fake")
                .unwrap()
                .resolve_location(&target())
                .await
                .unwrap();
        }

        let registry = build_dns_registry(groups()).await.unwrap();
        lookup(&registry).await;
        let mut invalid = groups();
        invalid[0].specs[0].url = "invalid://".into();
        assert!(
            test_registry(invalid, registry.limits, Some(&registry))
                .await
                .is_err()
        );
        lookup(&registry).await;
        assert_eq!(count.load(Ordering::SeqCst), 1);

        let mut reloaded = test_registry(groups(), registry.limits, Some(&registry))
            .await
            .unwrap();
        lookup(&reloaded).await;
        assert_eq!(count.load(Ordering::SeqCst), 2);

        reloaded.retire_network();
        let refreshed = test_registry(groups(), reloaded.limits, Some(&reloaded))
            .await
            .unwrap();
        lookup(&refreshed).await;
        assert_eq!(count.load(Ordering::SeqCst), 3);
    }
}

#[tokio::test]
async fn resolver_descriptions_omit_credentials_and_paths() {
    #[derive(Debug)]
    struct Bootstrap;
    impl Resolver for Bootstrap {
        fn resolve_location(
            &self,
            _: &crate::address::NetLocation,
        ) -> crate::resolver::ResolveFuture {
            Box::pin(async {
                Ok(vec![
                    "192.0.2.1:0".parse().unwrap(),
                    "192.0.2.2:0".parse().unwrap(),
                ])
            })
        }
    }

    let mut bootstraps: FxHashMap<Option<String>, Arc<dyn Resolver>> = FxHashMap::default();
    bootstraps.insert(None, Arc::new(Bootstrap));
    let mut plans = Vec::new();
    for (scheme, host, override_name, expected) in [
        ("https", "192.0.2.3", None, "https://192.0.2.3"),
        (
            "https",
            "multi.example.org",
            None,
            "https://multi.example.org",
        ),
        ("udp", "dns.example.org:53", None, "udp://dns.example.org"),
        (
            "tls",
            "dns.example.org:8853",
            Some("secure.example.org"),
            "tls://dns.example.org:8853#secure.example.org",
        ),
    ] {
        let mut spec = make_spec(&format!(
            "{scheme}://sentinel-user:sentinel-pass@{host}/sentinel-path?sentinel-query"
        ));
        spec.server_name = override_name.map(str::to_owned);
        let (_, plan) = build_entry_and_plan(&spec, &DnsRegistry::new(), &mut bootstraps)
            .await
            .unwrap();
        let plan = plan.unwrap();
        let debug = format!("{:?}", plan.build().await.unwrap());
        assert!(!debug.contains("sentinel"));
        assert_eq!(plan.description, expected);
        assert!(debug.contains(&plan.description));
        plans.push(plan);
    }
    let debug = format!(
        "{:?}",
        try_build_hickory_pool_from_plans(&plans)
            .await
            .unwrap()
            .unwrap()
    );
    assert!(!debug.contains("sentinel"));
    assert!(debug.contains("pool[https://192.0.2.3, https://multi.example.org, udp://dns.example.org, tls://dns.example.org:8853#secure.example.org]"));
}
