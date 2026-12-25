use super::*;
use crate::config::ExpandedDnsSpec;
use crate::dns::parsed::IpStrategy;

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
        call = tokio::time::timeout(Duration::from_secs(5), calls.recv()) => {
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
            assert_eq!(reply.queries[0].name().to_ascii(), *name);
            assert_eq!(reply.queries[0].query_type, RecordType::A);
            reply.add_answer(Record::from_rdata(
                reply.queries[0].name().clone(),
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
        request.add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
        let bytes = resolver.exchange(request.to_vec().unwrap()).await.unwrap();
        let reply = Message::from_vec(&bytes).unwrap();
        assert_eq!(reply.answers.len(), 1);
        assert_eq!(
            reply.answers[0].data,
            RData::A(rdata::A::new(203, 0, 113, tag))
        );
    }

    tokio::time::timeout(Duration::from_secs(10), async {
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
    request.add_query(Query::query(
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
    request.add_query(Query::query(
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
                result = tokio::time::timeout(std::time::Duration::from_secs(2), blackhole.recv(&mut packet)) => { result.unwrap().unwrap(); }
            }
            assert_eq!(
                crate::resources::snapshot().quic_buffer_bytes.active,
                window * 2 + (512 << 10)
            );
        }
        drop((resolver, registry));
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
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

async fn clients_share_pool(
    left: &crate::config::ResolvedClientConfig,
    right: &crate::config::ResolvedClientConfig,
) -> bool {
    let chain = |client: &crate::config::ResolvedClientConfig| crate::config::ResolvedClientChain {
        hops: crate::option_util::OneOrSome::One(crate::config::HopPlan::Single(client.clone())),
    };
    let mut left_spec = make_spec("udp://192.0.2.1");
    left_spec.client_chains = vec![chain(left)];
    let mut right_spec = make_spec("udp://192.0.2.2");
    right_spec.client_chains = vec![chain(right)];
    let registry = DnsRegistry::new();
    let mut bootstraps = FxHashMap::default();
    let mut plans = Vec::new();
    for spec in [&left_spec, &right_spec] {
        plans.push(
            build_entry_and_plan(spec, &registry, &mut bootstraps)
                .await
                .unwrap()
                .1
                .unwrap(),
        );
    }
    try_build_hickory_pool_from_plans(&plans)
        .await
        .unwrap()
        .is_some()
}

async fn assert_clients_isolate_dns_pools(
    label: &str,
    left: &crate::config::ResolvedClientConfig,
    right: &crate::config::ResolvedClientConfig,
) {
    assert!(
        clients_share_pool(left, left).await,
        "{label} equal control did not pool"
    );
    assert!(
        !clients_share_pool(left, right).await,
        "{label} shared a resolver"
    );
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
async fn test_incompatible_timeout_prevents_pooling() {
    let mut plans = [
        test_plan("udp://8.8.8.8").await,
        test_plan("udp://8.8.4.4").await,
    ];
    plans[1].options.request_timeout = Some(Duration::from_secs(10));
    let resolver = build_hickory_resolver_group(&plans).await.unwrap();
    let debug = format!("{:?}", resolver);
    assert!(
        debug.contains("CompositeResolver"),
        "incompatible timeouts should fall back to CompositeResolver, got: {}",
        debug
    );
}

#[tokio::test]
async fn test_incompatible_attempts_prevents_pooling() {
    let mut plans = [
        test_plan("udp://8.8.8.8").await,
        test_plan("udp://8.8.4.4").await,
    ];
    plans[1].options.attempts = 3;
    let resolver = build_hickory_resolver_group(&plans).await.unwrap();
    let debug = format!("{:?}", resolver);
    assert!(
        debug.contains("CompositeResolver"),
        "incompatible attempts should fall back to CompositeResolver, got: {}",
        debug
    );
}

#[tokio::test]
async fn test_incompatible_ip_strategy_prevents_pooling() {
    let mut plans = [
        test_plan("udp://8.8.8.8").await,
        test_plan("udp://8.8.4.4").await,
    ];
    plans[0].options.ip_strategy = IpStrategy::Ipv4Only;
    plans[1].options.ip_strategy = IpStrategy::Ipv6Only;
    let resolver = build_hickory_resolver_group(&plans).await.unwrap();
    let debug = format!("{:?}", resolver);
    assert!(
        debug.contains("CompositeResolver"),
        "incompatible ip_strategy should fall back to CompositeResolver, got: {}",
        debug
    );
}

#[tokio::test]
async fn test_different_chain_groups_prevent_pooling() {
    let mut plans = [
        test_plan("udp://8.8.8.8").await,
        test_plan("udp://8.8.4.4").await,
    ];
    plans[1].chain_key =
        crate::config::DnsChainKey::new(&[crate::config::ResolvedClientChain::default()]);
    let resolver = build_hickory_resolver_group(&plans).await.unwrap();
    let debug = format!("{:?}", resolver);
    assert!(
        debug.contains("CompositeResolver"),
        "different chain groups should fall back to CompositeResolver, got: {}",
        debug
    );
}

#[tokio::test]
async fn test_different_bootstrap_resolvers_prevent_pooling() {
    let mut plans = [
        test_plan("udp://8.8.8.8").await,
        test_plan("udp://8.8.4.4").await,
    ];
    plans[1].bootstrap_key = Some("system".into());
    let resolver = build_hickory_resolver_group(&plans).await.unwrap();
    let debug = format!("{:?}", resolver);
    assert!(
        debug.contains("CompositeResolver"),
        "different bootstrap resolvers should fall back to CompositeResolver, got: {}",
        debug
    );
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
async fn test_incompatible_connect_timeout_prevents_pooling() {
    let mut plans = [
        test_plan("udp://8.8.8.8").await,
        test_plan("udp://8.8.4.4").await,
    ];
    plans[1].options.connect_timeout = Duration::from_secs(2);
    let resolver = build_hickory_resolver_group(&plans).await.unwrap();
    let debug = format!("{:?}", resolver);
    assert!(
        debug.contains("CompositeResolver"),
        "incompatible connect_timeout should fall back to CompositeResolver, got: {}",
        debug
    );
}

#[tokio::test]
async fn test_plan_group_pools_equivalent_specs_with_distinct_runtime_objects() {
    let registry = DnsRegistry::new();
    let spec_a = make_spec("udp://8.8.8.8");
    let spec_b = make_spec("udp://8.8.4.4");

    let mut bootstraps = FxHashMap::default();
    let (_, plan_a) = build_entry_and_plan(&spec_a, &registry, &mut bootstraps)
        .await
        .unwrap();
    let (_, plan_b) = build_entry_and_plan(&spec_b, &registry, &mut bootstraps)
        .await
        .unwrap();
    let plans = vec![plan_a.unwrap(), plan_b.unwrap()];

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

#[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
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
    let registry = DnsRegistry::new();
    let mut bootstraps = FxHashMap::default();
    let (_, first) = build_entry_and_plan(&specs[0], &registry, &mut bootstraps)
        .await
        .unwrap();
    let (_, second) = build_entry_and_plan(&specs[1], &registry, &mut bootstraps)
        .await
        .unwrap();
    let plans = [first.unwrap(), second.unwrap()];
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
    let registry = DnsRegistry::new();
    let spec_a = make_spec("udp://8.8.8.8");
    let mut spec_b = make_spec("udp://8.8.4.4");
    spec_b.attempts = 3;

    let mut bootstraps = FxHashMap::default();
    let (_, plan_a) = build_entry_and_plan(&spec_a, &registry, &mut bootstraps)
        .await
        .unwrap();
    let (_, plan_b) = build_entry_and_plan(&spec_b, &registry, &mut bootstraps)
        .await
        .unwrap();
    let plans = vec![plan_a.unwrap(), plan_b.unwrap()];

    let resolver = build_hickory_resolver_group(&plans).await.unwrap();
    let debug = format!("{:?}", resolver);
    assert!(
        debug.contains("CompositeResolver"),
        "incompatible specs should fall back to CompositeResolver, got: {}",
        debug
    );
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
                    seen.push((q.name().to_lowercase(), q.query_type()));
                }
                reply.answers.push(Record::from_rdata(
                    owner.clone(),
                    60,
                    RData::TXT(TXT::new(vec![encrypted.clone()])),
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
async fn release_websocket_headers_pool_equal_chains() {
    let specs = (1..=8)
        .map(|i| {
            serde_json::json!({
                "url":format!("tcp://192.0.2.{i}"),
                "client_chain":{"address":"192.0.2.20:80","protocol":{"type":"websocket",
                  "matching_headers":{"a":"1","b":"2","c":"3","d":"4","e":"5","f":"6"},
                  "protocol":{"type":"socks"}}}
            })
        })
        .collect::<Vec<_>>();
    let configs =
        serde_json::from_value(serde_json::json!([{"dns_group":"test","dns_servers":specs}]))
            .unwrap();
    let validated = crate::config::create_server_configs(configs).unwrap();
    let registry = DnsRegistry::new();
    let mut bootstraps = FxHashMap::default();
    let mut plans = Vec::new();
    for spec in &validated.dns_groups[0].specs {
        plans.push(
            build_entry_and_plan(spec, &registry, &mut bootstraps)
                .await
                .unwrap()
                .1
                .unwrap(),
        );
    }
    assert!(
        try_build_hickory_pool_from_plans(&plans)
            .await
            .unwrap()
            .is_some()
    );
}

fn inline_dns_client(protocol: serde_json::Value) -> crate::config::ResolvedClientConfig {
    crate::config::test_support::from_json(serde_json::json!({
        "address":"localhost:443","protocol":protocol
    }))
    .unwrap()
}

#[tokio::test]
async fn dns_pool_security_settings_isolate_resolvers() {
    use crate::config::ResolvedClientProxyConfig as Protocol;

    let tls = inline_dns_client(serde_json::json!({
        "type":"tls","verify":true,"sni_hostname":"first.example","protocol":{"type":"socks"}
    }));
    let mut changed = tls.clone();
    let Protocol::Tls(settings) = &mut changed.protocol else {
        unreachable!()
    };
    settings.verify = false;
    assert_clients_isolate_dns_pools("TLS verification", &tls, &changed).await;

    let mut changed = tls.clone();
    let Protocol::Tls(settings) = &mut changed.protocol else {
        unreachable!()
    };
    settings.sni_hostname = crate::option_util::NoneOrOne::One("second.example".into());
    assert_clients_isolate_dns_pools("TLS SNI", &tls, &changed).await;

    let websocket = inline_dns_client(serde_json::json!({
        "type":"websocket","matching_headers":{"Authorization":"Bearer first","X-Static":"1"},
        "protocol":{"type":"socks"}
    }));
    let mut changed = websocket.clone();
    let Protocol::Websocket(settings) = &mut changed.protocol else {
        unreachable!()
    };
    settings
        .matching_headers
        .as_mut()
        .unwrap()
        .insert("Authorization".into(), "Bearer second".into());
    assert_clients_isolate_dns_pools("WebSocket Authorization", &websocket, &changed).await;

    let (_, public_key) = crate::reality::generate_keypair().unwrap();
    let (_, other_public_key) = crate::reality::generate_keypair().unwrap();
    let reality = inline_dns_client(serde_json::json!({
        "type":"reality","public_key":public_key,"short_id":"ab","protocol":{"type":"socks"}
    }));
    let mut changed = reality.clone();
    let Protocol::Reality { public_key, .. } = &mut changed.protocol else {
        unreachable!()
    };
    *public_key = crate::config::Compiled::new(
        other_public_key.clone(),
        crate::reality::decode_public_key(&other_public_key).unwrap(),
    );
    assert_clients_isolate_dns_pools("REALITY public key", &reality, &changed).await;

    let key = rcgen::KeyPair::generate().unwrap();
    let [certificate, other_certificate] = ["client.example", "other.example"].map(|name| {
        rcgen::CertificateParams::new(vec![name.into()])
            .unwrap()
            .self_signed(&key)
            .unwrap()
            .pem()
    });
    let tls = inline_dns_client(serde_json::json!({
        "type":"tls","cert":certificate,"key":key.serialize_pem(),
        "protocol":{"type":"socks"}
    }));
    let mut changed = tls.clone();
    let Protocol::Tls(settings) = &mut changed.protocol else {
        unreachable!()
    };
    settings.cert = Some(other_certificate);
    assert_clients_isolate_dns_pools("TLS client certificate", &tls, &changed).await;
}

#[tokio::test]
async fn dns_pool_reordered_websocket_headers_share_resolver() {
    use crate::config::ResolvedClientProxyConfig as Protocol;

    let mut left = inline_dns_client(serde_json::json!({
        "type":"websocket","protocol":{"type":"socks"}
    }));
    let mut right = left.clone();
    let entries = [("Authorization", "Bearer token"), ("X-Static", "1")];
    for (client, headers) in [
        (&mut left, entries.into_iter().collect::<Vec<_>>()),
        (&mut right, entries.into_iter().rev().collect::<Vec<_>>()),
    ] {
        let Protocol::Websocket(settings) = &mut client.protocol else {
            unreachable!()
        };
        settings.matching_headers = Some(
            headers
                .into_iter()
                .map(|(name, value)| (name.into(), value.into()))
                .collect(),
        );
    }
    assert!(clients_share_pool(&left, &right).await);
}
