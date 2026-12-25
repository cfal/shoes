use super::*;
use crate::address::NetLocation;
use crate::async_stream::{AsyncReadMessage, AsyncStream};
use crate::tcp::tcp_handler::TcpClientHandler;
use std::sync::Mutex;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const TRANSPORT_DATA: &[u8] = b"transport";

#[test]
fn url_test_nested_groups_and_each_chain_hop_preserve_udp_eligibility() {
    for route in ["outer", "[inner, inner]"] {
        let yaml = format!(
            "
- client_group: inner
  type: url-test
  url: http://inner.invalid/
  client_chains:
    - chain:
        - name: http
          address: 127.0.0.1:8000
          protocol: {{type: http}}
    - chain:
        - name: udp
          address: 127.0.0.1:8001
          protocol: {{type: vless, user_id: 550e8400-e29b-41d4-a716-446655440000}}
- client_group: manual
  type: selector
  client_chains: [{{chain: [inner]}}, {{chain: [direct]}}]
- client_group: outer
  type: url-test
  url: http://outer.invalid/
  client_chains: [{{chain: [manual]}}, {{chain: [direct]}}]
- address: 127.0.0.1:1080
  protocol: {{type: socks}}
  rules: [{{mask: 0.0.0.0/0, action: allow, client_chain: {route}}}]
"
        );
        let mut validated =
            crate::config::create_server_configs(serde_yaml::from_str(&yaml).unwrap()).unwrap();
        assert!(validated.control.listeners.is_empty());
        let catalog = validated.catalog.take().unwrap();
        let crate::config::ResolvedConfig::Server(server) = validated.configs.remove(0) else {
            panic!()
        };
        let rule = server.rules.into_vec().remove(0);
        let crate::config::ResolvedRuleActionConfig::Allow { client_chains, .. } = rule.action
        else {
            panic!()
        };
        let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
        let group = crate::tcp_factory::chain_builder::try_build_client_chain_group(
            client_chains,
            resolver,
        )
        .unwrap();
        let chain = &group.chains[0];
        let auto = &catalog.selection.automatic;
        auto.record("http", "http://inner.invalid/", Some(10));
        auto.record("udp", "http://inner.invalid/", Some(100));
        auto.record("manual", "http://outer.invalid/", Some(10));
        auto.record("DIRECT", "http://outer.invalid/", Some(200));
        if route == "outer" {
            assert_eq!(chain.select_indices(false).unwrap(), [0]);
            assert_eq!(chain.select_indices(true).unwrap(), [1]);
            let mut owner = crate::control::selection::SelectionOwner::new(None).unwrap();
            owner.activate(catalog.selection.clone()).unwrap();
            assert!(owner.select("inner", "udp").is_err());
            owner.select("manual", "DIRECT").unwrap();
            assert_eq!(chain.select_indices(false).unwrap(), [2]);
            assert_eq!(chain.select_indices(true).unwrap(), [2]);
        } else {
            assert_eq!(chain.select_indices(false).unwrap(), [0, 0]);
            assert_eq!(chain.select_indices(true).unwrap(), [0, 1]);
        }
    }
}

#[test]
fn url_test_deep_udp_selection_survives_dashboard_reads() {
    use serde_json::json;
    let mut configs: Vec<_> = (0..128)
        .map(|index| {
            let member = if index == 127 {
                "direct".into()
            } else {
                format!("deep-{}", index + 1)
            };
            json!({
                "client_group": format!("deep-{index}"),
                "client_chains": [member]
            })
        })
        .collect();
    configs.push(json!({
        "client_group":"auto", "type":"url-test", "url":"http://probe.invalid/",
        "client_chains":[{"chain": ["deep-0"]}, {"chain": [{"name":"other", "protocol":{"type":"direct"}}]}]
    }));
    configs.push(json!({
        "address":"127.0.0.1:1080", "protocol":{"type":"socks"},
        "rules":[{"mask":"0.0.0.0/0", "action":"allow", "client_chain":"auto"}]
    }));
    let mut validated =
        crate::config::create_server_configs(serde_json::from_value(json!(configs)).unwrap())
            .unwrap();
    let catalog = validated.catalog.take().unwrap();
    let crate::config::ResolvedConfig::Server(server) = validated.configs.remove(0) else {
        panic!()
    };
    let rule = server.rules.into_vec().remove(0);
    let crate::config::ResolvedRuleActionConfig::Allow { client_chains, .. } = rule.action else {
        panic!()
    };
    let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    let group = crate::tcp_factory::chain_builder::try_build_client_chain_group(
        client_chains,
        resolver.clone(),
    )
    .unwrap();
    let generation = crate::control::runtime::Generation {
        id: 1,
        leaf_udp_support: crate::clash_api::dto::leaf_udp_support(&catalog).unwrap(),
        catalog,
        rules: Vec::new(),
        probes: crate::clash_api::probes::ProbeState::new(resolver, Vec::new()),
    };
    let chain = &group.chains[0];
    assert_eq!(chain.select_indices(true).unwrap(), [0]);
    let nodes = crate::clash_api::dto::proxies(&generation);
    assert_eq!(chain.select_indices(true).unwrap(), [0]);
    assert_eq!(nodes["proxies"]["auto"]["udpNow"], "deep-0");
}

#[test]
fn nonterminal_url_test_udp_selection_survives_dashboard_reads() {
    use serde_json::json;

    let mut validated = crate::config::create_server_configs(
        serde_json::from_value(json!([
            {"client_group":"auto", "type":"url-test", "url":"http://probe.invalid/",
             "tolerance":50, "client_chains":[
                {"chain":[{"name":"http", "address":"127.0.0.1:8000", "protocol":{"type":"http"}}]},
                {"chain":[{"name":"udp", "address":"127.0.0.1:8001", "protocol":{
                    "type":"vless", "user_id":"550e8400-e29b-41d4-a716-446655440000"}}]}
             ]},
            {"address":"127.0.0.1:1080", "protocol":{"type":"socks"}, "rules":[
                {"mask":"0.0.0.0/0", "action":"allow", "client_chain":["auto",
                    {"address":"127.0.0.1:8002", "protocol":{
                        "type":"vless", "user_id":"550e8400-e29b-41d4-a716-446655440000"}}
                ]}
            ]}
        ]))
        .unwrap(),
    )
    .unwrap();
    let catalog = validated.catalog.take().unwrap();
    catalog
        .selection
        .automatic
        .record("http", "http://probe.invalid/", Some(100));
    catalog
        .selection
        .automatic
        .record("udp", "http://probe.invalid/", Some(140));
    let crate::config::ResolvedConfig::Server(server) = validated.configs.remove(0) else {
        panic!()
    };
    let crate::config::ResolvedRuleActionConfig::Allow { client_chains, .. } =
        server.rules.into_vec().remove(0).action
    else {
        panic!()
    };
    let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    let group = crate::tcp_factory::chain_builder::try_build_client_chain_group(
        client_chains,
        resolver.clone(),
    )
    .unwrap();
    let generation = crate::control::runtime::Generation {
        id: 1,
        leaf_udp_support: crate::clash_api::dto::leaf_udp_support(&catalog).unwrap(),
        catalog,
        rules: Vec::new(),
        probes: crate::clash_api::probes::ProbeState::new(resolver, Vec::new()),
    };
    let chain = &group.chains[0];
    assert_eq!(chain.select_indices(true).unwrap(), [0, 0]);
    for _ in 0..2 {
        let nodes = crate::clash_api::dto::proxies(&generation);
        assert_eq!(nodes["proxies"]["auto"]["now"], "http");
        assert_eq!(nodes["proxies"]["auto"]["udpNow"], "udp");
        assert_eq!(chain.select_indices(true).unwrap(), [0, 0]);
    }
}

#[test]
fn unselected_large_pools_keep_constant_time_round_robin() {
    let events = Arc::new(Mutex::new(Vec::new()));
    let sockets: Vec<Arc<dyn SocketConnector>> = (0..10_000)
        .map(|index| Arc::new(Socket(index, events.clone())) as Arc<dyn SocketConnector>)
        .collect();
    let chain = ClientProxyChain::new(
        sockets
            .iter()
            .cloned()
            .map(InitialHopEntry::Direct)
            .collect(),
        Vec::new(),
    );
    for index in 0..20_000 {
        for udp in [false, true] {
            let path = chain.select(udp).unwrap();
            assert!(Arc::ptr_eq(
                path.initial.socket(),
                &sockets[index % sockets.len()]
            ));
        }
    }
}

#[test]
fn selectors_preserve_declared_branch_weights_and_duplicate_tickets() {
    let yaml = "
- client_group: leaves
  client_chains:
    - chain:
        - name: http
          address: 127.0.0.1:8000
          protocol: {type: http}
    - chain:
        - name: udp
          address: 127.0.0.1:8001
          protocol: {type: vless, user_id: 550e8400-e29b-41d4-a716-446655440000}
- client_group: weighted
  client_chains: [{chain: [leaves]}, {chain: [leaves]}, {chain: [direct]}]
- client_group: choose
  type: selector
  client_chains: [{chain: [weighted]}, {chain: [direct]}]
- address: 127.0.0.1:1080
  protocol: {type: socks}
  rules: [{mask: 0.0.0.0/0, action: allow, client_chain: choose}]
";
    let mut validated =
        crate::config::create_server_configs(serde_yaml::from_str(yaml).unwrap()).unwrap();
    let catalog = validated.catalog.take().unwrap();
    let crate::config::ResolvedConfig::Server(server) = validated.configs.remove(0) else {
        panic!()
    };
    let rule = server.rules.into_vec().remove(0);
    let crate::config::ResolvedRuleActionConfig::Allow { client_chains, .. } = rule.action else {
        panic!()
    };
    let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    let group =
        crate::tcp_factory::chain_builder::try_build_client_chain_group(client_chains, resolver)
            .unwrap();
    let chain = &group.chains[0];
    for index in [0, 2, 4, 1, 3, 4, 0, 2, 4, 1, 3, 4] {
        assert_eq!(chain.select_indices(false).unwrap(), [index]);
    }
    for index in [1, 3, 4, 1, 3, 4] {
        assert_eq!(chain.select_indices(true).unwrap(), [index]);
    }
    let mut owner = crate::control::selection::SelectionOwner::new(None).unwrap();
    owner.activate(catalog.selection.clone()).unwrap();
    owner.select("choose", "DIRECT").unwrap();
    assert_eq!(chain.select_indices(false).unwrap(), [5]);
    assert_eq!(chain.select_indices(true).unwrap(), [5]);
}

#[tokio::test]
async fn udp_selection_rejects_ineligible_member_without_falling_back() {
    let tcp_only = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
    let udp_capable = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
    for listener in [&tcp_only, &udp_capable] {
        listener.set_nonblocking(true).unwrap();
    }
    let yaml = "
- client_group: leaves
  type: selector
  default: http
  client_chains:
    - chain:
        - name: http
          address: 127.0.0.1:8000
          protocol: {type: http}
    - chain:
        - name: udp
          address: 127.0.0.1:8001
          protocol: {type: vless, user_id: 550e8400-e29b-41d4-a716-446655440000}
- address: 127.0.0.1:1080
  protocol: {type: socks}
  rules: [{mask: 0.0.0.0/0, action: allow, client_chain: leaves}]
";
    let mut config: serde_yaml::Value = serde_yaml::from_str(yaml).unwrap();
    for (index, listener) in [&tcp_only, &udp_capable].into_iter().enumerate() {
        config[0]["client_chains"][index]["chain"][0]["address"] =
            format!("127.0.0.1:{}", listener.local_addr().unwrap().port()).into();
    }
    let mut validated =
        crate::config::create_server_configs(serde_yaml::from_value(config).unwrap()).unwrap();
    let catalog = validated.catalog.take().unwrap();
    let crate::config::ResolvedConfig::Server(server) = validated.configs.remove(0) else {
        panic!()
    };
    let rule = server.rules.into_vec().remove(0);
    let crate::config::ResolvedRuleActionConfig::Allow { client_chains, .. } = rule.action else {
        panic!()
    };
    let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    let group = crate::tcp_factory::chain_builder::try_build_client_chain_group(
        client_chains,
        resolver.clone(),
    )
    .unwrap();
    let chain = &group.chains[0];
    let mut owner = crate::control::selection::SelectionOwner::new(None).unwrap();
    owner.activate(catalog.selection.clone()).unwrap();
    assert_eq!(
        chain.select_indices(true).unwrap_err().kind(),
        std::io::ErrorKind::Unsupported
    );
    let error = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        chain.connect_udp_bidirectional(
            &resolver,
            NetLocation::from_str("192.0.2.1:53", None).unwrap().into(),
        ),
    )
    .await
    .unwrap()
    .err()
    .expect("selected HTTP branch must reject UDP");
    assert_eq!(error.kind(), std::io::ErrorKind::Unsupported);
    for listener in [&tcp_only, &udp_capable] {
        assert!(
            matches!(listener.accept(), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock)
        );
    }
    owner.select("leaves", "udp").unwrap();
    assert_eq!(chain.select_indices(true).unwrap(), [1]);
}

#[derive(Debug)]
struct Socket(usize, Arc<Mutex<Vec<String>>>);
#[async_trait::async_trait]
impl SocketConnector for Socket {
    async fn connect(
        &self,
        _: &Arc<dyn Resolver>,
        target: &ResolvedLocation,
    ) -> std::io::Result<Box<dyn AsyncStream>> {
        self.1
            .lock()
            .unwrap()
            .push(format!("socket {} -> {}", self.0, target));
        let (stream, mut peer) = tokio::io::duplex(64);
        peer.write_all(TRANSPORT_DATA).await?;
        Ok(Box::new(stream))
    }
    async fn connect_udp_bidirectional(
        &self,
        _: &Arc<dyn Resolver>,
        _: ResolvedLocation,
    ) -> std::io::Result<Box<dyn AsyncMessageStream>> {
        unreachable!()
    }
    fn bind_interface(&self) -> Option<&str> {
        None
    }
}

#[derive(Debug)]
struct Proxy {
    location: NetLocation,
    lazy: bool,
    early_data: Option<Vec<u8>>,
    reusable: bool,
    calls: Arc<Mutex<Vec<String>>>,
}
#[async_trait::async_trait]
impl ProxyConnector for Proxy {
    fn proxy_location(&self) -> &NetLocation {
        &self.location
    }
    fn supports_udp(&self) -> bool {
        true
    }
    fn needs_carrier_dialer(&self) -> bool {
        self.lazy
    }
    async fn prepare_target(
        &self,
        target: ResolvedLocation,
        _: &Arc<dyn Resolver>,
    ) -> std::io::Result<ResolvedLocation> {
        private_targets::assert_public(&target);
        self.calls
            .lock()
            .unwrap()
            .push(format!("prepare {} -> {}", self.location, target));
        Ok(target)
    }
    async fn connect_tcp_with_prefix(
        &self,
        _: &(dyn for<'k> Fn(&'k [usize]) -> bool + Sync),
        dial: &(dyn Fn() -> Arc<dyn CarrierDialer> + Sync),
        target: &ResolvedLocation,
    ) -> std::io::Result<TcpClientSetupResult> {
        private_targets::assert_public(target);
        if !self.reusable {
            return self.connect_tcp_with_dialer(dial(), target).await;
        }
        self.calls
            .lock()
            .unwrap()
            .push(format!("reuse {} -> {}", self.location, target));
        Ok(TcpClientSetupResult {
            client_stream: Box::new(tokio::io::duplex(64).0),
            early_data: None,
        })
    }
    async fn setup_tcp_stream(
        &self,
        stream: Box<dyn AsyncStream>,
        target: &ResolvedLocation,
    ) -> std::io::Result<TcpClientSetupResult> {
        private_targets::assert_public(target);
        self.calls
            .lock()
            .unwrap()
            .push(format!("{} -> {}", self.location, target));
        Ok(TcpClientSetupResult {
            client_stream: stream,
            early_data: self.early_data.clone(),
        })
    }
    async fn connect_tcp_with_dialer(
        &self,
        dialer: Arc<dyn CarrierDialer>,
        target: &ResolvedLocation,
    ) -> std::io::Result<TcpClientSetupResult> {
        private_targets::assert_public(target);
        if self.lazy {
            drop(dialer.open_stream().await?);
        }
        self.setup_tcp_stream(dialer.open_stream().await?, target)
            .await
    }
    async fn setup_udp_bidirectional(
        &self,
        mut stream: Box<dyn AsyncStream>,
        target: ResolvedLocation,
    ) -> std::io::Result<Box<dyn AsyncMessageStream>> {
        private_targets::assert_public(&target);
        self.calls
            .lock()
            .unwrap()
            .push(format!("udp {} -> {}", self.location, target));
        let mut bytes = Vec::new();
        tokio::time::timeout(Duration::from_secs(1), stream.read_to_end(&mut bytes))
            .await
            .expect("UDP chain transport did not reach EOF")?;
        self.calls
            .lock()
            .unwrap()
            .push(format!("udp-read {bytes:?}"));
        Ok(Box::new(crate::vless::VlessMessageStream::new(stream)))
    }
}

mod private_targets {
    use super::*;
    use Connect::*;
    use std::io::ErrorKind;
    use std::net::SocketAddr;

    const PRIVATE_SUFFIX: &str = ".home.example.com";
    const TARGET: &str = "target.home.example.com:443";

    pub(super) fn assert_public(target: &ResolvedLocation) {
        if let Some(host) = target.address().hostname() {
            assert!(
                !host.ends_with(PRIVATE_SUFFIX) && host != "refused.test",
                "{target}"
            );
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Connect {
        Tcp,
        Udp,
        PinnedTcp,
    }

    #[derive(Debug, Default)]
    struct PrivateNames {
        classifications: Mutex<Vec<String>>,
        lookups: Mutex<Vec<String>>,
    }

    impl Resolver for PrivateNames {
        fn is_private_name(&self, host: &str) -> std::io::Result<bool> {
            self.classifications.lock().unwrap().push(host.into());
            if host == "refused.test" {
                Err(ErrorKind::PermissionDenied.into())
            } else {
                Ok(host.ends_with(PRIVATE_SUFFIX))
            }
        }

        fn resolve_location(&self, location: &NetLocation) -> crate::resolver::ResolveFuture {
            let mut lookups = self.lookups.lock().unwrap();
            lookups.push(location.to_string());
            let host = location.address().hostname().unwrap();
            let missing = host == "missing.home.example.com";
            let octet = if host == "moving.home.example.com" && lookups.len() > 1 {
                45
            } else {
                44
            };
            let address = SocketAddr::from(([192, 0, 2, octet], location.port()));
            Box::pin(async move {
                if missing {
                    Err(ErrorKind::NotFound.into())
                } else {
                    Ok(vec![address])
                }
            })
        }
    }

    #[derive(Default)]
    struct Fixture {
        calls: Arc<Mutex<Vec<String>>>,
        resolver: Arc<PrivateNames>,
    }

    /// Address, whether the proxy opens its own carrier, and whether it has a warm connection.
    /// Hops use different ports, so that a mixed-up hop shows.
    type Hop<'a> = (&'a str, bool, bool);

    impl Fixture {
        fn proxy(&self, (address, lazy, reusable): Hop) -> Box<dyn ProxyConnector> {
            Box::new(Proxy {
                location: location(address),
                lazy,
                early_data: None,
                reusable,
                calls: self.calls.clone(),
            })
        }

        fn chain(&self, first: Hop, later: &[Hop]) -> ClientProxyChain {
            let initial = InitialHopEntry::Proxy {
                socket: self.socket(),
                proxy: self.proxy(first),
            };
            self.chain_from(initial, later)
        }

        fn chain_from(&self, initial: InitialHopEntry, later: &[Hop]) -> ClientProxyChain {
            let later = later.iter().map(|&hop| vec![self.proxy(hop)]).collect();
            ClientProxyChain::new(vec![initial], later)
        }

        fn socket(&self) -> Arc<Socket> {
            Arc::new(Socket(0, self.calls.clone()))
        }

        async fn connect(
            &self,
            chain: &ClientProxyChain,
            kind: Connect,
            target: impl Into<ResolvedLocation>,
        ) -> std::io::Result<()> {
            let resolver: Arc<dyn Resolver> = self.resolver.clone();
            let target = target.into();
            match kind {
                Tcp => chain.connect_tcp(target, &resolver).await.map(drop),
                Udp => {
                    let connected = chain.connect_udp_bidirectional(&resolver, target).await;
                    connected.map(drop)
                }
                PinnedTcp => chain.connect_tcp_pinned(target, &resolver).await.map(drop),
            }
        }

        fn calls(&self) -> Vec<String> {
            self.calls.lock().unwrap().clone()
        }

        fn lookups(&self) -> Vec<String> {
            self.resolver.lookups.lock().unwrap().clone()
        }
    }

    fn location(address: &str) -> NetLocation {
        NetLocation::from_str(address, None).unwrap()
    }

    fn final_call(kind: Connect, proxy: &str, target: &str) -> String {
        let udp = if kind == Udp { "udp " } else { "" };
        format!("{udp}{proxy} -> {target}")
    }

    #[tokio::test]
    async fn one_proxy_receives_the_address_of_a_private_target() {
        for (kind, lazy, reusable, pinned) in [
            (Tcp, false, false, None),
            (Udp, false, false, None),
            (PinnedTcp, false, false, None),
            (Tcp, true, false, None),
            (Udp, true, false, None),
            (PinnedTcp, true, false, None),
            (Tcp, false, true, None),
            (PinnedTcp, false, true, None),
            (Tcp, false, false, Some("198.51.100.77:443")),
            (Udp, false, false, Some("198.51.100.77:443")),
        ] {
            let case = format!("{kind:?} lazy={lazy} reusable={reusable} pinned={pinned:?}");
            let f = Fixture::default();
            let chain = f.chain(("proxy.test:1080", lazy, reusable), &[]);
            let target = match pinned {
                Some(address) => {
                    ResolvedLocation::with_resolved(location(TARGET), address.parse().unwrap())
                }
                None => location(TARGET).into(),
            };
            f.connect(&chain, kind, target).await.unwrap();
            let address = pinned.unwrap_or("192.0.2.44:443");
            let calls = f.calls();
            assert_eq!(
                calls.contains(&final_call(kind, "proxy.test:1080", address)),
                !reusable,
                "{case}: {calls:?}"
            );
            if reusable {
                assert!(
                    calls.contains(&format!("reuse proxy.test:1080 -> {address}")),
                    "{case}: {calls:?}"
                );
                assert!(!calls.iter().any(|call| call.starts_with("socket ")));
            }
            let looked_up = pinned.is_none().then(|| TARGET.to_owned());
            assert_eq!(f.lookups(), Vec::from_iter(looked_up), "{case}");
        }
    }

    #[tokio::test]
    async fn private_names_are_replaced_at_every_chain_handoff() {
        for (kind, lazy) in [
            (Tcp, false),
            (Udp, false),
            (Tcp, true),
            (Udp, true),
            (PinnedTcp, false),
        ] {
            let f = Fixture::default();
            let (second, last) = (
                "second.home.example.com:2080",
                "final.home.example.com:3080",
            );
            let later = [(second, false, false), (last, lazy, false)];
            let chain = f.chain(("first.test:1080", false, false), &later);
            f.connect(&chain, kind, location(TARGET)).await.unwrap();
            let calls = f.calls();
            for expected in [
                "first.test:1080 -> 192.0.2.44:2080".into(),
                format!("{second} -> 192.0.2.44:3080"),
                final_call(kind, last, "192.0.2.44:443"),
            ] {
                assert!(calls.contains(&expected), "{expected:?} not in {calls:?}");
            }
            let expected = match (kind, lazy) {
                (Tcp, true) => vec![TARGET, last, second, last, second],
                (Udp, true) => vec![TARGET, last, second],
                _ => vec![TARGET, second, last],
            };
            assert_eq!(f.lookups(), expected);
        }
    }

    #[tokio::test]
    async fn socket_keeps_first_private_peer_and_proxies_receive_addresses() {
        for kind in [Tcp, Udp] {
            let f = Fixture::default();
            let (first, second) = (
                "first.home.example.com:1080",
                "second.home.example.com:2080",
            );
            let chain = f.chain_from(
                InitialHopEntry::Direct(f.socket()),
                &[(first, false, false), (second, false, false)],
            );
            f.connect(&chain, kind, location(TARGET)).await.unwrap();
            let calls = f.calls();
            assert_eq!(calls[0], format!("socket 0 -> {first}"));
            assert!(calls.contains(&format!("{first} -> 192.0.2.44:2080")));
            assert!(calls.contains(&final_call(kind, second, "192.0.2.44:443")));
            assert_eq!(f.lookups(), [TARGET, second]);
        }
    }

    #[tokio::test]
    async fn refused_and_missing_names_fail_before_proxy_contact() {
        for host in ["refused.test", "missing.home.example.com"] {
            for kind in [Tcp, Udp, PinnedTcp] {
                for lazy in [false, true] {
                    for (later, target) in [
                        (None, host),
                        (Some((host, "last.home.example.com")), "ordinary.test"),
                        (Some(("middle.test", host)), "ordinary.test"),
                        (Some(("middle.test", "last.test")), host),
                    ] {
                        let case = format!("{host} {kind:?} {lazy} {later:?} {target}");
                        let f = Fixture::default();
                        let chain = match later {
                            None => f.chain(("first.test:1080", lazy, true), &[]),
                            Some((middle, last)) => f.chain(
                                ("first.test:1080", false, true),
                                &[
                                    (&format!("{middle}:2080"), lazy, false),
                                    (&format!("{last}:3080"), lazy, false),
                                ],
                            ),
                        };
                        let error = f
                            .connect(&chain, kind, location(&format!("{target}:443")))
                            .await
                            .unwrap_err();
                        let refused = host == "refused.test";
                        let expected = if refused {
                            ErrorKind::PermissionDenied
                        } else {
                            ErrorKind::NotFound
                        };
                        assert_eq!(error.kind(), expected, "{case}");
                        let calls = f.calls();
                        // Later hops of a carrier route are resolved after its proxies prepare.
                        assert!(
                            calls
                                .iter()
                                .all(|call| lazy && target != host && call.starts_with("prepare ")),
                            "{case}: {calls:?}"
                        );
                        if target == host {
                            assert_eq!(f.lookups().is_empty(), refused, "{case}");
                        }
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn warm_middle_carrier_skips_unavailable_private_endpoint() {
        let f = Fixture::default();
        let (missing, last) = (
            "missing.home.example.com:2080",
            "last.home.example.com:3080",
        );
        let later = [(missing, true, true), (last, false, false)];
        let chain = f.chain(("first.test:1080", false, false), &later);
        f.connect(&chain, Tcp, location("ordinary.test:443"))
            .await
            .unwrap();
        assert_eq!(f.lookups(), [last]);
        let calls = f.calls();
        assert!(calls.contains(&format!("reuse {missing} -> 192.0.2.44:3080")));
        assert!(!calls.iter().any(|call| call.starts_with("socket ")));
    }

    #[tokio::test]
    async fn carrier_redial_refreshes_private_endpoint() {
        let f = Fixture::default();
        let later = [("moving.home.example.com:2080", true, false)];
        let chain = f.chain(("first.test:1080", false, false), &later);
        f.connect(&chain, Tcp, location("ordinary.test:443"))
            .await
            .unwrap();
        let calls = f.calls();
        let endpoints: Vec<_> = calls
            .iter()
            .filter_map(|call| call.strip_prefix("first.test:1080 -> "))
            .collect();
        assert_eq!(endpoints, ["192.0.2.44:2080", "192.0.2.45:2080"]);
    }

    #[tokio::test]
    async fn ordinary_hostnames_pass_through_without_lookup() {
        for kind in [Tcp, Udp] {
            for host in ["ordinary.test", "-edge.lan"] {
                let f = Fixture::default();
                let chain = f.chain(("proxy.test:1080", false, false), &[]);
                let target = format!("{host}:443");
                f.connect(&chain, kind, location(&target)).await.unwrap();
                let calls = f.calls();
                let expected = final_call(kind, "proxy.test:1080", &target);
                assert!(calls.contains(&expected), "{calls:?}");
                if kind == Udp {
                    assert!(!calls.iter().any(|call| call.starts_with("prepare ")));
                }
                assert_eq!(*f.resolver.classifications.lock().unwrap(), [host]);
                assert!(f.lookups().is_empty(), "{host}");
            }
        }
    }

    #[tokio::test]
    async fn direct_and_wireguard_sockets_keep_private_hostnames() {
        for initial in [
            InitialHopEntry::Direct as fn(_) -> _,
            InitialHopEntry::Wireguard,
        ] {
            let f = Fixture::default();
            let chain = f.chain_from(initial(f.socket()), &[]);
            f.connect(&chain, Tcp, location(TARGET)).await.unwrap();
            assert_eq!(f.calls(), [format!("socket 0 -> {TARGET}")]);
            assert!(f.resolver.classifications.lock().unwrap().is_empty());
            assert!(f.lookups().is_empty());
        }
    }
}

#[tokio::test]
async fn redial_replays_exact_selected_prefix_without_round_robin_or_direct_bypass() {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let location = |s| NetLocation::from_str(s, None).unwrap();
    let proxy = |address, lazy| {
        Box::new(Proxy {
            location: location(address),
            lazy,
            early_data: None,
            reusable: false,
            calls: calls.clone(),
        }) as Box<dyn ProxyConnector>
    };
    let chain = ClientProxyChain::new(
        (0..2)
            .map(|i| InitialHopEntry::Proxy {
                socket: Arc::new(Socket(i, calls.clone())),
                proxy: proxy("first.test:80", false),
            })
            .collect(),
        vec![vec![proxy("xhttp.test:443", true)]],
    );
    let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    for index in 0..2 {
        chain
            .connect_tcp(location("target.test:80").into(), &resolver)
            .await
            .unwrap();
        assert_eq!(
            *calls.lock().unwrap(),
            vec![
                "prepare xhttp.test:443 -> target.test:80".into(),
                "prepare first.test:80 -> xhttp.test:443".into(),
                format!("socket {index} -> first.test:80"),
                "first.test:80 -> xhttp.test:443".into(),
                "prepare first.test:80 -> xhttp.test:443".into(),
                format!("socket {index} -> first.test:80"),
                "first.test:80 -> xhttp.test:443".into(),
                "xhttp.test:443 -> target.test:80".into(),
            ]
        );
        calls.lock().unwrap().clear();
    }
}

#[tokio::test]
async fn linear_tcp_preserves_early_data_boundaries_on_fixed_and_composed_paths() {
    let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    for composed in [false, true] {
        for hops in [1, 2, 3] {
            for early_hop in 0..hops {
                for early_data in [None, Some(vec![]), Some(vec![1, 2, 3])] {
                    let calls = Arc::new(Mutex::new(Vec::new()));
                    let proxy = |hop| {
                        Box::new(Proxy {
                            location: NetLocation::from_str(&format!("hop{hop}.test:80"), None)
                                .unwrap(),
                            lazy: false,
                            early_data: (hop == early_hop).then(|| early_data.clone()).flatten(),
                            reusable: false,
                            calls: calls.clone(),
                        }) as Box<dyn ProxyConnector>
                    };
                    let chain = ClientProxyChain::new(
                        (0..1 + usize::from(composed))
                            .map(|index| InitialHopEntry::Proxy {
                                socket: Arc::new(Socket(index, calls.clone())),
                                proxy: proxy(0),
                            })
                            .collect(),
                        (1..hops).map(|hop| vec![proxy(hop)]).collect(),
                    );
                    assert_eq!(chain.composition().is_some(), composed);
                    let result = chain
                        .connect_tcp(
                            NetLocation::from_str("target.test:80", None)
                                .unwrap()
                                .into(),
                            &resolver,
                        )
                        .await
                        .unwrap_or_else(|error| {
                            panic!("composed={composed}/hops={hops}/early_hop={early_hop}: {error}")
                        });
                    // Intermediate early bytes go to the next hop, so only the last hop
                    // can return them to the caller.
                    let expected = if early_hop + 1 == hops {
                        early_data.clone()
                    } else {
                        None
                    };
                    assert_eq!(result.early_data, expected);
                }
            }
        }
    }
}

#[tokio::test]
async fn udp_chain_preserves_preparation_order_and_forwards_intermediate_early_data() {
    let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    for initial in ["direct", "wireguard", "proxy"] {
        for intermediates in [0, 2] {
            let calls = Arc::new(Mutex::new(Vec::new()));
            let proxy = |address| {
                Box::new(Proxy {
                    location: NetLocation::from_str(address, None).unwrap(),
                    lazy: false,
                    early_data: Some(vec![1, 2, 3]),
                    reusable: false,
                    calls: calls.clone(),
                }) as Box<dyn ProxyConnector>
            };
            let socket = Arc::new(Socket(0, calls.clone()));
            let entry = match initial {
                "direct" => InitialHopEntry::Direct(socket),
                "wireguard" => InitialHopEntry::Wireguard(socket),
                "proxy" => InitialHopEntry::Proxy {
                    socket,
                    proxy: proxy("initial.test:80"),
                },
                _ => unreachable!(),
            };
            let mut hops = Vec::new();
            if intermediates == 2 {
                hops.push(vec![proxy("middle1.test:80")]);
                hops.push(vec![proxy("middle2.test:80")]);
            }
            hops.push(vec![proxy("final.test:80")]);
            let chain = ClientProxyChain::new(vec![entry], hops);
            chain
                .connect_udp_bidirectional(
                    &resolver,
                    NetLocation::from_str("target.test:53", None)
                        .unwrap()
                        .into(),
                )
                .await
                .unwrap();

            let first = if intermediates == 0 {
                "final.test:80"
            } else {
                "middle1.test:80"
            };
            let mut expected = if initial == "proxy" {
                vec![
                    format!("prepare initial.test:80 -> {first}"),
                    "socket 0 -> initial.test:80".into(),
                    format!("initial.test:80 -> {first}"),
                ]
            } else {
                vec![format!("socket 0 -> {first}")]
            };
            if intermediates == 2 {
                expected.extend([
                    "prepare middle1.test:80 -> middle2.test:80".into(),
                    "middle1.test:80 -> middle2.test:80".into(),
                    "prepare middle2.test:80 -> final.test:80".into(),
                    "middle2.test:80 -> final.test:80".into(),
                ]);
            }
            expected.push("udp final.test:80 -> target.test:53".into());
            let mut final_bytes = Vec::new();
            for _ in 0..usize::from(initial == "proxy") + intermediates {
                final_bytes.extend_from_slice(&[1, 2, 3]);
            }
            final_bytes.extend_from_slice(TRANSPORT_DATA);
            expected.push(format!("udp-read {final_bytes:?}"));
            assert_eq!(
                *calls.lock().unwrap(),
                expected,
                "{initial}/{intermediates}"
            );
        }
    }
}

#[derive(Debug)]
struct WireSocket {
    wire: Vec<u8>,
    calls: Arc<Mutex<Vec<String>>>,
}

#[async_trait::async_trait]
impl SocketConnector for WireSocket {
    async fn connect(
        &self,
        _: &Arc<dyn Resolver>,
        _: &ResolvedLocation,
    ) -> std::io::Result<Box<dyn AsyncStream>> {
        self.calls.lock().unwrap().push("socket".to_string());
        let (stream, mut peer) = tokio::io::duplex(self.wire.len() + 64);
        peer.write_all(&self.wire).await?;
        Ok(Box::new(stream))
    }

    async fn connect_udp_bidirectional(
        &self,
        _: &Arc<dyn Resolver>,
        _: ResolvedLocation,
    ) -> std::io::Result<Box<dyn AsyncMessageStream>> {
        unreachable!("proxy hops ahead of the last hop dial TCP")
    }

    fn bind_interface(&self) -> Option<&str> {
        None
    }
}

struct StreamSocket(Mutex<Option<Box<dyn AsyncStream>>>);

impl std::fmt::Debug for StreamSocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StreamSocket")
    }
}

#[async_trait::async_trait]
impl SocketConnector for StreamSocket {
    async fn connect(
        &self,
        _: &Arc<dyn Resolver>,
        _: &ResolvedLocation,
    ) -> std::io::Result<Box<dyn AsyncStream>> {
        self.0
            .lock()
            .unwrap()
            .take()
            .ok_or_else(|| std::io::Error::other("socket already used"))
    }

    async fn connect_udp_bidirectional(
        &self,
        _: &Arc<dyn Resolver>,
        _: ResolvedLocation,
    ) -> std::io::Result<Box<dyn AsyncMessageStream>> {
        unreachable!("proxy hops ahead of the last hop dial TCP")
    }

    fn bind_interface(&self) -> Option<&str> {
        None
    }
}

type Reads = Arc<Mutex<Vec<(usize, Vec<u8>)>>>;

#[derive(Debug)]
struct TcpHop {
    index: usize,
    location: NetLocation,
    pooled: bool,
    reply: Vec<u8>,
    read_ahead: Vec<u8>,
    calls: Arc<Mutex<Vec<String>>>,
    reads: Reads,
}

#[async_trait::async_trait]
impl ProxyConnector for TcpHop {
    fn proxy_location(&self) -> &NetLocation {
        &self.location
    }

    fn supports_udp(&self) -> bool {
        true
    }

    fn needs_carrier_dialer(&self) -> bool {
        self.pooled
    }

    async fn setup_tcp_stream(
        &self,
        mut stream: Box<dyn AsyncStream>,
        _: &ResolvedLocation,
    ) -> std::io::Result<TcpClientSetupResult> {
        let mut buf = vec![0u8; self.reply.len() + self.read_ahead.len()];
        tokio::time::timeout(Duration::from_secs(1), stream.read_exact(&mut buf))
            .await
            .map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    format!("hop {} read timed out", self.index),
                )
            })??;
        if !buf.starts_with(&self.reply) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "hop {} expected {:?}, read {:?}",
                    self.index, self.reply, buf
                ),
            ));
        }
        self.calls
            .lock()
            .unwrap()
            .push(format!("setup {}", self.index));
        self.reads.lock().unwrap().push((self.index, buf));
        Ok(TcpClientSetupResult {
            client_stream: stream,
            early_data: (!self.read_ahead.is_empty()).then(|| self.read_ahead.clone()),
        })
    }

    async fn setup_udp_bidirectional(
        &self,
        _: Box<dyn AsyncStream>,
        _: ResolvedLocation,
    ) -> std::io::Result<Box<dyn AsyncMessageStream>> {
        unreachable!("only the last UDP hop sets up a message stream")
    }
}

#[derive(Debug)]
struct UdpHop {
    index: usize,
    location: NetLocation,
    pooled: bool,
    handshake: Vec<u8>,
    buffered: Vec<u8>,
    calls: Arc<Mutex<Vec<String>>>,
}

#[async_trait::async_trait]
impl ProxyConnector for UdpHop {
    fn proxy_location(&self) -> &NetLocation {
        &self.location
    }

    fn supports_udp(&self) -> bool {
        true
    }

    fn needs_carrier_dialer(&self) -> bool {
        self.pooled
    }

    async fn setup_tcp_stream(
        &self,
        _: Box<dyn AsyncStream>,
        _: &ResolvedLocation,
    ) -> std::io::Result<TcpClientSetupResult> {
        unreachable!("only the last UDP hop runs setup")
    }

    async fn setup_udp_bidirectional(
        &self,
        mut stream: Box<dyn AsyncStream>,
        _: ResolvedLocation,
    ) -> std::io::Result<Box<dyn AsyncMessageStream>> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("udp {}", self.index));
        let mut handshake = vec![0u8; self.handshake.len()];
        tokio::time::timeout(Duration::from_secs(1), stream.read_exact(&mut handshake))
            .await
            .map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    format!("udp hop {} handshake timed out", self.index),
                )
            })??;
        if handshake != self.handshake {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "udp hop {} expected handshake {:?}, read {:?}",
                    self.index, self.handshake, handshake
                ),
            ));
        }
        let mut buffered = vec![0u8; self.buffered.len()];
        if !buffered.is_empty() {
            tokio::time::timeout(Duration::from_secs(1), stream.read_exact(&mut buffered))
                .await
                .map_err(|_| {
                    std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        format!("udp hop {} buffered read timed out", self.index),
                    )
                })??;
        }
        let mut messages = crate::vless::VlessMessageStream::new(stream);
        if !buffered.is_empty() {
            messages.feed_initial_read_data(&buffered)?;
        }
        Ok(Box::new(messages))
    }
}

#[cfg(target_os = "linux")]
#[derive(Debug)]
struct PlainProbeHop {
    location: NetLocation,
    early_data: Option<Vec<u8>>,
    saw_plain: Option<Arc<Mutex<Vec<bool>>>>,
}

#[cfg(target_os = "linux")]
#[async_trait::async_trait]
impl ProxyConnector for PlainProbeHop {
    fn proxy_location(&self) -> &NetLocation {
        &self.location
    }

    fn supports_udp(&self) -> bool {
        false
    }

    async fn setup_tcp_stream(
        &self,
        stream: Box<dyn AsyncStream>,
        _: &ResolvedLocation,
    ) -> std::io::Result<TcpClientSetupResult> {
        if let Some(saw_plain) = &self.saw_plain {
            saw_plain.lock().unwrap().push(stream.plain_tcp().is_some());
        }
        Ok(TcpClientSetupResult {
            client_stream: stream,
            early_data: self.early_data.clone(),
        })
    }

    async fn setup_udp_bidirectional(
        &self,
        _: Box<dyn AsyncStream>,
        _: ResolvedLocation,
    ) -> std::io::Result<Box<dyn AsyncMessageStream>> {
        unreachable!()
    }
}

#[derive(Debug)]
struct HttpConnectHop {
    location: NetLocation,
    handler: crate::http_handler::HttpTcpClientHandler,
}

#[async_trait::async_trait]
impl ProxyConnector for HttpConnectHop {
    fn proxy_location(&self) -> &NetLocation {
        &self.location
    }

    fn supports_udp(&self) -> bool {
        false
    }

    async fn setup_tcp_stream(
        &self,
        stream: Box<dyn AsyncStream>,
        target: &ResolvedLocation,
    ) -> std::io::Result<TcpClientSetupResult> {
        self.handler
            .setup_client_tcp_stream(stream, target.clone())
            .await
    }

    async fn setup_udp_bidirectional(
        &self,
        _: Box<dyn AsyncStream>,
        _: ResolvedLocation,
    ) -> std::io::Result<Box<dyn AsyncMessageStream>> {
        unreachable!()
    }
}

fn hop_location(index: usize) -> NetLocation {
    NetLocation::from_str(&format!("127.0.0.1:{}", 21_000 + index), None).unwrap()
}

fn datagram_frame(payload: &[u8]) -> Vec<u8> {
    let mut frame = (payload.len() as u16).to_be_bytes().to_vec();
    frame.extend_from_slice(payload);
    frame
}

async fn read_datagram(
    stream: &mut Box<dyn AsyncMessageStream>,
    capacity: usize,
) -> std::io::Result<Vec<u8>> {
    let mut bytes = vec![0u8; capacity];
    let mut buffer = tokio::io::ReadBuf::new(&mut bytes);
    tokio::time::timeout(
        Duration::from_secs(1),
        std::future::poll_fn(|cx| {
            std::pin::Pin::new(&mut *stream).poll_read_message(cx, &mut buffer)
        }),
    )
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "datagram read timed out"))??;
    Ok(buffer.filled().to_vec())
}

#[tokio::test]
async fn tcp_early_bytes_reach_next_hop_on_fixed_pooled_and_pinned_chains() {
    let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    let target: ResolvedLocation = NetLocation::from_str("127.0.0.1:443", None).unwrap().into();
    for hops in [1, 2, 3] {
        let replies: Vec<Vec<u8>> = (0..hops)
            .map(|index| format!("reply-{index}").into_bytes())
            .collect();
        let tail = b"client-tail".to_vec();
        let mut wire = Vec::new();
        for reply in &replies {
            wire.extend_from_slice(reply);
        }
        wire.extend_from_slice(&tail);
        let mut paths: Vec<(String, Option<usize>, bool)> = vec![
            ("fixed".to_string(), None, false),
            ("pinned".to_string(), None, true),
        ];
        for pooled_hop in 0..hops {
            paths.push((format!("pooled@{pooled_hop}"), Some(pooled_hop), false));
        }
        for (path_name, pooled_hop, pinned) in paths {
            let calls = Arc::new(Mutex::new(Vec::new()));
            let reads = Arc::new(Mutex::new(Vec::new()));
            let proxy = |index: usize| -> Box<dyn ProxyConnector> {
                Box::new(TcpHop {
                    index,
                    location: hop_location(index),
                    pooled: pooled_hop == Some(index),
                    reply: replies[index].clone(),
                    read_ahead: if index + 1 < hops {
                        replies[index + 1].clone()
                    } else {
                        tail.clone()
                    },
                    calls: calls.clone(),
                    reads: reads.clone(),
                })
            };
            let chain = ClientProxyChain::fixed(
                InitialHopEntry::Proxy {
                    socket: Arc::new(WireSocket {
                        wire: wire.clone(),
                        calls: calls.clone(),
                    }),
                    proxy: proxy(0),
                },
                (1..hops).map(proxy).collect(),
                Vec::new(),
            );
            let context = format!("{path_name}/hops={hops}");
            assert_eq!(
                chain.select(false).unwrap().needs_carrier_dialer(),
                pooled_hop.is_some(),
                "{context}"
            );
            let mut result = if pinned {
                chain.connect_tcp_pinned(target.clone(), &resolver).await
            } else {
                chain.connect_tcp(target.clone(), &resolver).await
            }
            .unwrap_or_else(|error| panic!("{context}: {error}"));
            assert_eq!(
                result.early_data.as_deref(),
                Some(tail.as_slice()),
                "{context}"
            );
            let mut remaining = Vec::new();
            tokio::time::timeout(
                Duration::from_secs(1),
                result.client_stream.read_to_end(&mut remaining),
            )
            .await
            .unwrap_or_else(|_| panic!("{context}: drain timed out"))
            .unwrap();
            assert!(remaining.is_empty(), "{context}: leftover {remaining:?}");
            let mut expected_reads = Vec::new();
            for index in 0..hops {
                let mut expected = replies[index].clone();
                if index + 1 < hops {
                    expected.extend_from_slice(&replies[index + 1]);
                } else {
                    expected.extend_from_slice(&tail);
                }
                expected_reads.push((index, expected));
            }
            assert_eq!(*reads.lock().unwrap(), expected_reads, "{context}");
            let mut expected_calls = vec!["socket".to_string()];
            expected_calls.extend((0..hops).map(|index| format!("setup {index}")));
            assert_eq!(*calls.lock().unwrap(), expected_calls, "{context}");
        }
    }
}

#[tokio::test]
async fn udp_early_bytes_and_buffered_datagram_reach_next_hop_once_on_loop_and_pooled_chains() {
    let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    let target: ResolvedLocation = NetLocation::from_str("127.0.0.1:53", None).unwrap().into();
    let handshake = b"uot-handshake".to_vec();
    let early = handshake[..5].to_vec();
    let first = b"first-datagram".to_vec();
    let second = b"second-datagram".to_vec();
    let first_frame = datagram_frame(&first);
    let second_frame = datagram_frame(&second);
    for hops in [1, 2, 3] {
        let replies: Vec<Vec<u8>> = (0..hops - 1)
            .map(|index| format!("udp-reply-{index}").into_bytes())
            .collect();
        let mut wire = Vec::new();
        for reply in &replies {
            wire.extend_from_slice(reply);
        }
        wire.extend_from_slice(&handshake);
        wire.extend_from_slice(&first_frame);
        wire.extend_from_slice(&second_frame);
        let mut paths: Vec<(String, Option<usize>)> = vec![("loop".to_string(), None)];
        for pooled_hop in 0..hops {
            paths.push((format!("pooled@{pooled_hop}"), Some(pooled_hop)));
        }
        for (path_name, pooled_hop) in paths {
            let calls = Arc::new(Mutex::new(Vec::new()));
            let reads = Arc::new(Mutex::new(Vec::new()));
            let proxy = |index: usize| -> Box<dyn ProxyConnector> {
                let pooled = pooled_hop == Some(index);
                if index + 1 == hops {
                    Box::new(UdpHop {
                        index,
                        location: hop_location(index),
                        pooled,
                        handshake: handshake.clone(),
                        buffered: first_frame.clone(),
                        calls: calls.clone(),
                    })
                } else {
                    let read_ahead = if index + 2 == hops {
                        early.clone()
                    } else {
                        replies[index + 1].clone()
                    };
                    Box::new(TcpHop {
                        index,
                        location: hop_location(index),
                        pooled,
                        reply: replies[index].clone(),
                        read_ahead,
                        calls: calls.clone(),
                        reads: reads.clone(),
                    })
                }
            };
            let chain = ClientProxyChain::fixed(
                InitialHopEntry::Proxy {
                    socket: Arc::new(WireSocket {
                        wire: wire.clone(),
                        calls: calls.clone(),
                    }),
                    proxy: proxy(0),
                },
                (1..hops).map(proxy).collect(),
                Vec::new(),
            );
            let context = format!("{path_name}/hops={hops}");
            assert_eq!(
                chain.select(true).unwrap().needs_carrier_dialer(),
                pooled_hop.is_some(),
                "{context}"
            );
            let mut stream = chain
                .connect_udp_bidirectional(&resolver, target.clone())
                .await
                .unwrap_or_else(|error| panic!("{context}: {error}"));
            assert_eq!(
                read_datagram(&mut stream, 64).await.unwrap(),
                first,
                "{context}"
            );
            assert_eq!(
                read_datagram(&mut stream, 64).await.unwrap(),
                second,
                "{context}"
            );
            assert!(
                read_datagram(&mut stream, 64).await.unwrap().is_empty(),
                "{context}"
            );
            let mut expected_reads = Vec::new();
            for index in 0..hops - 1 {
                let mut expected = replies[index].clone();
                if index + 2 == hops {
                    expected.extend_from_slice(&early);
                } else {
                    expected.extend_from_slice(&replies[index + 1]);
                }
                expected_reads.push((index, expected));
            }
            assert_eq!(*reads.lock().unwrap(), expected_reads, "{context}");
            let mut expected_calls = vec!["socket".to_string()];
            expected_calls.extend((0..hops - 1).map(|index| format!("setup {index}")));
            expected_calls.push(format!("udp {}", hops - 1));
            assert_eq!(*calls.lock().unwrap(), expected_calls, "{context}");
        }
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn tcp_next_hop_stream_is_unwrapped_without_early_bytes() {
    let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    let target: ResolvedLocation = NetLocation::from_str("127.0.0.1:443", None).unwrap().into();
    async fn tcp_pair() -> (tokio::net::TcpStream, tokio::net::TcpStream) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (client, server) =
            tokio::join!(tokio::net::TcpStream::connect(address), listener.accept());
        (client.unwrap(), server.unwrap().0)
    }
    for early_data in [None, Some(Vec::new()), Some(b"early".to_vec())] {
        let (client, _server) = tcp_pair().await;
        let stream: Box<dyn AsyncStream> = Box::new(client);
        let saw_plain = Arc::new(Mutex::new(Vec::new()));
        let chain = ClientProxyChain::fixed(
            InitialHopEntry::Proxy {
                socket: Arc::new(StreamSocket(Mutex::new(Some(stream)))),
                proxy: Box::new(PlainProbeHop {
                    location: NetLocation::from_str("127.0.0.1:8080", None).unwrap(),
                    early_data: early_data.clone(),
                    saw_plain: None,
                }),
            },
            vec![Box::new(PlainProbeHop {
                location: NetLocation::from_str("127.0.0.1:8081", None).unwrap(),
                early_data: None,
                saw_plain: Some(saw_plain.clone()),
            })],
            Vec::new(),
        );
        let result = chain.connect_tcp(target.clone(), &resolver).await.unwrap();
        let context = format!("early_data={early_data:?}");
        let unwrapped = early_data.as_ref().is_none_or(Vec::is_empty);
        assert_eq!(*saw_plain.lock().unwrap(), vec![unwrapped], "{context}");
        assert!(result.early_data.is_none(), "{context}");
        assert_eq!(
            result.client_stream.plain_tcp().is_some(),
            unwrapped,
            "{context}"
        );
    }
    let (client, _server) = tcp_pair().await;
    let stream: Box<dyn AsyncStream> = Box::new(client);
    let chain = ClientProxyChain::fixed(
        InitialHopEntry::Proxy {
            socket: Arc::new(StreamSocket(Mutex::new(Some(stream)))),
            proxy: Box::new(PlainProbeHop {
                location: NetLocation::from_str("127.0.0.1:8080", None).unwrap(),
                early_data: Some(b"last".to_vec()),
                saw_plain: None,
            }),
        },
        Vec::new(),
        Vec::new(),
    );
    let result = chain.connect_tcp(target, &resolver).await.unwrap();
    assert_eq!(result.early_data.as_deref(), Some(&b"last"[..]));
    assert!(result.client_stream.plain_tcp().is_some());
    let (stream, _server) = tcp_pair().await;
    let stream: Box<dyn AsyncStream> = Box::new(stream);
    assert!(
        into_next_hop_stream(TcpClientSetupResult {
            client_stream: stream,
            early_data: Some(Vec::new()),
        })
        .plain_tcp()
        .is_some()
    );
    let (stream, mut peer) = tcp_pair().await;
    peer.write_all(b"wire").await.unwrap();
    let stream: Box<dyn AsyncStream> = Box::new(stream);
    let mut wrapped = into_next_hop_stream(TcpClientSetupResult {
        client_stream: stream,
        early_data: Some(b"early".to_vec()),
    });
    assert!(wrapped.plain_tcp().is_none());
    let mut bytes = [0u8; 9];
    wrapped.read_exact(&mut bytes).await.unwrap();
    assert_eq!(&bytes, b"earlywire");
}

#[tokio::test]
async fn http_connect_hop_passes_reply_adjacent_bytes_to_next_hop() {
    let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    let target: ResolvedLocation = NetLocation::from_str("127.0.0.1:443", None).unwrap().into();
    let next_reply = b"next-hop-reply".to_vec();
    let tail = b"client-tail".to_vec();
    for pooled in [false, true] {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let reads = Arc::new(Mutex::new(Vec::new()));
        let (client_stream, mut server) = tokio::io::duplex(4096);
        let mut response = b"HTTP/1.1 200 Connection established\r\n\r\n".to_vec();
        response.extend_from_slice(&next_reply);
        response.extend_from_slice(&tail);
        let server_task = tokio::spawn(async move {
            let mut request = Vec::new();
            let mut chunk = [0u8; 64];
            while !request.ends_with(b"\r\n\r\n") {
                let count = server.read(&mut chunk).await.unwrap();
                assert!(count > 0, "CONNECT request ended early");
                request.extend_from_slice(&chunk[..count]);
            }
            assert!(
                request.starts_with(b"CONNECT 127.0.0.1:8081 HTTP/1.1\r\n"),
                "{:?}",
                String::from_utf8_lossy(&request)
            );
            // One write so the CONNECT reply and the next hop's bytes arrive in one read.
            server.write_all(&response).await.unwrap();
        });
        let stream: Box<dyn AsyncStream> = Box::new(client_stream);
        let chain = ClientProxyChain::fixed(
            InitialHopEntry::Proxy {
                socket: Arc::new(StreamSocket(Mutex::new(Some(stream)))),
                proxy: Box::new(HttpConnectHop {
                    location: NetLocation::from_str("127.0.0.1:8080", None).unwrap(),
                    handler: crate::http_handler::HttpTcpClientHandler::new(
                        None,
                        None,
                        crate::config::HttpVersion::H1,
                    ),
                }),
            },
            vec![Box::new(TcpHop {
                index: 1,
                location: NetLocation::from_str("127.0.0.1:8081", None).unwrap(),
                pooled,
                reply: next_reply.clone(),
                read_ahead: Vec::new(),
                calls: calls.clone(),
                reads: reads.clone(),
            })],
            Vec::new(),
        );
        let context = format!("pooled={pooled}");
        assert_eq!(
            chain.select(false).unwrap().needs_carrier_dialer(),
            pooled,
            "{context}"
        );
        let mut result = chain
            .connect_tcp(target.clone(), &resolver)
            .await
            .unwrap_or_else(|error| panic!("{context}: {error}"));
        assert!(result.early_data.is_none(), "{context}");
        let mut remaining = Vec::new();
        tokio::time::timeout(
            Duration::from_secs(1),
            result.client_stream.read_to_end(&mut remaining),
        )
        .await
        .unwrap_or_else(|_| panic!("{context}: drain timed out"))
        .unwrap();
        assert_eq!(remaining, tail, "{context}");
        server_task.await.unwrap();
        assert_eq!(
            *reads.lock().unwrap(),
            vec![(1, next_reply.clone())],
            "{context}"
        );
        assert_eq!(
            *calls.lock().unwrap(),
            vec!["setup 1".to_string()],
            "{context}"
        );
    }
}

#[cfg(unix)]
#[tokio::test]
async fn pinned_later_endpoint_does_not_replace_the_same_directly_dialed_hostname() {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let proxy = || {
        Box::new(Proxy {
            location: NetLocation::from_str("same.test:443", None).unwrap(),
            lazy: false,
            early_data: None,
            reusable: false,
            calls: calls.clone(),
        }) as Box<dyn ProxyConnector>
    };
    let chain = ClientProxyChain::new(
        vec![InitialHopEntry::Proxy {
            socket: Arc::new(Socket(0, calls.clone())),
            proxy: proxy(),
        }],
        vec![vec![proxy()]],
    );
    let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    let mut route = chain.select(false).unwrap().selected_route(&resolver);
    route.pinned_proxies = Some(Arc::new(PinnedProxies {
        endpoints: std::collections::HashMap::from([(
            NetLocation::from_str("same.test:443", None).unwrap(),
            vec!["127.0.0.2:443".parse().unwrap()],
        )]),
        extra_attempts: tokio::sync::Semaphore::new(1),
    }));
    route
        .connect(NetLocation::from_str("192.0.2.1:80", None).unwrap().into())
        .await
        .unwrap();
    let calls = calls.lock().unwrap();
    assert!(
        calls.iter().any(|call| call == "socket 0 -> same.test:443"),
        "{calls:?}"
    );
    assert!(
        calls
            .iter()
            .any(|call| call == "same.test:443 -> 127.0.0.2:443"),
        "{calls:?}"
    );
}

#[test]
fn pooled_prefix_keys_include_each_selected_connector_identity() {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let proxy = || -> Box<dyn ProxyConnector> {
        Box::new(Proxy {
            location: NetLocation::from_str("same.test:443", None).unwrap(),
            lazy: true,
            early_data: None,
            reusable: false,
            calls: calls.clone(),
        })
    };
    let chain = ClientProxyChain::new(
        vec![
            InitialHopEntry::Direct(Arc::new(Socket(0, calls.clone()))),
            InitialHopEntry::Direct(Arc::new(Socket(1, calls.clone()))),
        ],
        vec![vec![proxy(), proxy()], vec![proxy()]],
    );
    let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    let mut keys = std::collections::HashSet::new();
    let paths = [chain.select(false).unwrap(), chain.select(false).unwrap()];
    for indices in [[0, 0, 0], [0, 1, 0], [1, 0, 0], [1, 1, 0]] {
        let mut path = paths[indices[0]].clone().into_owned();
        path.subsequent[0] = paths[indices[1]].subsequent[0].clone();
        let key = || {
            path.selected_route(&resolver)
                .prefix(NetLocation::from_str("same.test:443", None).unwrap().into())
                .route_key()
                .clone()
        };
        let first = key();
        assert_eq!(first, key());
        assert!(
            keys.insert(first),
            "different prefix collapsed: {indices:?}"
        );
    }
}

#[test]
fn pooled_prefix_does_not_retain_its_own_proxy() {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let chain = ClientProxyChain::new(
        vec![InitialHopEntry::Proxy {
            socket: Arc::new(Socket(0, calls.clone())),
            proxy: Box::new(Proxy {
                location: NetLocation::from_str("xhttp.test:443", None).unwrap(),
                lazy: true,
                early_data: None,
                reusable: false,
                calls,
            }),
        }],
        vec![],
    );
    let initial = Arc::downgrade(&chain.select(false).unwrap().initial);
    let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    let prefix = chain
        .select(false)
        .unwrap()
        .selected_route(&resolver)
        .prefix(
            NetLocation::from_str("xhttp.test:443", None)
                .unwrap()
                .into(),
        );
    drop(chain);
    assert!(initial.upgrade().is_none());
    assert_eq!(prefix.route_key().0.len(), 1);
}

mod pinned_fallback {
    use super::*;
    use std::collections::HashSet;
    use std::net::SocketAddr;
    use std::sync::atomic::AtomicUsize;
    use std::time::Duration;

    #[derive(Debug, Default)]
    struct Handshakes {
        active: AtomicUsize,
        peak: AtomicUsize,
    }

    struct ActiveHandshake(Arc<Handshakes>);

    impl Drop for ActiveHandshake {
        fn drop(&mut self) {
            self.0.active.fetch_sub(1, Ordering::Relaxed);
        }
    }

    #[derive(Debug)]
    struct Hop {
        location: NetLocation,
        stalled: Arc<HashSet<SocketAddr>>,
        handshakes: Arc<Handshakes>,
    }

    #[async_trait::async_trait]
    impl ProxyConnector for Hop {
        fn proxy_location(&self) -> &NetLocation {
            &self.location
        }

        fn supports_udp(&self) -> bool {
            false
        }

        async fn setup_tcp_stream(
            &self,
            stream: Box<dyn AsyncStream>,
            target: &ResolvedLocation,
        ) -> std::io::Result<TcpClientSetupResult> {
            let active = self.handshakes.active.fetch_add(1, Ordering::Relaxed) + 1;
            self.handshakes.peak.fetch_max(active, Ordering::Relaxed);
            let _guard = ActiveHandshake(self.handshakes.clone());
            if target
                .location()
                .to_socket_addr_nonblocking()
                .is_some_and(|address| self.stalled.contains(&address))
            {
                std::future::pending::<()>().await;
            }
            Ok(TcpClientSetupResult {
                client_stream: stream,
                early_data: None,
            })
        }

        async fn setup_udp_bidirectional(
            &self,
            _: Box<dyn AsyncStream>,
            _: ResolvedLocation,
        ) -> std::io::Result<Box<dyn AsyncMessageStream>> {
            unreachable!()
        }
    }

    fn addresses(port: u16) -> [SocketAddr; 2] {
        [
            SocketAddr::from(([192, 0, 2, 1], port)),
            SocketAddr::from(([198, 51, 100, 1], port)),
        ]
    }

    #[derive(Debug)]
    struct Answers;

    impl Resolver for Answers {
        fn resolve_location(&self, location: &NetLocation) -> crate::resolver::ResolveFuture {
            assert!(
                location.port() > 1,
                "directly dialed proxy must not be pinned"
            );
            let addresses = addresses(location.port()).to_vec();
            Box::pin(async move { Ok(addresses) })
        }
    }

    fn chain(
        levels: u16,
        stalled: impl IntoIterator<Item = SocketAddr>,
        handshakes: &Arc<Handshakes>,
    ) -> ClientProxyChain {
        let stalled = Arc::new(stalled.into_iter().collect());
        let proxy = |port| {
            Box::new(Hop {
                location: NetLocation::from_str(&format!("hop{port}.test:{port}"), None).unwrap(),
                stalled: Arc::clone(&stalled),
                handshakes: handshakes.clone(),
            }) as Box<dyn ProxyConnector>
        };
        ClientProxyChain::new(
            vec![InitialHopEntry::Proxy {
                socket: Arc::new(Socket(0, Arc::new(Mutex::new(Vec::new())))),
                proxy: proxy(1),
            }],
            (2..=levels + 1).map(|port| vec![proxy(port)]).collect(),
        )
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_first_handshake_bounds_nested_races_and_cancellation() {
        for levels in [1, 4] {
            let handshakes = Arc::new(Handshakes::default());
            let chain = chain(levels, addresses(2), &handshakes);
            let resolver: Arc<dyn Resolver> = Arc::new(Answers);
            let target = NetLocation::from_str("203.0.113.1:80", None).unwrap();
            let mut connect = Box::pin(chain.connect_tcp_pinned(target.into(), &resolver));
            assert!(futures::poll!(&mut connect).is_pending());
            for _ in 0..8 {
                tokio::time::advance(Duration::from_millis(250)).await;
                assert!(futures::poll!(&mut connect).is_pending());
            }
            let active = handshakes.active.load(Ordering::Relaxed);
            let peak = handshakes.peak.load(Ordering::Relaxed);
            drop(connect);
            assert_eq!(handshakes.active.load(Ordering::Relaxed), 0);
            assert!(active > 1, "fallback must remain concurrent");
            assert!(
                peak <= usize::from(levels) + 1,
                "{levels} levels: peak {peak}"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn nested_stalled_addresses_reach_viable_alternatives() {
        for stalled in [
            vec![addresses(2)[0]],
            vec![addresses(3)[0]],
            vec![addresses(2)[0], addresses(3)[0]],
        ] {
            let handshakes = Arc::new(Handshakes::default());
            let chain = chain(2, stalled, &handshakes);
            let resolver: Arc<dyn Resolver> = Arc::new(Answers);
            let target = NetLocation::from_str("203.0.113.1:80", None).unwrap();
            tokio::time::timeout(
                Duration::from_secs(5),
                chain.connect_tcp_pinned(target.into(), &resolver),
            )
            .await
            .expect("nested fallback must complete before the connection deadline")
            .unwrap();
            assert_eq!(handshakes.active.load(Ordering::Relaxed), 0);
        }
    }
}
