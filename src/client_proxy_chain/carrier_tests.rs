use super::*;
use crate::address::NetLocation;
use crate::async_stream::AsyncStream;
use std::sync::Mutex;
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
        let group =
            crate::tcp::chain_builder::try_build_client_chain_group(client_chains, resolver)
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
    let group =
        crate::tcp::chain_builder::try_build_client_chain_group(client_chains, resolver.clone())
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
    let group =
        crate::tcp::chain_builder::try_build_client_chain_group(client_chains, resolver.clone())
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
        crate::tcp::chain_builder::try_build_client_chain_group(client_chains, resolver).unwrap();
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
    let group =
        crate::tcp::chain_builder::try_build_client_chain_group(client_chains, resolver.clone())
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
    async fn try_reuse_tcp_stream(
        &self,
        target: &ResolvedLocation,
    ) -> std::io::Result<Option<TcpClientSetupResult>> {
        private_targets::assert_public(target);
        if !self.reusable {
            return Ok(None);
        }
        self.calls
            .lock()
            .unwrap()
            .push(format!("reuse {} -> {}", self.location, target));
        Ok(Some(TcpClientSetupResult {
            client_stream: Box::new(tokio::io::duplex(64).0),
            early_data: None,
        }))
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
        if self.lazy
            && let Some(stream) = self.try_reuse_tcp_stream(target).await?
        {
            return Ok(stream);
        }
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
        tokio::time::timeout(
            std::time::Duration::from_secs(1),
            stream.read_to_end(&mut bytes),
        )
        .await
        .expect("UDP chain transport did not reach EOF")?;
        assert_eq!(bytes, TRANSPORT_DATA, "intermediate early data leaked");
        Ok(Box::new(crate::vless::VlessMessageStream::new(stream)))
    }
}

mod private_targets {
    use super::*;
    use std::net::SocketAddr;

    const PRIVATE_SUFFIX: &str = ".home.example.com";

    pub(super) fn assert_public(target: &ResolvedLocation) {
        if let Some(host) = target.address().hostname() {
            assert!(
                !host.ends_with(PRIVATE_SUFFIX) && host != "refused.test",
                "{target}"
            );
        }
    }

    #[derive(Clone, Copy, Debug)]
    enum Connect {
        Tcp,
        Udp,
        PinnedTcp,
    }

    impl Connect {
        fn port(self) -> u16 {
            match self {
                Self::Udp => 53,
                Self::Tcp | Self::PinnedTcp => 443,
            }
        }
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
                Err(std::io::ErrorKind::PermissionDenied.into())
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
                    Err(std::io::ErrorKind::NotFound.into())
                } else {
                    Ok(vec![address])
                }
            })
        }
    }

    fn location(host: &str, port: u16) -> NetLocation {
        NetLocation::from_str(&format!("{host}:{port}"), None).unwrap()
    }

    fn proxy(
        address: &str,
        lazy: bool,
        reusable: bool,
        calls: &Arc<Mutex<Vec<String>>>,
    ) -> Box<dyn ProxyConnector> {
        Box::new(Proxy {
            location: NetLocation::from_str(address, None).unwrap(),
            lazy,
            early_data: None,
            reusable,
            calls: calls.clone(),
        })
    }

    fn one_proxy(lazy: bool, reusable: bool, calls: &Arc<Mutex<Vec<String>>>) -> ClientProxyChain {
        ClientProxyChain::new(
            vec![InitialHopEntry::Proxy {
                socket: Arc::new(Socket(0, calls.clone())),
                proxy: proxy("proxy.test:1080", lazy, reusable, calls),
            }],
            vec![],
        )
    }

    async fn connect(
        chain: &ClientProxyChain,
        resolver: &Arc<PrivateNames>,
        kind: Connect,
        target: ResolvedLocation,
    ) -> std::io::Result<()> {
        let resolver: Arc<dyn Resolver> = resolver.clone();
        match kind {
            Connect::Tcp => chain.connect_tcp(target, &resolver).await.map(|_| ()),
            Connect::Udp => chain
                .connect_udp_bidirectional(&resolver, target)
                .await
                .map(|_| ()),
            Connect::PinnedTcp => chain
                .connect_tcp_pinned(target, &resolver)
                .await
                .map(|_| ()),
        }
    }

    fn final_call(kind: Connect, proxy: &str, target: impl std::fmt::Display) -> String {
        match kind {
            Connect::Tcp | Connect::PinnedTcp => format!("{proxy} -> {target}"),
            Connect::Udp => format!("udp {proxy} -> {target}"),
        }
    }

    #[tokio::test]
    async fn private_targets_are_replaced_on_linear_carrier_and_pinned_routes() {
        for (kind, lazy) in [
            (Connect::Tcp, false),
            (Connect::Udp, false),
            (Connect::Tcp, true),
            (Connect::Udp, true),
            (Connect::PinnedTcp, false),
            (Connect::PinnedTcp, true),
        ] {
            let calls = Arc::new(Mutex::new(Vec::new()));
            let resolver = Arc::new(PrivateNames::default());
            let chain = one_proxy(lazy, false, &calls);
            let host = "target.home.example.com";
            connect(&chain, &resolver, kind, location(host, kind.port()).into())
                .await
                .unwrap();
            let address = SocketAddr::from(([192, 0, 2, 44], kind.port()));
            let calls = calls.lock().unwrap();
            assert!(
                calls.contains(&final_call(kind, "proxy.test:1080", address)),
                "{kind:?} {calls:?}"
            );
            assert_eq!(
                *resolver.lookups.lock().unwrap(),
                [location(host, kind.port()).to_string()]
            );
        }
    }

    #[tokio::test]
    async fn private_names_are_replaced_at_every_chain_handoff() {
        for (kind, lazy) in [
            (Connect::Tcp, false),
            (Connect::Udp, false),
            (Connect::Tcp, true),
            (Connect::Udp, true),
            (Connect::PinnedTcp, false),
        ] {
            let calls = Arc::new(Mutex::new(Vec::new()));
            let resolver = Arc::new(PrivateNames::default());
            let chain = ClientProxyChain::new(
                vec![InitialHopEntry::Proxy {
                    socket: Arc::new(Socket(0, calls.clone())),
                    proxy: proxy("first.test:1080", false, false, &calls),
                }],
                vec![
                    vec![proxy("second.home.example.com:2080", false, false, &calls)],
                    vec![proxy("final.home.example.com:3080", lazy, false, &calls)],
                ],
            );
            let host = "target.home.example.com";
            connect(&chain, &resolver, kind, location(host, kind.port()).into())
                .await
                .unwrap();
            let second = SocketAddr::from(([192, 0, 2, 44], 2080));
            let final_proxy = SocketAddr::from(([192, 0, 2, 44], 3080));
            let target = SocketAddr::from(([192, 0, 2, 44], kind.port()));
            let calls = calls.lock().unwrap();
            for expected in [
                format!("first.test:1080 -> {second}"),
                format!("second.home.example.com:2080 -> {final_proxy}"),
                final_call(kind, "final.home.example.com:3080", target),
            ] {
                assert!(calls.contains(&expected), "{expected:?} not in {calls:?}");
            }
            let second = location("second.home.example.com", 2080).to_string();
            let last = location("final.home.example.com", 3080).to_string();
            let target = location(host, kind.port()).to_string();
            let expected = match (kind, lazy) {
                (Connect::Tcp, true) => vec![target, last.clone(), second.clone(), last, second],
                (Connect::Udp, true) => vec![target, last, second],
                _ => vec![target, second, last],
            };
            assert_eq!(*resolver.lookups.lock().unwrap(), expected);
        }
    }

    #[tokio::test]
    async fn socket_keeps_first_private_peer_and_proxies_receive_addresses() {
        for kind in [Connect::Tcp, Connect::Udp] {
            let calls = Arc::new(Mutex::new(Vec::new()));
            let resolver = Arc::new(PrivateNames::default());
            let chain = ClientProxyChain::new(
                vec![InitialHopEntry::Direct(Arc::new(Socket(0, calls.clone())))],
                vec![
                    vec![proxy("first.home.example.com:1080", false, false, &calls)],
                    vec![proxy("second.home.example.com:2080", false, false, &calls)],
                ],
            );
            let target = location("target.home.example.com", kind.port());
            connect(&chain, &resolver, kind, target.clone().into())
                .await
                .unwrap();
            let calls = calls.lock().unwrap();
            assert_eq!(calls[0], "socket 0 -> first.home.example.com:1080");
            assert!(calls.contains(&"first.home.example.com:1080 -> 192.0.2.44:2080".into()));
            assert!(calls.contains(&final_call(
                kind,
                "second.home.example.com:2080",
                SocketAddr::from(([192, 0, 2, 44], kind.port()))
            )));
            assert_eq!(
                *resolver.lookups.lock().unwrap(),
                [target.to_string(), "second.home.example.com:2080".into()]
            );
        }
    }

    #[tokio::test]
    async fn private_targets_are_replaced_before_warm_reuse() {
        for kind in [Connect::Tcp, Connect::PinnedTcp] {
            let calls = Arc::new(Mutex::new(Vec::new()));
            let resolver = Arc::new(PrivateNames::default());
            let chain = one_proxy(false, true, &calls);
            let host = "target.home.example.com";
            connect(&chain, &resolver, kind, location(host, kind.port()).into())
                .await
                .unwrap();
            let address = SocketAddr::from(([192, 0, 2, 44], kind.port()));
            let calls = calls.lock().unwrap();
            assert!(calls.contains(&format!("reuse proxy.test:1080 -> {address}")));
            assert!(!calls.iter().any(|call| call.starts_with("socket ")));
            assert!(!calls.contains(&final_call(kind, "proxy.test:1080", address)));
        }
    }

    #[tokio::test]
    async fn rule_pinned_private_targets_do_not_trigger_another_lookup() {
        for kind in [Connect::Tcp, Connect::Udp] {
            let calls = Arc::new(Mutex::new(Vec::new()));
            let resolver = Arc::new(PrivateNames::default());
            let chain = one_proxy(false, false, &calls);
            let host = "target.home.example.com";
            let pinned = SocketAddr::from(([198, 51, 100, 77], kind.port()));
            let target = ResolvedLocation::with_resolved(location(host, kind.port()), pinned);
            connect(&chain, &resolver, kind, target).await.unwrap();
            assert!(resolver.lookups.lock().unwrap().is_empty());
            assert!(
                calls
                    .lock()
                    .unwrap()
                    .contains(&final_call(kind, "proxy.test:1080", pinned))
            );
        }
    }

    #[tokio::test]
    async fn refused_and_unresolvable_private_targets_make_no_proxy_contact() {
        for host in ["refused.test", "missing.home.example.com"] {
            for (kind, lazy) in [
                (Connect::Tcp, false),
                (Connect::Udp, false),
                (Connect::Tcp, true),
                (Connect::Udp, true),
            ] {
                let calls = Arc::new(Mutex::new(Vec::new()));
                let resolver = Arc::new(PrivateNames::default());
                let chain = one_proxy(lazy, true, &calls);
                let error = connect(&chain, &resolver, kind, location(host, kind.port()).into())
                    .await
                    .unwrap_err();
                let expected = if host == "refused.test" {
                    std::io::ErrorKind::PermissionDenied
                } else {
                    std::io::ErrorKind::NotFound
                };
                assert_eq!(error.kind(), expected);
                assert!(calls.lock().unwrap().is_empty(), "{host}: {calls:?}");
                let lookups = resolver.lookups.lock().unwrap();
                assert_eq!(lookups.is_empty(), host == "refused.test", "{host}");
            }
        }
    }

    #[tokio::test]
    async fn multi_hop_failures_precede_proxy_contact() {
        for kind in [Connect::Tcp, Connect::Udp, Connect::PinnedTcp] {
            for lazy in [false, true] {
                for host in ["refused.test", "missing.home.example.com"] {
                    for (middle, last, target) in [
                        (host, "last.home.example.com", "ordinary.test"),
                        ("middle.test", host, "ordinary.test"),
                        ("middle.test", "last.test", host),
                    ] {
                        let calls = Arc::new(Mutex::new(Vec::new()));
                        let resolver = Arc::new(PrivateNames::default());
                        let chain = ClientProxyChain::new(
                            vec![InitialHopEntry::Proxy {
                                socket: Arc::new(Socket(0, calls.clone())),
                                proxy: proxy("first.test:1080", false, true, &calls),
                            }],
                            vec![
                                vec![proxy(&format!("{middle}:2080"), lazy, false, &calls)],
                                vec![proxy(&format!("{last}:3080"), lazy, false, &calls)],
                            ],
                        );
                        connect(
                            &chain,
                            &resolver,
                            kind,
                            location(target, kind.port()).into(),
                        )
                        .await
                        .unwrap_err();
                        let calls = calls.lock().unwrap();
                        assert!(
                            calls
                                .iter()
                                .all(|call| lazy && call.starts_with("prepare ")),
                            "{kind:?} {middle} {last} {target}: {calls:?}"
                        );
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn warm_middle_carrier_skips_unavailable_private_endpoint() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let resolver = Arc::new(PrivateNames::default());
        let chain = ClientProxyChain::new(
            vec![InitialHopEntry::Proxy {
                socket: Arc::new(Socket(0, calls.clone())),
                proxy: proxy("first.test:1080", false, false, &calls),
            }],
            vec![
                vec![proxy("missing.home.example.com:2080", true, true, &calls)],
                vec![proxy("last.home.example.com:3080", false, false, &calls)],
            ],
        );
        connect(
            &chain,
            &resolver,
            Connect::Tcp,
            location("ordinary.test", 443).into(),
        )
        .await
        .unwrap();
        assert_eq!(
            *resolver.lookups.lock().unwrap(),
            ["last.home.example.com:3080"]
        );
        let calls = calls.lock().unwrap();
        assert!(calls.contains(&"reuse missing.home.example.com:2080 -> 192.0.2.44:3080".into()));
        assert!(!calls.iter().any(|call| call.starts_with("socket ")));
    }

    #[tokio::test]
    async fn carrier_redial_refreshes_private_endpoint() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let resolver = Arc::new(PrivateNames::default());
        let chain = ClientProxyChain::new(
            vec![InitialHopEntry::Proxy {
                socket: Arc::new(Socket(0, calls.clone())),
                proxy: proxy("first.test:1080", false, false, &calls),
            }],
            vec![vec![proxy(
                "moving.home.example.com:2080",
                true,
                false,
                &calls,
            )]],
        );
        connect(
            &chain,
            &resolver,
            Connect::Tcp,
            location("ordinary.test", 443).into(),
        )
        .await
        .unwrap();
        let calls = calls.lock().unwrap();
        let endpoints: Vec<_> = calls
            .iter()
            .filter_map(|call| call.strip_prefix("first.test:1080 -> "))
            .collect();
        assert_eq!(endpoints, ["192.0.2.44:2080", "192.0.2.45:2080"]);
    }

    #[tokio::test]
    async fn ordinary_hostnames_pass_through_without_lookup() {
        for kind in [Connect::Tcp, Connect::Udp] {
            for host in ["ordinary.test", "-edge.lan"] {
                let calls = Arc::new(Mutex::new(Vec::new()));
                let resolver = Arc::new(PrivateNames::default());
                let chain = one_proxy(false, false, &calls);
                connect(&chain, &resolver, kind, location(host, kind.port()).into())
                    .await
                    .unwrap();
                let expected = final_call(kind, "proxy.test:1080", location(host, kind.port()));
                assert!(calls.lock().unwrap().contains(&expected), "{calls:?}");
                assert_eq!(*resolver.classifications.lock().unwrap(), [host]);
                if matches!(kind, Connect::Udp) {
                    assert!(
                        !calls
                            .lock()
                            .unwrap()
                            .iter()
                            .any(|call| call.starts_with("prepare "))
                    );
                }
                assert!(resolver.lookups.lock().unwrap().is_empty(), "{host}");
            }
        }
    }

    #[tokio::test]
    async fn direct_and_wireguard_sockets_keep_private_hostnames() {
        for wireguard in [false, true] {
            let calls = Arc::new(Mutex::new(Vec::new()));
            let resolver = Arc::new(PrivateNames::default());
            let socket = Arc::new(Socket(0, calls.clone()));
            let initial = if wireguard {
                InitialHopEntry::Wireguard(socket)
            } else {
                InitialHopEntry::Direct(socket)
            };
            let chain = ClientProxyChain::new(vec![initial], vec![]);
            let host = "target.home.example.com";
            connect(&chain, &resolver, Connect::Tcp, location(host, 443).into())
                .await
                .unwrap();
            assert_eq!(*calls.lock().unwrap(), [format!("socket 0 -> {host}:443")]);
            assert!(resolver.classifications.lock().unwrap().is_empty());
            assert!(resolver.lookups.lock().unwrap().is_empty());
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
        for hops in [1, 3] {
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
                        .await;
                    if early_hop > 0 && early_hop + 1 < hops && early_data.is_some() {
                        assert_eq!(
                            result.err().unwrap().kind(),
                            std::io::ErrorKind::InvalidData
                        );
                    } else {
                        let expected = if early_hop + 1 == hops {
                            early_data
                        } else {
                            None
                        };
                        assert_eq!(result.unwrap().early_data, expected);
                    }
                }
            }
        }
    }
}

#[tokio::test]
async fn udp_chain_preserves_preparation_order_and_ignores_intermediate_early_data() {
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
            assert_eq!(
                *calls.lock().unwrap(),
                expected,
                "{initial}/{intermediates}"
            );
        }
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
