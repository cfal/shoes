use super::*;

pub(crate) enum Layer<'a, T, S, R, W, P> {
    Tls(Option<&'a str>, T),
    Shadow(&'a str, S),
    Reality(&'a str, R),
    Websocket(usize, W),
    Wrapper(&'static str, P),
}

// Keeps the entire target available to walkers that need certificates or side chains.
macro_rules! server_layers {
    ($proxy:ty,$rule:ty,$tls:ty,$shadow:ty,$reality:ty,$ws:ty) => {
        layer_parts!($proxy, $rule, $tls, $shadow, $reality, $ws,);
        layer_parts!($proxy, $rule, $tls, $shadow, $reality, $ws, mut);
        impl $proxy {
            server_view!($tls, $shadow, $reality, $ws, layers, iter, as_ref,);
            server_view!(
                $tls, $shadow, $reality, $ws, layers_mut, iter_mut, as_mut, mut
            );
        }
    };
}

macro_rules! layer_parts {
    ($proxy:ty,$rule:ty,$tls:ty,$shadow:ty,$reality:ty,$ws:ty,$($m:tt)?) => {
        impl<'a> Layer<'a, &'a $($m)? $tls, &'a $($m)? $shadow, &'a $($m)? $reality, &'a $($m)? $ws, &'a $($m)? $proxy> {
            pub(crate) fn split(self) -> (Option<&'a $($m)? crate::option_util::NoneOrSome<$rule>>, &'a $($m)? $proxy) {
                match self {
                    Self::Tls(_, t) => (Some(&$($m)? t.override_rules), &$($m)? t.protocol),
                    Self::Shadow(_, t) => (Some(&$($m)? t.override_rules), &$($m)? t.protocol),
                    Self::Reality(_, t) => (Some(&$($m)? t.override_rules), &$($m)? t.protocol),
                    Self::Websocket(_, t) => (Some(&$($m)? t.override_rules), &$($m)? t.protocol),
                    Self::Wrapper(_, p) => (None, p),
                }
            }
        }
    };
}

macro_rules! server_view {
    ($tls:ty,$shadow:ty,$reality:ty,$ws:ty,$method:ident,$iter:ident,$borrow:ident,$($m:tt)?) => {
        pub(crate) fn $method(&$($m)? self) -> Vec<Layer<'_, &$($m)? $tls,&$($m)? $shadow,&$($m)? $reality,&$($m)? $ws,&$($m)? Self>> {
            let mut layers=Vec::new();
            match self {
                Self::Tls{tls_targets,default_tls_target,shadowtls_targets,reality_targets,..} => {
                    for (name,target) in tls_targets.$iter(){layers.push(Layer::Tls(Some(name.as_str()),target));}
                    if let Some(target)=default_tls_target {layers.push(Layer::Tls(None,target.$borrow()));}
                    for (name,target) in shadowtls_targets.$iter(){layers.push(Layer::Shadow(name.as_str(),target));}
                    for (name,target) in reality_targets.$iter(){layers.push(Layer::Reality(name.as_str(),target));}
                }
                Self::Websocket{targets} => layers.extend(targets.$iter().enumerate().map(|(i,t)|Layer::Websocket(i,t))),
                Self::SudokuMask(c) => layers.push(Layer::Wrapper("sudoku_mask",c.protocol.$borrow())),
                Self::Xhttp(c) => layers.push(Layer::Wrapper("xhttp",c.protocol.$borrow())),
                Self::Masque(_) | Self::Wireguard(_)
                | Self::Http{..}
                | Self::Socks{..}
                | Self::Shadowsocks{..}
                | Self::Snell{..}
                | Self::Vless{..}
                | Self::Trojan{..}
                | Self::Vmess{..}
                | Self::Anytls{..}
                | Self::PortForward{..}
                | Self::Hysteria2{..}
                | Self::TuicV5{..}
                | Self::Mixed{..}
                | Self::Naiveproxy{..} => {}
            }
            layers.sort_unstable_by_key(Layer::order);
            layers
        }
    };
}
server_layers!(
    ServerProxyConfig,
    ConfigSelection<RuleConfig>,
    TlsServerConfig,
    ShadowTlsServerConfig,
    RealityServerConfig,
    WebsocketServerConfig
);
server_layers!(
    ResolvedServerProxyConfig,
    ResolvedRuleConfig,
    ResolvedTlsServerConfig,
    ResolvedShadowTlsServerConfig,
    ResolvedRealityServerConfig,
    ResolvedWebsocketServerConfig
);

impl<'a, T, S, R, W, P> Layer<'a, T, S, R, W, P> {
    // Generated client identities and projected rule order depend on lexical target order.
    fn order(&self) -> (u8, &'a str, usize) {
        match self {
            Self::Tls(Some(name), _) => (0, name, 0),
            Self::Tls(None, _) => (1, "", 0),
            Self::Shadow(name, _) => (2, name, 0),
            Self::Reality(name, _) => (3, name, 0),
            Self::Websocket(i, _) => (4, "", *i),
            Self::Wrapper(label, _) => (5, label, 0),
        }
    }
}

macro_rules! client_view {
    ($method:ident,$borrow:ident,$($m:tt)?) => {
        pub(crate) fn $method(&$($m)? self) -> Option<&$($m)? Self> {
            match self {
                Self::Tls(c) => Some(c.protocol.$borrow()),
                Self::SudokuMask(c) => Some(c.protocol.$borrow()),
                Self::Reality { protocol, .. } => Some(protocol.$borrow()),
                Self::ShadowTls { protocol, .. } => Some(protocol.$borrow()),
                Self::Websocket(c) => Some(c.protocol.$borrow()),
                Self::Xhttp(c) => Some(c.protocol.$borrow()),
                Self::Direct { .. } | Self::Masque(_) | Self::Wireguard(_) | Self::Hysteria2(_) | Self::Tuic(_)
                | Self::Http { .. } | Self::Socks { .. } | Self::Shadowsocks { .. }
                | Self::Snell { .. } | Self::Vless { .. } | Self::Trojan { .. }
                | Self::Vmess { .. } | Self::PortForward { .. } | Self::Anytls { .. }
                | Self::Naiveproxy { .. } => None,
            }
        }
    }
}
impl ClientProxyConfig {
    client_view!(inner, as_ref,);
    client_view!(inner_mut, as_mut, mut);
}
impl ResolvedClientProxyConfig {
    client_view!(inner, as_ref,);
}
