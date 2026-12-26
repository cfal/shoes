#[path = "cases/integration/anytls_integration.rs"]
mod anytls;
#[path = "cases/integration/anytls_uot_integration.rs"]
mod anytls_uot;
#[path = "cases/integration/connection_relay.rs"]
mod connection_relay;
#[path = "cases/integration/fake_dns.rs"]
mod fake_dns;
#[path = "cases/integration/h2mux_integration.rs"]
mod h2mux;
#[path = "cases/integration/h2mux_backpressure.rs"]
mod h2mux_backpressure;
#[path = "cases/integration/h2mux_connection_reuse.rs"]
mod h2mux_connection_reuse;
#[path = "cases/integration/h2mux_singbox.rs"]
mod h2mux_singbox;
#[path = "cases/integration/hostname_sniffing.rs"]
mod hostname_sniffing;
#[path = "cases/integration/http2_proxy.rs"]
mod http2_proxy;
#[path = "cases/integration/http_host_sniffing.rs"]
mod http_host_sniffing;
#[path = "cases/http_proxy_support.rs"]
mod http_proxy_support;
#[path = "cases/integration/hysteria2_integration.rs"]
mod hysteria2;
#[path = "cases/integration/hysteria2_udp_integration.rs"]
mod hysteria2_udp;
#[path = "cases/integration/naiveproxy_integration.rs"]
mod naiveproxy;
#[path = "cases/integration/plain_tcp_relay.rs"]
mod plain_tcp_relay;
#[path = "cases/integration/quic_udp_routing_test.rs"]
mod quic_udp_routing;
#[path = "cases/integration/reality_integration.rs"]
mod reality;
#[path = "cases/integration/resource_lifecycle_test.rs"]
mod resource_lifecycle;
#[path = "cases/integration/shadowsocks_integration.rs"]
mod shadowsocks;
#[path = "cases/integration/shadowsocks_client_udp_test.rs"]
mod shadowsocks_client_udp;
#[path = "cases/integration/shadowsocks_cross_protocol_udp_test.rs"]
mod shadowsocks_cross_protocol_udp;
#[path = "cases/integration/shadowsocks_uot_integration.rs"]
mod shadowsocks_uot;
#[path = "cases/integration/shadowsocks_uot_edge_cases.rs"]
mod shadowsocks_uot_edge_cases;
#[path = "cases/integration/shadowtls_integration.rs"]
mod shadowtls;
#[path = "cases/integration/snell_integration.rs"]
mod snell;
#[path = "cases/integration/socks_integration.rs"]
mod socks;
#[path = "cases/integration/socks5_udp_associate_test.rs"]
mod socks5_udp_associate;
#[path = "cases/integration/socks_uot_integration.rs"]
mod socks_uot;
#[path = "cases/integration/tls_hybrid.rs"]
mod tls_hybrid;
#[path = "cases/integration/tuic_integration.rs"]
mod tuic;
#[path = "cases/integration/tuic_udp_integration.rs"]
mod tuic_udp;
#[path = "cases/integration/udp_protocol_routing.rs"]
mod udp_protocol_routing;
#[path = "cases/integration/vless_integration.rs"]
mod vless;
#[path = "cases/integration/vless_xudp_integration.rs"]
mod vless_xudp;
#[path = "cases/integration/vless_xudp_edge_cases.rs"]
mod vless_xudp_edge_cases;
#[path = "cases/integration/vless_xudp_hostname_test.rs"]
mod vless_xudp_hostname;
#[path = "cases/integration/vless_xudp_multiip_response_test.rs"]
mod vless_xudp_multiip_response;
#[path = "cases/integration/vless_xudp_realistic_mosh_test.rs"]
mod vless_xudp_realistic_mosh;
#[path = "cases/integration/vless_xudp_true_multiplexing.rs"]
mod vless_xudp_true_multiplexing;
#[path = "cases/integration/vmess_integration.rs"]
mod vmess;
#[path = "cases/integration/vmess_xudp_integration.rs"]
mod vmess_xudp;
#[cfg(unix)]
#[path = "cases/integration/wireguard_integration.rs"]
mod wireguard;
#[cfg(unix)]
#[path = "cases/wireguard_support.rs"]
mod wireguard_support;
