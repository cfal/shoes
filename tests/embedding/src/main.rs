use std::io;
#[cfg(unix)]
use std::sync::Arc;

use shoes::config::{
    Config, ExpandedDnsGroup, ResolvedConfig, ResolvedTunConfig, ValidatedConfigs, compile_configs,
    load_configs,
};
use shoes::dns::{DnsRegistry, build_dns_registry};
#[cfg(unix)]
use shoes::resolver::Resolver;
#[cfg(unix)]
use shoes::tun::run_tun_from_config;

#[tokio::main]
async fn main() -> io::Result<()> {
    let paths: Vec<String> = std::env::args().skip(1).collect();
    let configs: Vec<Config> = load_configs(&paths).await?;
    let validated: ValidatedConfigs = compile_configs(configs).await?;

    let dns_groups: Vec<ExpandedDnsGroup> = validated.dns_groups;
    let mut dns_registry: DnsRegistry = build_dns_registry(dns_groups).await?;

    let mut tun_config: Option<ResolvedTunConfig> = None;
    for config in validated.configs {
        if let ResolvedConfig::TunServer(tun) = config {
            if tun_config.is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "expected at most one TUN entry",
                ));
            }
            tun_config = Some(tun);
        }
    }
    let tun_config = tun_config.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "config must contain one TUN entry",
        )
    })?;

    #[cfg(unix)]
    {
        let resolver: Arc<dyn Resolver> = dns_registry.get_for_server(tun_config.dns.as_ref());
        let dns_snapshots = dns_registry.snapshot_task();
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(async move {
            if tokio::signal::ctrl_c().await.is_ok() {
                let _ = shutdown_tx.send(());
            }
        });
        let close_fd_on_drop: bool = true;
        let result = run_tun_from_config(tun_config, shutdown_rx, close_fd_on_drop, resolver).await;
        drop(dns_snapshots);
        dns_registry.shutdown_checkpoint().await?;
        result
    }
    #[cfg(not(unix))]
    {
        let _ = (tun_config, &mut dns_registry);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "run_tun_from_config is only available on Unix",
        ))
    }
}
