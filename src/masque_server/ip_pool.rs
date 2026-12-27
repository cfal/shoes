use crate::config::MasqueServerConfig;
use ipnetwork::IpNetwork;
use std::{io, net::IpAddr};

pub(super) fn networks(
    config: &MasqueServerConfig,
) -> io::Result<(Vec<IpNetwork>, Vec<IpNetwork>)> {
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid MASQUE ip_pool or routes CIDR",
        )
    };
    let parse = |value: &String| {
        if !value.contains('/') {
            return Err(invalid());
        }
        value.parse::<IpNetwork>().map_err(|_| invalid())
    };
    let pools = config
        .ip_pool
        .iter()
        .map(parse)
        .collect::<io::Result<Vec<_>>>()?;
    if config.connect_ip && pools.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "MASQUE connect_ip requires ip_pool",
        ));
    }
    for (i, pool) in pools.iter().enumerate() {
        if pool.prefix() > if pool.is_ipv4() { 30 } else { 126 }
            || pool.network().is_multicast()
            || pools[..i]
                .iter()
                .any(|p| p.contains(pool.network()) || pool.contains(p.network()))
        {
            return Err(invalid());
        }
    }
    let mut routes = config
        .routes
        .iter()
        .map(parse)
        .collect::<io::Result<Vec<_>>>()?;
    if config.routes.is_unspecified() {
        for addr in [IpAddr::from([0; 4]), IpAddr::from([0u16; 8])] {
            if pools.iter().any(|p| p.is_ipv4() == addr.is_ipv4()) {
                routes.push(IpNetwork::new(addr, 0).unwrap());
            }
        }
    }
    Ok((pools, routes))
}

pub(super) use leases::{IpLease, IpPool};

mod leases {
    use super::*;
    use crate::config::tun::next_ip_address;
    use parking_lot::Mutex;
    use std::{collections::HashSet, sync::Arc};

    pub(crate) struct IpPool {
        pools: Vec<IpNetwork>,
        used: Mutex<HashSet<IpAddr>>,
    }

    pub(crate) struct IpLease {
        pool: Arc<IpPool>,
        pub addresses: Vec<IpAddr>,
    }

    fn gateway(pool: &IpNetwork) -> IpAddr {
        next_ip_address(pool.network()).unwrap()
    }

    fn usable(pool: &IpNetwork, address: IpAddr) -> bool {
        pool.contains(address)
            && address != pool.network()
            && address != gateway(pool)
            && (address.is_ipv6() || address != pool.broadcast())
    }

    impl IpPool {
        pub fn new(pools: Vec<IpNetwork>) -> Arc<Self> {
            Arc::new(Self {
                pools,
                used: Mutex::default(),
            })
        }

        pub fn gateways(&self) -> Vec<IpAddr> {
            // The inbound stack uses /0 routes and any_ip. Extra gateways for the
            // same family only consume smoltcp's fixed interface address slots.
            [true, false]
                .into_iter()
                .filter_map(|ipv4| self.pools.iter().find(|p| p.is_ipv4() == ipv4).map(gateway))
                .collect()
        }

        pub fn lease(self: &Arc<Self>) -> Option<IpLease> {
            let mut used = self.used.lock();
            let mut addresses = Vec::new();
            for ipv4 in [true, false] {
                let mut pools = self.pools.iter().filter(|p| p.is_ipv4() == ipv4).peekable();
                if pools.peek().is_some() {
                    // Scan lazily, including for /64s. Reserve both families atomically.
                    let address = pools.find_map(|pool| {
                        pool.iter()
                            .skip(2)
                            .find(|ip| usable(pool, *ip) && !used.contains(ip))
                    })?;
                    addresses.push(address);
                }
            }
            if addresses.is_empty() {
                return None;
            }
            used.extend(addresses.iter().copied());
            Some(IpLease {
                pool: self.clone(),
                addresses,
            })
        }
    }

    impl IpLease {
        pub fn request(&mut self, requested: IpAddr) -> Option<IpAddr> {
            let current = self
                .addresses
                .iter_mut()
                .find(|ip| ip.is_ipv4() == requested.is_ipv4())?;
            if requested.is_unspecified() || *current == requested {
                return Some(*current);
            }
            let mut used = self.pool.used.lock();
            if !self.pool.pools.iter().any(|pool| usable(pool, requested))
                || !used.insert(requested)
            {
                return None;
            }
            used.remove(current);
            *current = requested;
            Some(requested)
        }
    }

    impl Drop for IpLease {
        fn drop(&mut self) {
            let mut used = self.pool.used.lock();
            for address in &self.addresses {
                used.remove(address);
            }
        }
    }
}
