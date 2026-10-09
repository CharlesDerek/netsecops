//! Kernel-backed interface, address, and IPv4 route validation.

use std::{
    error::Error,
    fmt,
    net::{IpAddr, Ipv4Addr},
};

use nix::{ifaddrs::getifaddrs, net::if_::InterfaceFlags};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterfaceSnapshot {
    pub name: String,
    pub up: bool,
    pub addresses: Vec<IpAddr>,
    pub gateway: Option<Ipv4Addr>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetworkChange {
    Unchanged,
    InterfaceUnavailable,
    InterfaceDown,
    SourceIpRemoved {
        expected: IpAddr,
    },
    SourceIpChanged {
        expected: IpAddr,
        current: Vec<IpAddr>,
    },
    GatewayChanged {
        expected: Option<Ipv4Addr>,
        current: Option<Ipv4Addr>,
    },
    RouteUnavailable {
        target: IpAddr,
    },
}

#[derive(Debug)]
pub enum NetworkError {
    Kernel(nix::Error),
    RouteFile(std::io::Error),
    InvalidRoute(String),
}

impl fmt::Display for NetworkError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Kernel(error) => write!(formatter, "query network interfaces: {error}"),
            Self::RouteFile(error) => write!(formatter, "read kernel route table: {error}"),
            Self::InvalidRoute(line) => write!(formatter, "invalid kernel route entry: {line}"),
        }
    }
}

impl Error for NetworkError {}

pub fn snapshot(interface: &str) -> Result<Option<InterfaceSnapshot>, NetworkError> {
    let mut found = false;
    let mut up = false;
    let mut addresses = Vec::new();
    for address in getifaddrs().map_err(NetworkError::Kernel)? {
        if address.interface_name != interface {
            continue;
        }
        found = true;
        up |= address.flags.contains(InterfaceFlags::IFF_UP)
            && address.flags.contains(InterfaceFlags::IFF_RUNNING);
        if let Some(socket) = address.address {
            if let Some(ipv4) = socket.as_sockaddr_in() {
                addresses.push(IpAddr::V4(ipv4.ip()));
            } else if let Some(ipv6) = socket.as_sockaddr_in6() {
                addresses.push(IpAddr::V6(ipv6.ip()));
            }
        }
    }
    if !found {
        return Ok(None);
    }
    addresses.sort();
    addresses.dedup();
    let routes = read_ipv4_routes("/proc/net/route")?;
    let gateway = routes
        .iter()
        .filter(|route| route.interface == interface && route.destination == Ipv4Addr::UNSPECIFIED)
        .max_by_key(|route| route.prefix_length())
        .and_then(|route| route.gateway);
    Ok(Some(InterfaceSnapshot {
        name: interface.into(),
        up,
        addresses,
        gateway,
    }))
}

pub fn detect_change(
    expected: &InterfaceSnapshot,
    current: Option<&InterfaceSnapshot>,
    target: IpAddr,
    routes: &[Ipv4Route],
) -> NetworkChange {
    let Some(current) = current else {
        return NetworkChange::InterfaceUnavailable;
    };
    if !current.up {
        return NetworkChange::InterfaceDown;
    }
    let expected_source = expected
        .addresses
        .iter()
        .copied()
        .find(|address| !address.is_loopback());
    if let Some(expected_source) = expected_source {
        if !current.addresses.contains(&expected_source) {
            if current.addresses.is_empty() {
                return NetworkChange::SourceIpRemoved {
                    expected: expected_source,
                };
            }
            return NetworkChange::SourceIpChanged {
                expected: expected_source,
                current: current.addresses.clone(),
            };
        }
    }
    if expected.gateway != current.gateway {
        return NetworkChange::GatewayChanged {
            expected: expected.gateway,
            current: current.gateway,
        };
    }
    if let IpAddr::V4(target) = target {
        let routed = routes
            .iter()
            .any(|route| route.interface == current.name && route.contains(target));
        if !routed {
            return NetworkChange::RouteUnavailable {
                target: IpAddr::V4(target),
            };
        }
    }
    NetworkChange::Unchanged
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ipv4Route {
    pub interface: String,
    pub destination: Ipv4Addr,
    pub mask: Ipv4Addr,
    pub gateway: Option<Ipv4Addr>,
    pub up: bool,
}

impl Ipv4Route {
    pub fn contains(&self, target: Ipv4Addr) -> bool {
        self.up
            && (u32::from(target) & u32::from(self.mask))
                == (u32::from(self.destination) & u32::from(self.mask))
    }

    fn prefix_length(&self) -> u32 {
        u32::from(self.mask).count_ones()
    }
}

pub fn read_ipv4_routes(path: impl AsRef<std::path::Path>) -> Result<Vec<Ipv4Route>, NetworkError> {
    let contents = std::fs::read_to_string(path).map_err(NetworkError::RouteFile)?;
    parse_ipv4_routes(&contents)
}

pub fn parse_ipv4_routes(contents: &str) -> Result<Vec<Ipv4Route>, NetworkError> {
    contents
        .lines()
        .skip(1)
        .filter(|line| !line.trim().is_empty())
        .map(parse_route_line)
        .collect()
}

fn parse_route_line(line: &str) -> Result<Ipv4Route, NetworkError> {
    let fields = line.split_whitespace().collect::<Vec<_>>();
    if fields.len() < 8 {
        return Err(NetworkError::InvalidRoute(line.into()));
    }
    let destination = parse_proc_ipv4(fields[1], line)?;
    let gateway_value = parse_proc_ipv4(fields[2], line)?;
    let flags =
        u16::from_str_radix(fields[3], 16).map_err(|_| NetworkError::InvalidRoute(line.into()))?;
    let mask = parse_proc_ipv4(fields[7], line)?;
    Ok(Ipv4Route {
        interface: fields[0].into(),
        destination,
        mask,
        gateway: (gateway_value != Ipv4Addr::UNSPECIFIED).then_some(gateway_value),
        up: flags & 0x1 != 0,
    })
}

fn parse_proc_ipv4(value: &str, line: &str) -> Result<Ipv4Addr, NetworkError> {
    let value =
        u32::from_str_radix(value, 16).map_err(|_| NetworkError::InvalidRoute(line.into()))?;
    Ok(Ipv4Addr::from(value.to_le_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROUTES: &str = "Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\n\
eth0 00000000 010200C0 0003 0 0 100 00000000 0 0 0\n\
eth0 000200C0 00000000 0001 0 0 100 00FFFFFF 0 0 0\n";

    #[test]
    fn parses_linux_routes_and_matches_targets() {
        let routes = parse_ipv4_routes(ROUTES).unwrap();
        assert_eq!(routes[0].gateway, Some(Ipv4Addr::new(192, 0, 2, 1)));
        assert!(routes[1].contains(Ipv4Addr::new(192, 0, 2, 99)));
        assert!(!routes[1].contains(Ipv4Addr::new(198, 51, 100, 1)));
    }

    #[test]
    fn changed_source_address_pauses_instead_of_accepting_new_network() {
        let expected = InterfaceSnapshot {
            name: "eth0".into(),
            up: true,
            addresses: vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))],
            gateway: Some(Ipv4Addr::new(192, 0, 2, 1)),
        };
        let current = InterfaceSnapshot {
            addresses: vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10))],
            ..expected.clone()
        };
        assert!(matches!(
            detect_change(
                &expected,
                Some(&current),
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, 20)),
                &parse_ipv4_routes(ROUTES).unwrap()
            ),
            NetworkChange::SourceIpChanged { .. }
        ));
    }

    #[test]
    fn missing_interface_and_route_are_detected() {
        let expected = InterfaceSnapshot {
            name: "eth0".into(),
            up: true,
            addresses: vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))],
            gateway: Some(Ipv4Addr::new(192, 0, 2, 1)),
        };
        assert_eq!(
            detect_change(&expected, None, IpAddr::V4(Ipv4Addr::LOCALHOST), &[]),
            NetworkChange::InterfaceUnavailable
        );
    }
}
