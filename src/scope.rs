//! Authorized CIDR normalization and bounded work-unit generation.

use std::{
    error::Error,
    fmt,
    net::{IpAddr, Ipv4Addr},
};

use ipnet::{IpNet, Ipv4Net};

pub const DEFAULT_IPV4_WORK_PREFIX: u8 = 24;
pub const MAX_WORK_UNITS: usize = 65_536;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScopeError {
    InvalidScope(String),
    TooManyWorkUnits { maximum: usize },
    OutsideAuthorizedScope(String),
    UnsupportedIpv6Split(String),
}

impl fmt::Display for ScopeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidScope(scope) => write!(formatter, "invalid IP address or CIDR: {scope}"),
            Self::TooManyWorkUnits { maximum } => {
                write!(
                    formatter,
                    "scope produces more than {maximum} bounded work units"
                )
            }
            Self::OutsideAuthorizedScope(target) => {
                write!(
                    formatter,
                    "generated target {target} is outside authorized scope"
                )
            }
            Self::UnsupportedIpv6Split(scope) => {
                write!(
                    formatter,
                    "automatic IPv6 subdivision is not yet supported for {scope}"
                )
            }
        }
    }
}

impl Error for ScopeError {}

pub fn normalize_scope(value: &str) -> Result<IpNet, ScopeError> {
    let trimmed = value.trim();
    if let Ok(network) = trimmed.parse::<IpNet>() {
        return Ok(network.trunc());
    }
    trimmed
        .parse::<IpAddr>()
        .map(|address| IpNet::from(address).trunc())
        .map_err(|_| ScopeError::InvalidScope(value.into()))
}

pub fn bounded_work_units(scopes: &[String]) -> Result<Vec<IpNet>, ScopeError> {
    let authorized = scopes
        .iter()
        .map(|scope| normalize_scope(scope))
        .collect::<Result<Vec<_>, _>>()?;
    let mut units = Vec::new();
    for scope in &authorized {
        match scope {
            IpNet::V4(network) => append_ipv4_units(*network, &mut units)?,
            IpNet::V6(network) if network.prefix_len() >= 120 => units.push(*scope),
            IpNet::V6(_) => {
                return Err(ScopeError::UnsupportedIpv6Split(scope.to_string()));
            }
        }
    }
    units.sort_by_key(ToString::to_string);
    units.dedup();
    for unit in &units {
        if !authorized.iter().any(|scope| contains_network(scope, unit)) {
            return Err(ScopeError::OutsideAuthorizedScope(unit.to_string()));
        }
    }
    Ok(units)
}

pub fn contains_network(authorized: &IpNet, candidate: &IpNet) -> bool {
    match (authorized, candidate) {
        (IpNet::V4(authorized), IpNet::V4(candidate)) => {
            authorized.prefix_len() <= candidate.prefix_len()
                && authorized.contains(&candidate.network())
                && authorized.contains(&candidate.broadcast())
        }
        (IpNet::V6(authorized), IpNet::V6(candidate)) => {
            authorized.prefix_len() <= candidate.prefix_len()
                && authorized.contains(&candidate.network())
                && authorized.contains(&candidate.broadcast())
        }
        _ => false,
    }
}

fn append_ipv4_units(network: Ipv4Net, output: &mut Vec<IpNet>) -> Result<(), ScopeError> {
    let target_prefix = network.prefix_len().max(DEFAULT_IPV4_WORK_PREFIX);
    let unit_count = 1_usize
        .checked_shl(u32::from(target_prefix - network.prefix_len()))
        .ok_or(ScopeError::TooManyWorkUnits {
            maximum: MAX_WORK_UNITS,
        })?;
    if output.len().saturating_add(unit_count) > MAX_WORK_UNITS {
        return Err(ScopeError::TooManyWorkUnits {
            maximum: MAX_WORK_UNITS,
        });
    }
    let base = u32::from(network.network());
    let size = 1_u32
        .checked_shl(u32::from(32 - target_prefix))
        .unwrap_or(1);
    for index in 0..unit_count {
        let address = Ipv4Addr::from(base + (index as u32 * size));
        let unit = Ipv4Net::new(address, target_prefix)
            .map_err(|_| ScopeError::InvalidScope(network.to_string()))?;
        output.push(IpNet::V4(unit));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_hosts_and_network_addresses() {
        assert_eq!(
            normalize_scope("192.0.2.17/24").unwrap().to_string(),
            "192.0.2.0/24"
        );
        assert_eq!(
            normalize_scope("127.0.0.1").unwrap().to_string(),
            "127.0.0.1/32"
        );
    }

    #[test]
    fn splits_non_octet_boundaries_without_scope_escape() {
        for (scope, expected) in [
            ("10.20.16.0/20", 16),
            ("10.20.16.0/21", 8),
            ("10.20.16.0/22", 4),
            ("10.20.16.0/23", 2),
        ] {
            let units = bounded_work_units(&[scope.into()]).unwrap();
            let authorized = normalize_scope(scope).unwrap();
            assert_eq!(units.len(), expected);
            assert!(units.iter().all(|unit| contains_network(&authorized, unit)));
        }
    }

    #[test]
    fn keeps_narrow_scopes_intact_and_deduplicates() {
        let units = bounded_work_units(&["192.0.2.0/25".into(), "192.0.2.0/25".into()]).unwrap();
        assert_eq!(units, vec![normalize_scope("192.0.2.0/25").unwrap()]);
    }
}
