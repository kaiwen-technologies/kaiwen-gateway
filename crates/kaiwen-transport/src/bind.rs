//! Strict loopback-only TCP bind address validation (`GW2.1`).
//!
//! Mirrors Python `kaiwen_gateway.server.cli::_is_loopback` while additionally verifying
//! every actual resolved [`SocketAddr`] for hostnames (never trusting substring checks like
//! `"localhost"` alone).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};

use crate::error::TransportError;

/// Validated TCP bind target guaranteed to reference strictly a loopback IP address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct LoopbackBindTarget {
    addr: SocketAddr,
}

impl LoopbackBindTarget {
    /// Validate a host string and non-zero port (`1..=65535`), rejecting any non-loopback IP,
    /// wildcard address (`0.0.0.0`, `::`), or hostname resolving to any non-loopback address.
    ///
    /// # Errors
    /// Returns [`TransportError::InvalidPort`] if `port == 0`, or
    /// [`TransportError::NonLoopbackBind`] if `host` is empty, unresolvable, or non-loopback.
    pub fn parse(host: &str, port: u16) -> Result<Self, TransportError> {
        if port == 0 {
            return Err(TransportError::InvalidPort {
                reason: "port must be within 1..=65535",
            });
        }
        Self::parse_allow_ephemeral(host, port)
    }

    /// Validate a host string allowing `port == 0` for OS-assigned ephemeral test ports.
    ///
    /// # Errors
    /// Returns [`TransportError::NonLoopbackBind`] if `host` is empty, unresolvable, or resolves
    /// to any non-loopback IP address.
    pub fn parse_allow_ephemeral(host: &str, port: u16) -> Result<Self, TransportError> {
        let trimmed = host.trim();
        if trimmed.is_empty() {
            return Err(TransportError::NonLoopbackBind {
                reason: "bind host must not be empty",
            });
        }
        if trimmed.bytes().any(|b| b.is_ascii_control() || b == b' ') {
            return Err(TransportError::NonLoopbackBind {
                reason: "bind host contains invalid whitespace or control characters",
            });
        }

        // Fast-path: strip optional IPv6 brackets and parse literal IP directly.
        let unbracketed = trimmed
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(trimmed);
        if let Ok(ip) = unbracketed.parse::<IpAddr>() {
            if !ip.is_loopback() {
                return Err(TransportError::NonLoopbackBind {
                    reason: "non-loopback or wildcard IP address is prohibited",
                });
            }
            return Ok(Self {
                addr: SocketAddr::new(ip, port),
            });
        }

        // Hostname path: resolve and verify EVERY resolved address is strictly loopback.
        let resolved: Vec<SocketAddr> = (trimmed, port)
            .to_socket_addrs()
            .map_err(|_| TransportError::NonLoopbackBind {
                reason: "bind hostname failed resolution",
            })?
            .collect();

        if resolved.is_empty() {
            return Err(TransportError::NonLoopbackBind {
                reason: "bind hostname resolved to zero addresses",
            });
        }
        if resolved.iter().any(|sa| !sa.ip().is_loopback()) {
            return Err(TransportError::NonLoopbackBind {
                reason: "bind hostname resolved to at least one non-loopback address",
            });
        }

        // Prefer IPv4 loopback when both IPv4 and IPv6 loopback resolve (matches Python default).
        let chosen = resolved
            .iter()
            .copied()
            .find(SocketAddr::is_ipv4)
            .unwrap_or(resolved[0]);
        Ok(Self { addr: chosen })
    }

    /// Construct an OS-assigned ephemeral IPv4 loopback target (`127.0.0.1:0`).
    #[must_use]
    pub const fn ephemeral_ipv4() -> Self {
        Self {
            addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        }
    }

    /// Construct an OS-assigned ephemeral IPv6 loopback target (`[::1]:0`).
    #[must_use]
    pub const fn ephemeral_ipv6() -> Self {
        Self {
            addr: SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0),
        }
    }

    /// Return the validated loopback [`SocketAddr`].
    #[must_use]
    pub const fn socket_addr(&self) -> SocketAddr {
        self.addr
    }
}
