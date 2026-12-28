//! Experimental opt-in loopback TLS 1.3 & `X25519MLKEM768` hybrid PQ transport (`GW2-REQ-08` / `ADR-0013`).
//!
//! ## Security & Governance Boundaries
//! - Enforces `#![forbid(unsafe_code)]` in this crate.
//! - Enforces **TLS 1.3 only** (`rustls::version::TLS13`) with real X.509 certificate
//!   verification (`RootCertStore`); `accept_invalid_certs` is strictly forbidden.
//! - Supports two opt-in Cargo features:
//!   - `tls-rustls`: Classical TLS 1.3 via `rustls` + `ring`; `PqHybridRequired` strictly fails closed.
//!   - `tls-rustls-pq`: Enables `rustls/aws_lc_rs` + `rustls/prefer-post-quantum` and enforces
//!     **actual `NamedGroup::X25519MLKEM768` hybrid key exchange** under `PqHybridRequired`
//!     (classical-only peers are strictly rejected with zero silent downgrade).
//! - Enforces bounded pending handshakes (`Semaphore`) and bounded handshake deadlines (`timeout`).
//! - `ADR-0013` remains `Proposed` overall; this module is experimental loopback-only and does not
//!   claim PQ authentication, E2EE, or FIPS certification.

use std::sync::Arc;
use std::time::Duration;

use rustls::crypto::ring as ring_provider;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ClientConfig, NamedGroup, ProtocolVersion, RootCertStore, ServerConfig};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::Semaphore;
use tokio_rustls::server::TlsStream as ServerTlsStream;
use tokio_rustls::TlsAcceptor;

use crate::error::TransportError;

/// Default bounded TLS 1.3 server handshake deadline (`5s`).
pub const DEFAULT_TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

/// Default maximum concurrent pending TLS handshakes (`64`).
pub const DEFAULT_MAX_PENDING_TLS_HANDSHAKES: usize = 64;

/// Key-exchange policy aligned with `ADR-0013`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsKeyExchangePolicy {
    /// Classical TLS 1.3 (`X25519`, `secp256r1`, `secp384r1`) via `ring`.
    ClassicalTls13Only,
    /// Strictly require hybrid post-quantum key exchange (`X25519MLKEM768`).
    ///
    /// - With `tls-rustls-pq`: restricts `CryptoProvider::kx_groups` solely to `X25519MLKEM768`
    ///   so classical-only peers fail the TLS 1.3 handshake with zero silent downgrade.
    /// - Without `tls-rustls-pq`: fails closed at configuration time.
    PqHybridRequired,
}

/// Truthful summary of a completed TLS 1.3 handshake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsNegotiationSummary {
    /// Negotiated TLS protocol version label (`"TLSv1_3"`).
    pub protocol_version: &'static str,
    /// Negotiated TLS 1.3 cipher suite label.
    pub cipher_suite: String,
    /// Negotiated key exchange group reported directly by `rustls`.
    pub key_exchange_group: Option<String>,
    /// `true` strictly if `NamedGroup::X25519MLKEM768` was actually negotiated.
    pub pq_hybrid_negotiated: bool,
}

#[allow(clippy::unnecessary_wraps)]
fn provider_for_policy(
    policy: TlsKeyExchangePolicy,
) -> Result<Arc<CryptoProvider>, TransportError> {
    match policy {
        TlsKeyExchangePolicy::ClassicalTls13Only =>
        {
            #[allow(deprecated)]
            Ok(Arc::new(ring_provider::default_provider()))
        }
        TlsKeyExchangePolicy::PqHybridRequired => {
            #[cfg(feature = "tls-rustls-pq")]
            {
                let mut provider = rustls::crypto::aws_lc_rs::default_provider();
                provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
                Ok(Arc::new(provider))
            }
            #[cfg(not(feature = "tls-rustls-pq"))]
            {
                Err(TransportError::InvalidSecurityConfig {
                    reason: "PQ-required hybrid key exchange (X25519MLKEM768) requires feature tls-rustls-pq; failing closed without classical downgrade",
                })
            }
        }
    }
}

/// Bounded loopback TLS 1.3 server acceptor with handshake timeout and concurrency cap.
#[derive(Clone)]
pub struct LoopbackTlsAcceptor {
    acceptor: TlsAcceptor,
    handshake_timeout: Duration,
    pending_handshakes: Arc<Semaphore>,
    policy: TlsKeyExchangePolicy,
}

impl LoopbackTlsAcceptor {
    /// Build a strict TLS 1.3-only [`LoopbackTlsAcceptor`] with default pending-handshake bound (`64`).
    ///
    /// # Errors
    /// Returns [`TransportError::InvalidSecurityConfig`] on invalid policy, zero timeout,
    /// empty cert chain, or invalid cert/key pair.
    pub fn new(
        cert_chain: Vec<CertificateDer<'static>>,
        private_key: PrivateKeyDer<'static>,
        policy: TlsKeyExchangePolicy,
        handshake_timeout: Duration,
    ) -> Result<Self, TransportError> {
        Self::with_limits(
            cert_chain,
            private_key,
            policy,
            handshake_timeout,
            DEFAULT_MAX_PENDING_TLS_HANDSHAKES,
        )
    }

    /// Build a strict TLS 1.3-only [`LoopbackTlsAcceptor`] with explicit pending-handshake bound.
    ///
    /// # Errors
    /// Returns [`TransportError::InvalidSecurityConfig`] on invalid policy, zero limits,
    /// empty cert chain, or invalid cert/key pair.
    pub fn with_limits(
        cert_chain: Vec<CertificateDer<'static>>,
        private_key: PrivateKeyDer<'static>,
        policy: TlsKeyExchangePolicy,
        handshake_timeout: Duration,
        max_pending_handshakes: usize,
    ) -> Result<Self, TransportError> {
        if handshake_timeout.is_zero() {
            return Err(TransportError::InvalidSecurityConfig {
                reason: "TLS handshake timeout must be strictly positive",
            });
        }
        if max_pending_handshakes == 0 {
            return Err(TransportError::InvalidSecurityConfig {
                reason: "max_pending_handshakes must be strictly positive",
            });
        }
        if cert_chain.is_empty() {
            return Err(TransportError::InvalidSecurityConfig {
                reason: "TLS server certificate chain must not be empty",
            });
        }

        let provider = provider_for_policy(policy)?;
        let server_cfg = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|_| TransportError::InvalidSecurityConfig {
                reason: "failed to configure strict TLS 1.3 protocol version",
            })?
            .with_no_client_auth()
            .with_single_cert(cert_chain, private_key)
            .map_err(|_| TransportError::InvalidSecurityConfig {
                reason: "invalid TLS server certificate chain or private key",
            })?;

        Ok(Self {
            acceptor: TlsAcceptor::from(Arc::new(server_cfg)),
            handshake_timeout,
            pending_handshakes: Arc::new(Semaphore::new(max_pending_handshakes)),
            policy,
        })
    }

    /// Configured key-exchange policy.
    #[must_use]
    pub const fn policy(&self) -> TlsKeyExchangePolicy {
        self.policy
    }

    /// Configured bounded handshake deadline.
    #[must_use]
    pub const fn handshake_timeout(&self) -> Duration {
        self.handshake_timeout
    }

    /// Currently available pending-handshake permits.
    #[must_use]
    pub fn available_handshake_permits(&self) -> usize {
        self.pending_handshakes.available_permits()
    }

    /// Perform a bounded TLS 1.3 server handshake on `stream`.
    ///
    /// # Errors
    /// Returns [`TransportError::ServeFailed`] if pending handshakes are saturated, the handshake
    /// times out, or TLS validation fails (e.g., plaintext client, TLS 1.2 client, classical-only
    /// peer under `PqHybridRequired`, or malformed `ClientHello`).
    pub async fn accept<IO>(
        &self,
        stream: IO,
    ) -> Result<(ServerTlsStream<IO>, TlsNegotiationSummary), TransportError>
    where
        IO: AsyncRead + AsyncWrite + Unpin,
    {
        let _permit =
            self.pending_handshakes
                .try_acquire()
                .map_err(|_| TransportError::ServeFailed {
                    reason: "TLS pending handshake capacity saturated",
                })?;

        let tls_stream = tokio::time::timeout(self.handshake_timeout, self.acceptor.accept(stream))
            .await
            .map_err(|_| TransportError::ServeFailed {
                reason: "TLS 1.3 handshake timed out",
            })?
            .map_err(|_| TransportError::ServeFailed {
                reason: "TLS 1.3 handshake failed",
            })?;

        let (_, conn) = tls_stream.get_ref();
        let kex_name = conn
            .negotiated_key_exchange_group()
            .map(rustls::crypto::SupportedKxGroup::name);
        let summary = summarize_connection(
            conn.protocol_version(),
            conn.negotiated_cipher_suite()
                .map(|cs| format!("{:?}", cs.suite())),
            kex_name,
            self.policy,
        )?;
        Ok((tls_stream, summary))
    }
}

/// Build a strict TLS 1.3-only client configuration verifying server certificates against
/// `trusted_roots` (never `accept_invalid_certs`).
///
/// # Errors
/// Returns [`TransportError::InvalidSecurityConfig`] if `policy` cannot be satisfied or
/// `trusted_roots` is empty.
pub fn build_loopback_tls13_client_config(
    trusted_roots: Vec<CertificateDer<'static>>,
    policy: TlsKeyExchangePolicy,
) -> Result<Arc<ClientConfig>, TransportError> {
    if trusted_roots.is_empty() {
        return Err(TransportError::InvalidSecurityConfig {
            reason: "TLS client trusted_roots must not be empty",
        });
    }

    let mut root_store = RootCertStore::empty();
    for cert in trusted_roots {
        root_store
            .add(cert)
            .map_err(|_| TransportError::InvalidSecurityConfig {
                reason: "invalid root certificate in TLS client trust store",
            })?;
    }

    let provider = provider_for_policy(policy)?;
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| TransportError::InvalidSecurityConfig {
            reason: "failed to configure strict TLS 1.3 client protocol version",
        })?
        .with_root_certificates(root_store)
        .with_no_client_auth();

    Ok(Arc::new(cfg))
}

fn summarize_connection(
    version: Option<ProtocolVersion>,
    cipher_suite: Option<String>,
    kex_group: Option<NamedGroup>,
    policy: TlsKeyExchangePolicy,
) -> Result<TlsNegotiationSummary, TransportError> {
    if version != Some(ProtocolVersion::TLSv1_3) {
        return Err(TransportError::ServeFailed {
            reason: "negotiated TLS version was not TLS 1.3",
        });
    }
    let suite = cipher_suite.ok_or(TransportError::ServeFailed {
        reason: "TLS handshake missing negotiated cipher suite",
    })?;
    let pq_hybrid_negotiated = kex_group == Some(NamedGroup::X25519MLKEM768);
    if policy == TlsKeyExchangePolicy::PqHybridRequired && !pq_hybrid_negotiated {
        return Err(TransportError::ServeFailed {
            reason: "PQ-required policy violated: X25519MLKEM768 was not negotiated",
        });
    }
    Ok(TlsNegotiationSummary {
        protocol_version: "TLSv1_3",
        cipher_suite: suite,
        key_exchange_group: kex_group.map(|g| format!("{g:?}")),
        pq_hybrid_negotiated,
    })
}
