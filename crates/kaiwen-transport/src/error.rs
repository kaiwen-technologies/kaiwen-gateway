//! Secret-safe typed error taxonomy for `kaiwen-transport` (`GW2.1`).

use std::error::Error;
use std::fmt;

use kaiwen_core::error::CoreError;

/// Unified secret-safe error type for `kaiwen-transport`.
#[derive(Clone, PartialEq, Eq)]
pub enum TransportError {
    /// Requested bind host is empty, unresolvable, or resolves to any non-loopback IP.
    NonLoopbackBind {
        /// Sanitized static reason omitting raw untrusted input.
        reason: &'static str,
    },
    /// Requested TCP port is invalid (`0` is rejected on public CLI bind validation).
    InvalidPort {
        /// Sanitized static reason.
        reason: &'static str,
    },
    /// OS TCP listener bind failed (for example, port already occupied or permission denied).
    BindFailed {
        /// Sanitized static reason.
        reason: &'static str,
    },
    /// Server startup failed before transitioning to serving state.
    StartupFailed {
        /// Sanitized static reason.
        reason: &'static str,
    },
    /// Attempted to start a server whose coordinator or lifecycle state is already terminated.
    AlreadyTerminated,
    /// Server HTTP loop terminated with an unexpected transport I/O error.
    ServeFailed {
        /// Sanitized static reason.
        reason: &'static str,
    },
    /// OS termination signal handler installation failed before server startup.
    SignalInstallFailed {
        /// Sanitized static reason.
        reason: &'static str,
    },
    /// Underlying `kaiwen-core` error.
    Core(CoreError),
}

impl From<CoreError> for TransportError {
    fn from(value: CoreError) -> Self {
        Self::Core(value)
    }
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NonLoopbackBind { reason } => {
                write!(f, "Loopback bind validation rejected: {reason}")
            }
            Self::InvalidPort { reason } => write!(f, "Invalid TCP port: {reason}"),
            Self::BindFailed { reason } => write!(f, "TCP listener bind failed: {reason}"),
            Self::StartupFailed { reason } => write!(f, "Server startup failed: {reason}"),
            Self::AlreadyTerminated => {
                write!(
                    f,
                    "Cannot start server on an already stopped, draining, or terminating instance"
                )
            }
            Self::ServeFailed { reason } => write!(f, "HTTP server runtime error: {reason}"),
            Self::SignalInstallFailed { reason } => {
                write!(f, "OS shutdown signal registration failed: {reason}")
            }
            Self::Core(err) => write!(f, "Core error: {err}"),
        }
    }
}

impl fmt::Debug for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TransportError({self})")
    }
}

impl Error for TransportError {}
