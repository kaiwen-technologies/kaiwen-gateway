//! `G14` Agent Streaming Bridge, AG-UI Event Mapping, Tool-Proposal vs Authorization Separation,
//! Turn-Bound Stale Tool-Call Rejection, Data-Egress Filtering, and MCP/A2A Proxy Policy.
//!
//! ## Architectural Invariant
//! - `Gateway -> Agent` is allowed; `Agent -> Gateway` reverse coupling is forbidden.
//! - Gateway transports **inert** [`ToolProposal`] envelopes only. It never executes tools and
//!   never duplicates the Agent loop or task state.
//! - A [`ToolProposal`] **never** serves as its own authorization; dispatch requires a separate
//!   [`ToolAuthorizationDecision::Approved`] bound to the exact `proposal_id`, `tenant_id`,
//!   `call_id`, `turn_id`, `tool_name`, and `arguments_json` (host-trusted value decision, not a
//!   cryptographically signed capability token).

use std::collections::{BTreeSet, VecDeque};
use std::fmt;
use std::sync::Mutex;

use kaiwen_core::identity::{CallId, PermissionScope, ScopeSet, TenantId};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::ProviderError;
use crate::gateway::validate_https_authority;

/// Maximum outbound payload size permitted by [`DataEgressFilter`] (`64 KiB`).
pub const MAX_EGRESS_PAYLOAD_BYTES: usize = 65_536;
/// Maximum retained audit records per bridge session.
pub const MAX_AUDIT_ENTRIES: usize = 256;
/// Maximum consumed proposal IDs retained for the active turn.
pub const MAX_CONSUMED_PROPOSALS_PER_TURN: usize = 1_024;
/// Maximum length for `proposal_id`, `tool_name`, and `authorizer_id`.
pub const MAX_BRIDGE_ID_LEN: usize = 128;

fn is_valid_bridge_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_BRIDGE_ID_LEN && s.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

/// Inert tool-call proposal transported across the Gateway boundary (`G14`).
///
/// Intentionally has **no** `execute()` method and grants **zero** authorization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolProposal {
    /// Unique proposal identifier.
    pub proposal_id: String,
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Owning call identifier.
    pub call_id: CallId,
    /// Turn in which the proposal was emitted.
    pub turn_id: u64,
    /// Requested tool name.
    pub tool_name: String,
    /// Raw JSON arguments (never logged in audit entries).
    pub arguments_json: String,
}

/// Separate authorization decision produced exclusively by the host/Agent policy engine (`G14`).
///
/// Binds approval to the complete invocation identity so approved decisions cannot be reused
/// across tenants, calls, tools, mutated arguments, or turns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToolAuthorizationDecision {
    /// Host explicitly approved dispatching this exact proposal on this exact turn.
    Approved {
        /// Proposal ID authorized by host.
        proposal_id: String,
        /// Tenant ID authorized by host.
        tenant_id: TenantId,
        /// Call ID authorized by host.
        call_id: CallId,
        /// Turn ID authorized by host.
        turn_id: u64,
        /// Exact tool name authorized by host.
        tool_name: String,
        /// Exact arguments payload authorized by host.
        arguments_json: String,
        /// Non-secret authorizer identifier for audit trail.
        authorizer_id: String,
    },
    /// Host denied the proposal.
    Denied {
        /// Proposal ID denied by host.
        proposal_id: String,
        /// Static denial reason.
        reason: &'static str,
    },
}

/// Minimal AG-UI-compatible streaming event frame (`G14`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AgUiEventFrame {
    /// Agent run started for a turn.
    RunStarted {
        /// Logical turn identifier.
        turn_id: u64,
    },
    /// Incremental assistant text delta.
    TextDelta {
        /// Logical turn identifier.
        turn_id: u64,
        /// Text delta chunk.
        delta: String,
    },
    /// Inert tool call proposal emitted for host authorization.
    ToolCallProposed {
        /// Proposal identifier.
        proposal_id: String,
        /// Logical turn identifier.
        turn_id: u64,
        /// Proposed tool name.
        tool_name: String,
    },
    /// Host authorization verdict recorded (without raw tool arguments).
    ToolCallDecision {
        /// Proposal identifier.
        proposal_id: String,
        /// Whether approved.
        approved: bool,
    },
    /// Agent run completed.
    RunFinished {
        /// Logical turn identifier.
        turn_id: u64,
    },
    /// Agent run terminated with static safe reason.
    RunError {
        /// Logical turn identifier.
        turn_id: u64,
        /// Static safe error label (zero secrets or raw prompts).
        reason: String,
    },
}

/// Bounded data-egress filter preventing oversized or literal secret-bearing payloads (`G22`).
///
/// Redacts configured markers in `Debug` and zeroizes them on drop. Note: this literal
/// case-insensitive substring check is defense-in-depth, not a semantic DLP classifier.
#[derive(Clone)]
pub struct DataEgressFilter {
    max_bytes: usize,
    forbidden_substrings_lower: Vec<Zeroizing<String>>,
}

impl fmt::Debug for DataEgressFilter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DataEgressFilter")
            .field("max_bytes", &self.max_bytes)
            .field("marker_count", &self.forbidden_substrings_lower.len())
            .finish()
    }
}

impl DataEgressFilter {
    /// Construct an egress filter with byte ceiling (`1..=65536`) and non-empty literal markers.
    #[must_use]
    pub fn new(max_bytes: usize, forbidden_substrings: Vec<String>) -> Self {
        let forbidden_substrings_lower = forbidden_substrings
            .into_iter()
            .filter(|m| !m.trim().is_empty())
            .map(|m| Zeroizing::new(m.to_ascii_lowercase()))
            .collect();
        Self {
            max_bytes: max_bytes.clamp(1, MAX_EGRESS_PAYLOAD_BYTES),
            forbidden_substrings_lower,
        }
    }

    /// Validate an outbound UTF-8 payload before crossing the Gateway boundary.
    ///
    /// # Errors
    /// Returns [`ProviderError::EgressBlocked`] if oversized or containing forbidden markers.
    pub fn check(&self, payload: &str) -> Result<(), ProviderError> {
        if payload.len() > self.max_bytes {
            return Err(ProviderError::EgressBlocked {
                reason: "egress payload exceeds maximum allowed size",
            });
        }
        if !self.forbidden_substrings_lower.is_empty() {
            let lower = payload.to_ascii_lowercase();
            for marker in &self.forbidden_substrings_lower {
                if lower.contains(marker.as_str()) {
                    return Err(ProviderError::EgressBlocked {
                        reason: "egress payload matched forbidden secret marker",
                    });
                }
            }
        }
        Ok(())
    }
}

/// Secret-free audit record written on every tool-proposal decision (`G14` / `G17`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BridgeAuditEntry {
    /// Tenant identifier.
    pub tenant_id: TenantId,
    /// Proposal identifier.
    pub proposal_id: String,
    /// Proposed turn identifier.
    pub turn_id: u64,
    /// Outcome label (`"approved"`, `"denied"`, `"replayed"`, `"stale_turn"`, `"egress_blocked"`).
    pub outcome: &'static str,
    /// Non-secret authorizer identifier if available.
    pub authorizer_id: Option<String>,
}

struct BridgeTurnState {
    active_turn_id: u64,
    consumed_proposals: BTreeSet<String>,
}

/// Turn-scoped Agent streaming bridge enforcing proposal-vs-authorization separation (`G14`).
pub struct AgentBridgeSession {
    turn_state: Mutex<BridgeTurnState>,
    egress_filter: DataEgressFilter,
    audit_log: Mutex<VecDeque<BridgeAuditEntry>>,
}

impl AgentBridgeSession {
    /// Create a new bridge session starting at `initial_turn_id`.
    #[must_use]
    pub fn new(initial_turn_id: u64, egress_filter: DataEgressFilter) -> Self {
        Self {
            turn_state: Mutex::new(BridgeTurnState {
                active_turn_id: initial_turn_id,
                consumed_proposals: BTreeSet::new(),
            }),
            egress_filter,
            audit_log: Mutex::new(VecDeque::new()),
        }
    }

    /// Advance the active turn ID and clear consumed proposal IDs for the previous turn.
    ///
    /// # Errors
    /// Returns [`ProviderError::InternalStatePoisoned`] if lock is poisoned.
    pub fn advance_turn(&self) -> Result<u64, ProviderError> {
        let mut guard = self
            .turn_state
            .lock()
            .map_err(|_| ProviderError::InternalStatePoisoned)?;
        guard.active_turn_id = guard.active_turn_id.saturating_add(1);
        guard.consumed_proposals.clear();
        Ok(guard.active_turn_id)
    }

    /// Validate that `proposal` is authorized by a **separate**, exact-matching `decision`,
    /// belongs to the active turn, has not already been consumed in this turn, and passes
    /// [`DataEgressFilter`].
    ///
    /// Holds `turn_state` across validation and audit recording to prevent `advance_turn` races.
    /// Never executes the tool — returns [`AgUiEventFrame::ToolCallDecision`] for transport only.
    ///
    /// # Errors
    /// Returns [`ProviderError`] on invalid IDs, stale turn, replay, denied/mismatched auth,
    /// or egress block.
    #[allow(clippy::too_many_lines)]
    pub fn validate_tool_dispatch(
        &self,
        proposal: &ToolProposal,
        decision: Option<&ToolAuthorizationDecision>,
    ) -> Result<AgUiEventFrame, ProviderError> {
        if !is_valid_bridge_id(&proposal.proposal_id) || !is_valid_bridge_id(&proposal.tool_name) {
            return Err(ProviderError::InvalidConfig {
                reason: "proposal_id and tool_name must be 1..=128 printable ASCII bytes",
            });
        }

        // Strict lock order: turn_state -> audit_log
        let mut turn_guard = self
            .turn_state
            .lock()
            .map_err(|_| ProviderError::InternalStatePoisoned)?;
        let active_turn = turn_guard.active_turn_id;

        if proposal.turn_id != active_turn {
            self.record_audit(BridgeAuditEntry {
                tenant_id: proposal.tenant_id.clone(),
                proposal_id: proposal.proposal_id.clone(),
                turn_id: proposal.turn_id,
                outcome: "stale_turn",
                authorizer_id: None,
            })?;
            return Err(ProviderError::StaleTurnToolCall {
                proposed_turn: proposal.turn_id,
                active_turn,
            });
        }

        if turn_guard
            .consumed_proposals
            .contains(&proposal.proposal_id)
        {
            self.record_audit(BridgeAuditEntry {
                tenant_id: proposal.tenant_id.clone(),
                proposal_id: proposal.proposal_id.clone(),
                turn_id: proposal.turn_id,
                outcome: "replayed",
                authorizer_id: None,
            })?;
            return Err(ProviderError::ToolAuthorizationDenied {
                reason: "proposal_id already consumed in active turn",
            });
        }

        let Some(decision) = decision else {
            self.record_audit(BridgeAuditEntry {
                tenant_id: proposal.tenant_id.clone(),
                proposal_id: proposal.proposal_id.clone(),
                turn_id: proposal.turn_id,
                outcome: "denied",
                authorizer_id: None,
            })?;
            return Err(ProviderError::ToolAuthorizationDenied {
                reason: "proposal alone never authorizes execution",
            });
        };

        let authorizer_id = match decision {
            ToolAuthorizationDecision::Approved {
                proposal_id,
                tenant_id,
                call_id,
                turn_id,
                tool_name,
                arguments_json,
                authorizer_id,
            } => {
                let bound_ok = proposal_id == &proposal.proposal_id
                    && tenant_id == &proposal.tenant_id
                    && call_id == &proposal.call_id
                    && *turn_id == proposal.turn_id
                    && tool_name == &proposal.tool_name
                    && arguments_json == &proposal.arguments_json
                    && is_valid_bridge_id(authorizer_id);
                if !bound_ok {
                    self.record_audit(BridgeAuditEntry {
                        tenant_id: proposal.tenant_id.clone(),
                        proposal_id: proposal.proposal_id.clone(),
                        turn_id: proposal.turn_id,
                        outcome: "denied",
                        authorizer_id: None,
                    })?;
                    return Err(ProviderError::ToolAuthorizationDenied {
                        reason: "authorization decision does not match full proposal identity",
                    });
                }
                authorizer_id.clone()
            }
            ToolAuthorizationDecision::Denied {
                proposal_id: _,
                reason,
            } => {
                self.record_audit(BridgeAuditEntry {
                    tenant_id: proposal.tenant_id.clone(),
                    proposal_id: proposal.proposal_id.clone(),
                    turn_id: proposal.turn_id,
                    outcome: "denied",
                    authorizer_id: None,
                })?;
                return Err(ProviderError::ToolAuthorizationDenied { reason });
            }
        };

        let prop_id_ok = self.egress_filter.check(&proposal.proposal_id).is_ok();
        let auth_id_ok = self.egress_filter.check(&authorizer_id).is_ok();
        let egress_res = self
            .egress_filter
            .check(&proposal.proposal_id)
            .and_then(|()| self.egress_filter.check(&proposal.tool_name))
            .and_then(|()| self.egress_filter.check(&authorizer_id))
            .and_then(|()| self.egress_filter.check(&proposal.arguments_json));
        if let Err(err) = egress_res {
            self.record_audit(BridgeAuditEntry {
                tenant_id: proposal.tenant_id.clone(),
                proposal_id: if prop_id_ok {
                    proposal.proposal_id.clone()
                } else {
                    "<redacted>".to_owned()
                },
                turn_id: proposal.turn_id,
                outcome: "egress_blocked",
                authorizer_id: auth_id_ok.then_some(authorizer_id),
            })?;
            return Err(err);
        }

        if turn_guard.consumed_proposals.len() >= MAX_CONSUMED_PROPOSALS_PER_TURN {
            return Err(ProviderError::QuotaExceeded {
                dimension: "consumed_proposals",
            });
        }
        turn_guard
            .consumed_proposals
            .insert(proposal.proposal_id.clone());

        self.record_audit(BridgeAuditEntry {
            tenant_id: proposal.tenant_id.clone(),
            proposal_id: proposal.proposal_id.clone(),
            turn_id: proposal.turn_id,
            outcome: "approved",
            authorizer_id: Some(authorizer_id),
        })?;
        Ok(AgUiEventFrame::ToolCallDecision {
            proposal_id: proposal.proposal_id.clone(),
            approved: true,
        })
    }

    fn record_audit(&self, entry: BridgeAuditEntry) -> Result<(), ProviderError> {
        let mut guard = self
            .audit_log
            .lock()
            .map_err(|_| ProviderError::InternalStatePoisoned)?;
        guard.push_back(entry);
        while guard.len() > MAX_AUDIT_ENTRIES {
            guard.pop_front();
        }
        Ok(())
    }

    /// Snapshot current secret-free audit records.
    ///
    /// # Errors
    /// Returns [`ProviderError::InternalStatePoisoned`] if lock is poisoned.
    pub fn audit_snapshot(&self) -> Result<Vec<BridgeAuditEntry>, ProviderError> {
        let guard = self
            .audit_log
            .lock()
            .map_err(|_| ProviderError::InternalStatePoisoned)?;
        Ok(guard.iter().cloned().collect())
    }
}

/// Optional MCP / A2A / ACP proxy authorization policy (`G14`).
///
/// Host callers must additionally validate resolved destination IPs against
/// `kaiwen-ingress::webhooks::SsrfEgressPolicy`, pin IPs, verify TLS/SNI, and disable or
/// re-validate redirects before dialing.
#[derive(Debug, Clone)]
pub struct McpA2aProxyPolicy {
    /// Allowed HTTPS hostnames for MCP/A2A targets (lowercase exact match).
    pub allowed_hosts: BTreeSet<String>,
    /// Required permission scope slug to invoke proxied MCP/A2A endpoints.
    pub required_scope: PermissionScope,
}

impl McpA2aProxyPolicy {
    /// Authorize a proxied MCP/A2A request URL against scope, strict HTTPS syntax, and allowlist.
    ///
    /// # Errors
    /// Returns [`ProviderError::ProxyPolicyDenied`] if any policy rule fails.
    pub fn authorize(
        &self,
        target_url: &str,
        caller_scopes: &ScopeSet,
    ) -> Result<(), ProviderError> {
        if !caller_scopes.contains(&self.required_scope) {
            return Err(ProviderError::ProxyPolicyDenied {
                reason: "caller lacks required MCP/A2A scope",
            });
        }
        let host = validate_https_authority(target_url, false, |reason| {
            ProviderError::ProxyPolicyDenied { reason }
        })?
        .to_ascii_lowercase();
        if !self.allowed_hosts.contains(&host) {
            return Err(ProviderError::ProxyPolicyDenied {
                reason: "MCP/A2A target host not in allowlist",
            });
        }
        Ok(())
    }
}
