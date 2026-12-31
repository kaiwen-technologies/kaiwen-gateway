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
//!
//! ## Session Ownership & Replay Scope (`WP-121`, `WP-129`)
//! [`AgentBridgeSession::new`] requires an immutable owning [`TenantId`] at construction and
//! exposes no ownership mutation API. Every [`AgentBridgeSession::validate_tool_dispatch`] call
//! verifies `proposal.tenant_id == self.owner_tenant_id` **before** acquiring `turn_state` or
//! `audit_log`; cross-tenant proposals fail closed with [`ProviderError::TenantMismatch`] without
//! mutating turn state, replay capacity, or audit entries (preventing cross-tenant `DoS` and audit
//! eviction). As defense-in-depth, replay prevention retains the composite key
//! `(tenant_id, call_id, proposal_id)` scoped to the active `turn_id` so the same `proposal_id`
//! across distinct calls within the owning tenant remains isolated.
//!
//! ## In-Memory Bounded Audit Limitation (`WP-122`)
//! [`BridgeAuditEntry`] records are stored strictly in a bounded in-memory ring buffer
//! ([`MAX_AUDIT_ENTRIES`]); **no durable/persistent audit guarantee** is claimed in `GW6`. When
//! saturated, oldest entries are evicted and [`AgentBridgeSession::audit_evicted_count`] is
//! incremented so callers can detect drops.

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
/// Maximum consumed composite proposal keys retained for the active turn.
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
    /// Agent run terminated with a bounded, secret-free error label.
    ///
    /// Host callers are responsible for supplying static/redacted labels only (never raw
    /// secrets, tokens, or prompts).
    RunError {
        /// Logical turn identifier.
        turn_id: u64,
        /// Safe error label (zero secrets or raw prompts).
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
    /// Construct an egress filter with byte ceiling (clamped to `1..=65536`) and non-empty
    /// literal markers (blank markers are ignored).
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
///
/// `Debug` redacts `tenant_id` to reduce accidental exposure in unredacted logs, while the typed
/// field remains accessible for authorized programmatic inspection.
#[derive(Clone, PartialEq, Eq)]
pub struct BridgeAuditEntry {
    /// Tenant identifier (redacted in `Debug`).
    pub tenant_id: TenantId,
    /// Proposal identifier (replaced with `"<redacted>"` if blocked by egress filter).
    pub proposal_id: String,
    /// Proposed turn identifier.
    pub turn_id: u64,
    /// Outcome label (`"approved"`, `"denied"`, `"replayed"`, `"stale_turn"`, `"egress_blocked"`,
    /// `"quota_exceeded"`).
    pub outcome: &'static str,
    /// Non-secret authorizer identifier if available (omitted if blocked by egress filter).
    pub authorizer_id: Option<String>,
}

impl fmt::Debug for BridgeAuditEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BridgeAuditEntry")
            .field("tenant_id", &"<redacted>")
            .field("proposal_id", &self.proposal_id)
            .field("turn_id", &self.turn_id)
            .field("outcome", &self.outcome)
            .field("authorizer_id", &self.authorizer_id)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct ConsumedProposalKey {
    tenant: TenantId,
    call: CallId,
    proposal: String,
}

struct BridgeTurnState {
    active_turn_id: u64,
    consumed_proposals: BTreeSet<ConsumedProposalKey>,
}

struct AuditLogState {
    entries: VecDeque<BridgeAuditEntry>,
    evicted_count: u64,
}

/// Turn-scoped, **single-tenant-owned** Agent streaming bridge enforcing proposal-vs-authorization
/// separation (`G14`, `WP-120`–`WP-122`, `WP-129`).
///
/// Immutable [`TenantId`] ownership prevents cross-tenant replay interference, consumed-set
/// starvation, turn lockstep, and audit-buffer eviction. Cross-tenant proposals are rejected
/// before locking `turn_state` or `audit_log`.
///
/// Lock order is strictly `turn_state -> audit_log`.
pub struct AgentBridgeSession {
    owner_tenant_id: TenantId,
    turn_state: Mutex<BridgeTurnState>,
    egress_filter: DataEgressFilter,
    audit_log: Mutex<AuditLogState>,
}

impl AgentBridgeSession {
    /// Create a new single-tenant bridge session immutably bound to `owner_tenant_id`.
    #[must_use]
    pub fn new(
        owner_tenant_id: TenantId,
        initial_turn_id: u64,
        egress_filter: DataEgressFilter,
    ) -> Self {
        Self {
            owner_tenant_id,
            turn_state: Mutex::new(BridgeTurnState {
                active_turn_id: initial_turn_id,
                consumed_proposals: BTreeSet::new(),
            }),
            egress_filter,
            audit_log: Mutex::new(AuditLogState {
                entries: VecDeque::new(),
                evicted_count: 0,
            }),
        }
    }

    /// Return the immutable owning [`TenantId`] for this bridge session.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.owner_tenant_id
    }

    /// Return the current active turn ID without mutating state.
    ///
    /// # Errors
    /// Returns [`ProviderError::InternalStatePoisoned`] if lock is poisoned.
    pub fn active_turn_id(&self) -> Result<u64, ProviderError> {
        let guard = self
            .turn_state
            .lock()
            .map_err(|_| ProviderError::InternalStatePoisoned)?;
        Ok(guard.active_turn_id)
    }

    /// Advance the active turn ID and clear consumed proposal keys for the previous turn.
    ///
    /// Fails closed at `u64::MAX` (`WP-120`): returns [`ProviderError::TurnCounterExhausted`]
    /// without altering `active_turn_id`, clearing `consumed_proposals`, or mutating audit state.
    ///
    /// # Errors
    /// Returns [`ProviderError::TurnCounterExhausted`] at `u64::MAX` or
    /// [`ProviderError::InternalStatePoisoned`] if lock is poisoned.
    pub fn advance_turn(&self) -> Result<u64, ProviderError> {
        let mut guard = self
            .turn_state
            .lock()
            .map_err(|_| ProviderError::InternalStatePoisoned)?;
        let Some(next_turn) = guard.active_turn_id.checked_add(1) else {
            return Err(ProviderError::TurnCounterExhausted);
        };
        guard.active_turn_id = next_turn;
        guard.consumed_proposals.clear();
        Ok(next_turn)
    }

    fn safe_audit_proposal_id(&self, proposal_id: &str) -> String {
        if self.egress_filter.check(proposal_id).is_ok() {
            proposal_id.to_owned()
        } else {
            "<redacted>".to_owned()
        }
    }

    fn safe_audit_authorizer_id(&self, authorizer_id: String) -> Option<String> {
        self.egress_filter
            .check(&authorizer_id)
            .is_ok()
            .then_some(authorizer_id)
    }

    /// Validate that `proposal` is authorized by a **separate**, exact-matching `decision`,
    /// belongs to the active turn, has not already been consumed for `(tenant_id, call_id,
    /// proposal_id)` in this turn, and passes [`DataEgressFilter`].
    ///
    /// Holds `turn_state` across validation and audit recording (`turn_state -> audit_log`) so:
    /// - `advance_turn` cannot race past validation, and
    /// - an `audit_log` lock failure prevents marking a proposal consumed (`WP-122`).
    ///
    /// Never executes the tool — returns [`AgUiEventFrame::ToolCallDecision`] for transport only.
    ///
    /// # Errors
    /// Returns [`ProviderError`] on invalid IDs, stale turn, replay, denied/mismatched auth,
    /// egress block, consumed-set saturation, or lock poisoning.
    #[allow(clippy::too_many_lines)]
    pub fn validate_tool_dispatch(
        &self,
        proposal: &ToolProposal,
        decision: Option<&ToolAuthorizationDecision>,
    ) -> Result<AgUiEventFrame, ProviderError> {
        // Enforce immutable single-tenant ownership BEFORE touching turn_state or audit_log
        // so cross-tenant callers cannot consume quota, alter turns, or evict audit records.
        if proposal.tenant_id != self.owner_tenant_id {
            return Err(ProviderError::TenantMismatch);
        }
        if !is_valid_bridge_id(&proposal.proposal_id) || !is_valid_bridge_id(&proposal.tool_name) {
            return Err(ProviderError::InvalidConfig {
                reason: "proposal_id and tool_name must be 1..=128 printable ASCII bytes",
            });
        }

        let safe_prop_id = self.safe_audit_proposal_id(&proposal.proposal_id);

        // Strict lock order: turn_state -> audit_log
        let mut turn_guard = self
            .turn_state
            .lock()
            .map_err(|_| ProviderError::InternalStatePoisoned)?;
        let active_turn = turn_guard.active_turn_id;

        if proposal.turn_id != active_turn {
            self.record_audit(BridgeAuditEntry {
                tenant_id: proposal.tenant_id.clone(),
                proposal_id: safe_prop_id,
                turn_id: proposal.turn_id,
                outcome: "stale_turn",
                authorizer_id: None,
            })?;
            return Err(ProviderError::StaleTurnToolCall {
                proposed_turn: proposal.turn_id,
                active_turn,
            });
        }

        let replay_key = ConsumedProposalKey {
            tenant: proposal.tenant_id.clone(),
            call: proposal.call_id.clone(),
            proposal: proposal.proposal_id.clone(),
        };

        if turn_guard.consumed_proposals.contains(&replay_key) {
            self.record_audit(BridgeAuditEntry {
                tenant_id: proposal.tenant_id.clone(),
                proposal_id: safe_prop_id,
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
                proposal_id: safe_prop_id,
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
                        proposal_id: safe_prop_id,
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
                    proposal_id: safe_prop_id,
                    turn_id: proposal.turn_id,
                    outcome: "denied",
                    authorizer_id: None,
                })?;
                return Err(ProviderError::ToolAuthorizationDenied { reason });
            }
        };

        let egress_res = self
            .egress_filter
            .check(&proposal.proposal_id)
            .and_then(|()| self.egress_filter.check(&proposal.tool_name))
            .and_then(|()| self.egress_filter.check(&authorizer_id))
            .and_then(|()| self.egress_filter.check(&proposal.arguments_json));
        if let Err(err) = egress_res {
            self.record_audit(BridgeAuditEntry {
                tenant_id: proposal.tenant_id.clone(),
                proposal_id: safe_prop_id,
                turn_id: proposal.turn_id,
                outcome: "egress_blocked",
                authorizer_id: self.safe_audit_authorizer_id(authorizer_id),
            })?;
            return Err(err);
        }

        if turn_guard.consumed_proposals.len() >= MAX_CONSUMED_PROPOSALS_PER_TURN {
            self.record_audit(BridgeAuditEntry {
                tenant_id: proposal.tenant_id.clone(),
                proposal_id: safe_prop_id,
                turn_id: proposal.turn_id,
                outcome: "quota_exceeded",
                authorizer_id: self.safe_audit_authorizer_id(authorizer_id),
            })?;
            return Err(ProviderError::QuotaExceeded {
                dimension: "consumed_proposals",
            });
        }

        // Persist in-memory audit record BEFORE marking proposal consumed so an audit lock
        // failure never leaves consumed_proposals mutated without an audit entry (WP-122).
        self.record_audit(BridgeAuditEntry {
            tenant_id: proposal.tenant_id.clone(),
            proposal_id: safe_prop_id,
            turn_id: proposal.turn_id,
            outcome: "approved",
            authorizer_id: self.safe_audit_authorizer_id(authorizer_id),
        })?;
        turn_guard.consumed_proposals.insert(replay_key);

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
        guard.entries.push_back(entry);
        while guard.entries.len() > MAX_AUDIT_ENTRIES {
            guard.entries.pop_front();
            guard.evicted_count = guard.evicted_count.saturating_add(1);
        }
        Ok(())
    }

    /// Snapshot current secret-free in-memory audit records.
    ///
    /// # Errors
    /// Returns [`ProviderError::InternalStatePoisoned`] if lock is poisoned.
    pub fn audit_snapshot(&self) -> Result<Vec<BridgeAuditEntry>, ProviderError> {
        let guard = self
            .audit_log
            .lock()
            .map_err(|_| ProviderError::InternalStatePoisoned)?;
        Ok(guard.entries.iter().cloned().collect())
    }

    /// Number of oldest audit entries evicted due to [`MAX_AUDIT_ENTRIES`] saturation.
    ///
    /// # Errors
    /// Returns [`ProviderError::InternalStatePoisoned`] if lock is poisoned.
    pub fn audit_evicted_count(&self) -> Result<u64, ProviderError> {
        let guard = self
            .audit_log
            .lock()
            .map_err(|_| ProviderError::InternalStatePoisoned)?;
        Ok(guard.evicted_count)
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::thread;

    #[test]
    fn poisoned_audit_lock_does_not_mark_proposal_consumed() {
        let bridge = Arc::new(AgentBridgeSession::new(
            TenantId::new("tenant-a").unwrap(),
            1,
            DataEgressFilter::new(1024, vec![]),
        ));
        let b_poison = Arc::clone(&bridge);
        let res = thread::spawn(move || {
            let _guard = b_poison.audit_log.lock().unwrap();
            panic!("intentional audit lock poison");
        })
        .join();
        assert!(res.is_err());

        let prop = ToolProposal {
            proposal_id: "p-poison".to_owned(),
            tenant_id: TenantId::new("tenant-a").unwrap(),
            call_id: CallId::new("call-1").unwrap(),
            turn_id: 1,
            tool_name: "tool".to_owned(),
            arguments_json: "{}".to_owned(),
        };
        let dec = ToolAuthorizationDecision::Approved {
            proposal_id: prop.proposal_id.clone(),
            tenant_id: prop.tenant_id.clone(),
            call_id: prop.call_id.clone(),
            turn_id: prop.turn_id,
            tool_name: prop.tool_name.clone(),
            arguments_json: prop.arguments_json.clone(),
            authorizer_id: "auth".to_owned(),
        };

        assert_eq!(
            bridge.validate_tool_dispatch(&prop, Some(&dec)),
            Err(ProviderError::InternalStatePoisoned)
        );
        // Proposal MUST NOT have been inserted into consumed_proposals
        let turn_guard = bridge.turn_state.lock().unwrap();
        assert!(turn_guard.consumed_proposals.is_empty());
        drop(turn_guard);
        assert_eq!(
            bridge.audit_snapshot(),
            Err(ProviderError::InternalStatePoisoned)
        );
        assert_eq!(
            bridge.audit_evicted_count(),
            Err(ProviderError::InternalStatePoisoned)
        );
    }

    #[test]
    fn poisoned_turn_lock_fails_closed() {
        let bridge = Arc::new(AgentBridgeSession::new(
            TenantId::new("tenant-a").unwrap(),
            1,
            DataEgressFilter::new(1024, vec![]),
        ));
        let b_poison = Arc::clone(&bridge);
        let res = thread::spawn(move || {
            let _guard = b_poison.turn_state.lock().unwrap();
            panic!("intentional turn lock poison");
        })
        .join();
        assert!(res.is_err());

        assert_eq!(
            bridge.active_turn_id(),
            Err(ProviderError::InternalStatePoisoned)
        );
        assert_eq!(
            bridge.advance_turn(),
            Err(ProviderError::InternalStatePoisoned)
        );
    }
}
