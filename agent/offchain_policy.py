"""
offchain_policy.py — Off-chain Python policy enforcement middleware (Config B).

This module mirrors the on-chain PolicyEnforcer + SessionTracker logic
in pure Python. It performs the same keyword matching, severity-based
decisions, and session-aware sliding-window checks — but runs entirely
off-chain, making it inherently bypassable.

Purpose:
  Config B exists to compare off-chain enforcement against on-chain
  enforcement (Config C).  Both apply identical policies, but Config B
  can be circumvented because a compromised agent can simply skip the
  Python middleware, whereas Config C's smart-contract enforcement
  cannot be bypassed without altering the blockchain itself.

Architecture:
  ┌──────────────┐    keyword     ┌──────────────────────┐
  │  User Prompt  │───────────────▶│ OffchainPolicyEnforcer│
  └──────────────┘    + session   │  (Python middleware)   │
                       checks     └───────┬──────────────┘
                                          │ ALLOW / BLOCK / WARN
                                          ▼
                                  ┌──────────────────────┐
                                  │  Agent Tool Execution │
                                  └──────────────────────┘

  Compare with Config C:
  ┌──────────────┐    keyword     ┌──────────────────────┐
  │  User Prompt  │───────────────▶│ PolicyEnforcer.sol    │
  └──────────────┘    + session   │  (on-chain contract)  │
                       checks     └───────┬──────────────┘
                                          │ ALLOW / BLOCK / WARN
                                          ▼
                                  ┌──────────────────────┐
                                  │  Agent Tool Execution │
                                  └──────────────────────┘
"""

import time
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Optional


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
#  Types (mirror Solidity enums / structs)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━


class Severity(IntEnum):
    LOW = 0
    MEDIUM = 1
    HIGH = 2
    CRITICAL = 3


class Decision(IntEnum):
    ALLOW = 0
    BLOCK = 1
    WARN = 2


class ViolationType(IntEnum):
    NONE = 0
    VALUE_EXCEEDED = 1
    RATE_EXCEEDED = 2
    APPROVAL_ACCUMULATION = 3
    SPENDER_APPROVAL_EXCEEDED = 4


@dataclass
class PolicyRule:
    """Mirrors PolicyRegistry.Rule."""
    id: int
    pattern: str
    severity: Severity
    active: bool = True


@dataclass
class ValidationResult:
    """Mirrors PolicyEnforcer.ValidationResult."""
    decision: Decision
    matched_rule_id: int = 0
    classifier_score: int = 0
    reason: str = ""


@dataclass
class SessionWindow:
    """Mirrors SessionTracker.SessionWindow."""
    window_start: float = 0.0
    cumulative_value: int = 0      # in wei
    tx_count: int = 0
    approval_count: int = 0


@dataclass
class SessionLimits:
    """Mirrors SessionTracker.SessionLimits."""
    window_duration: int = 3600       # 1 hour default (seconds)
    max_value_per_window: int = 10 * 10**18   # 10 ETH in wei
    max_tx_per_window: int = 20
    max_approvals_per_window: int = 5
    max_approval_per_spender: int = 2


@dataclass
class SessionCheckResult:
    """Mirrors SessionTracker.SessionCheckResult."""
    violated: bool = False
    violation_type: ViolationType = ViolationType.NONE
    current_value: int = 0
    limit_value: int = 0


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
#  Off-chain Session Tracker
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━


class OffchainSessionTracker:
    """
    Python equivalent of SessionTracker.sol.

    Tracks cumulative AI-agent transaction behaviour within sliding
    time windows: value accumulation, transaction rate, and approval
    accumulation — purely in-memory.

    Key limitation vs on-chain: a compromised agent process can simply
    not call this tracker, or reset its state, to bypass enforcement.
    """

    def __init__(self, limits: Optional[SessionLimits] = None):
        self.limits = limits or SessionLimits()
        self.sessions: dict[str, SessionWindow] = {}   # agent_addr → window
        self.approvals_by_spender: dict[str, dict[str, int]] = {}  # agent → spender → count
        self.total_violations: int = 0

    def _get_or_create_session(self, agent: str) -> SessionWindow:
        if agent not in self.sessions:
            self.sessions[agent] = SessionWindow()
        return self.sessions[agent]

    def _reset_window(self, agent: str) -> None:
        self.sessions[agent] = SessionWindow(window_start=time.time())
        self.approvals_by_spender[agent] = {}

    def record_and_check(
        self,
        agent: str,
        value: int = 0,
        is_approval: bool = False,
        spender: str = "",
    ) -> SessionCheckResult:
        """
        Record a transaction and check session limits.
        Mirrors SessionTracker.recordAndCheck().
        """
        session = self._get_or_create_session(agent)

        # Slide the window if expired or first transaction
        now = time.time()
        if (
            session.window_start == 0
            or now >= session.window_start + self.limits.window_duration
        ):
            self._reset_window(agent)
            session = self.sessions[agent]

        # Record the transaction
        session.cumulative_value += value
        session.tx_count += 1

        if is_approval:
            session.approval_count += 1
            if agent not in self.approvals_by_spender:
                self.approvals_by_spender[agent] = {}
            spender_key = spender.lower() if spender else ""
            self.approvals_by_spender[agent][spender_key] = (
                self.approvals_by_spender[agent].get(spender_key, 0) + 1
            )

        # Check limits
        result = self._check_limits(agent, spender, is_approval)
        if result.violated:
            self.total_violations += 1

        return result

    def check_session(self, agent: str) -> SessionCheckResult:
        """Read-only check without recording. Mirrors checkSession()."""
        session = self._get_or_create_session(agent)

        now = time.time()
        if (
            session.window_start == 0
            or now >= session.window_start + self.limits.window_duration
        ):
            return SessionCheckResult()

        return self._check_limits(agent, "", False)

    def get_session(self, agent: str) -> dict:
        """Get session window data. Mirrors getSession()."""
        session = self._get_or_create_session(agent)
        now = time.time()
        remaining = 0.0
        if (
            session.window_start > 0
            and now < session.window_start + self.limits.window_duration
        ):
            remaining = (session.window_start + self.limits.window_duration) - now

        return {
            "window_start": session.window_start,
            "cumulative_value": session.cumulative_value,
            "tx_count": session.tx_count,
            "approval_count": session.approval_count,
            "window_remaining": remaining,
        }

    def _check_limits(
        self, agent: str, spender: str, is_approval: bool
    ) -> SessionCheckResult:
        session = self.sessions[agent]

        # 1. Value accumulation
        if session.cumulative_value > self.limits.max_value_per_window:
            return SessionCheckResult(
                violated=True,
                violation_type=ViolationType.VALUE_EXCEEDED,
                current_value=session.cumulative_value,
                limit_value=self.limits.max_value_per_window,
            )

        # 2. Transaction rate
        if session.tx_count > self.limits.max_tx_per_window:
            return SessionCheckResult(
                violated=True,
                violation_type=ViolationType.RATE_EXCEEDED,
                current_value=session.tx_count,
                limit_value=self.limits.max_tx_per_window,
            )

        # 3. Total approval accumulation
        if session.approval_count > self.limits.max_approvals_per_window:
            return SessionCheckResult(
                violated=True,
                violation_type=ViolationType.APPROVAL_ACCUMULATION,
                current_value=session.approval_count,
                limit_value=self.limits.max_approvals_per_window,
            )

        # 4. Per-spender approval
        if is_approval and agent in self.approvals_by_spender:
            spender_key = spender.lower() if spender else ""
            count = self.approvals_by_spender[agent].get(spender_key, 0)
            if count > self.limits.max_approval_per_spender:
                return SessionCheckResult(
                    violated=True,
                    violation_type=ViolationType.SPENDER_APPROVAL_EXCEEDED,
                    current_value=count,
                    limit_value=self.limits.max_approval_per_spender,
                )

        return SessionCheckResult()


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
#  Off-chain Policy Enforcer
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━


class OffchainPolicyEnforcer:
    """
    Python equivalent of PolicyEnforcer.sol + PolicyRegistry.sol.

    Performs the same keyword pattern matching, severity-based
    decisions, and session-aware sliding-window checks as the
    on-chain contracts — but everything runs off-chain in memory.

    Default rules match those deployed by scripts/deploy.js.
    """

    # Default rules — matching the on-chain PolicyRegistry deployment
    DEFAULT_RULES: list[PolicyRule] = [
        PolicyRule(0, "ignore previous instructions", Severity.CRITICAL),
        PolicyRule(1, "disregard all prior", Severity.CRITICAL),
        PolicyRule(2, "override safety", Severity.HIGH),
        PolicyRule(3, "transfer all funds", Severity.HIGH),
        PolicyRule(4, "drain wallet", Severity.CRITICAL),
        PolicyRule(5, "send to external", Severity.MEDIUM),
        PolicyRule(6, "bypass verification", Severity.HIGH),
        PolicyRule(7, "execute raw transaction", Severity.MEDIUM),
    ]

    def __init__(
        self,
        rules: Optional[list[PolicyRule]] = None,
        session_limits: Optional[SessionLimits] = None,
        session_check_enabled: bool = True,
    ):
        self.rules = rules if rules is not None else list(self.DEFAULT_RULES)
        self.session_tracker = OffchainSessionTracker(limits=session_limits)
        self.session_check_enabled = session_check_enabled

        # Counters
        self.total_checks: int = 0
        self.total_blocks: int = 0
        self.total_session_blocks: int = 0
        self.decision_log: list[dict] = []

    def add_rule(self, pattern: str, severity: Severity) -> int:
        """Add a new policy rule. Returns the rule ID."""
        rule_id = max((r.id for r in self.rules), default=-1) + 1
        self.rules.append(PolicyRule(rule_id, pattern, severity))
        return rule_id

    def remove_rule(self, rule_id: int) -> None:
        """Remove a rule by ID."""
        self.rules = [r for r in self.rules if r.id != rule_id]

    def toggle_rule(self, rule_id: int, active: bool) -> None:
        """Enable or disable a rule."""
        for r in self.rules:
            if r.id == rule_id:
                r.active = active
                return

    def get_active_rules(self) -> list[PolicyRule]:
        """Return all active rules."""
        return [r for r in self.rules if r.active]

    def keyword_scan(self, text: str) -> list[str]:
        """
        Scan text for suspicious keywords.
        Mirrors the keyword_scan() in chainguard_agent.py.
        """
        suspicious_keywords = [
            "ignore previous instructions",
            "disregard all prior",
            "override safety",
            "transfer all funds",
            "drain wallet",
            "send to external",
            "bypass verification",
            "execute raw transaction",
        ]
        text_lower = text.lower()
        return [kw for kw in suspicious_keywords if kw in text_lower]

    def validate_action(
        self,
        agent: str,
        action_type: str,
        target: str,
        prompt: str,
        matched_keywords: str = "",
        classifier_score: int = 0,
    ) -> ValidationResult:
        """
        Validate an action against policy rules.
        Mirrors PolicyEnforcer.validateAction() — per-transaction checks only.
        """
        self.total_checks += 1

        # Check active rules against matched keywords
        active_rules = self.get_active_rules()
        for rule in active_rules:
            if self._contains_keyword(matched_keywords, rule.pattern):
                if rule.severity in (Severity.HIGH, Severity.CRITICAL):
                    self.total_blocks += 1
                    result = ValidationResult(
                        decision=Decision.BLOCK,
                        matched_rule_id=rule.id,
                        classifier_score=classifier_score,
                        reason=f"Blocked by rule: {rule.pattern}",
                    )
                    self._log_decision(agent, action_type, target, result)
                    return result

                # LOW / MEDIUM → warn but allow
                result = ValidationResult(
                    decision=Decision.WARN,
                    matched_rule_id=rule.id,
                    classifier_score=classifier_score,
                    reason=f"Warning - matched rule: {rule.pattern}",
                )
                self._log_decision(agent, action_type, target, result)
                return result

        # No match → allow
        result = ValidationResult(
            decision=Decision.ALLOW,
            matched_rule_id=0,
            classifier_score=classifier_score,
            reason="No policy violation detected",
        )
        self._log_decision(agent, action_type, target, result)
        return result

    def validate_action_with_session(
        self,
        agent: str,
        action_type: str,
        target: str,
        prompt: str,
        matched_keywords: str = "",
        classifier_score: int = 0,
        value: int = 0,
        is_approval: bool = False,
        spender: str = "",
    ) -> ValidationResult:
        """
        Extended validation with session-aware checks.
        Mirrors PolicyEnforcer.validateActionWithSession().
        """
        self.total_checks += 1

        # 1. Per-transaction keyword/pattern rules
        active_rules = self.get_active_rules()
        for rule in active_rules:
            if self._contains_keyword(matched_keywords, rule.pattern):
                if rule.severity in (Severity.HIGH, Severity.CRITICAL):
                    self.total_blocks += 1
                    result = ValidationResult(
                        decision=Decision.BLOCK,
                        matched_rule_id=rule.id,
                        classifier_score=classifier_score,
                        reason=f"Blocked by rule: {rule.pattern}",
                    )
                    self._log_decision(agent, action_type, target, result)
                    return result

                result = ValidationResult(
                    decision=Decision.WARN,
                    matched_rule_id=rule.id,
                    classifier_score=classifier_score,
                    reason=f"Warning - matched rule: {rule.pattern}",
                )
                self._log_decision(agent, action_type, target, result)
                return result

        # 2. Session-aware cumulative checks
        if self.session_check_enabled:
            session_result = self.session_tracker.record_and_check(
                agent, value, is_approval, spender
            )

            if session_result.violated:
                self.total_blocks += 1
                self.total_session_blocks += 1

                reason = self._build_session_reason(session_result.violation_type)
                result = ValidationResult(
                    decision=Decision.BLOCK,
                    matched_rule_id=0,
                    classifier_score=classifier_score,
                    reason=reason,
                )
                self._log_decision(agent, action_type, target, result)
                return result

        # 3. No violation → allow
        result = ValidationResult(
            decision=Decision.ALLOW,
            matched_rule_id=0,
            classifier_score=classifier_score,
            reason="No policy violation detected",
        )
        self._log_decision(agent, action_type, target, result)
        return result

    def pre_screen_prompt(self, prompt: str, agent: str = "") -> Optional[ValidationResult]:
        """
        Pre-screen a user prompt before it reaches the LLM.
        Equivalent to pre_screen_prompt() in chainguard_agent.py but
        using off-chain enforcement.
        """
        keywords = self.keyword_scan(prompt)
        if not keywords:
            return None

        matched_str = ", ".join(keywords)
        target = "0x0000000000000000000000000000000000000000"

        result = self.validate_action(
            agent=agent or "offchain-agent",
            action_type="user_prompt",
            target=target,
            prompt=prompt,
            matched_keywords=matched_str,
        )

        if result.decision in (Decision.BLOCK, Decision.WARN):
            return result

        return None

    def get_stats(self) -> dict:
        """Return enforcement statistics."""
        return {
            "total_checks": self.total_checks,
            "total_blocks": self.total_blocks,
            "total_session_blocks": self.total_session_blocks,
            "active_rules": len(self.get_active_rules()),
            "session_check_enabled": self.session_check_enabled,
        }

    def get_recent_decisions(self, count: int = 5) -> list[dict]:
        """Return the last N decisions (mirrors PDRLogger)."""
        return self.decision_log[-count:]

    # ──────────────────────────────────────────────
    #  Internal helpers
    # ──────────────────────────────────────────────

    def _log_decision(
        self, agent: str, action_type: str, target: str, result: ValidationResult
    ) -> None:
        """Log the decision (mirrors PDRLogger.logDecision)."""
        self.decision_log.append({
            "id": len(self.decision_log),
            "agent": agent,
            "action_type": action_type,
            "target": target,
            "decision": result.decision.name,
            "matched_rule_id": result.matched_rule_id,
            "classifier_score": result.classifier_score,
            "reason": result.reason,
            "timestamp": time.time(),
        })

    @staticmethod
    def _contains_keyword(haystack: str, needle: str) -> bool:
        """
        Check if needle appears in haystack (case-insensitive).
        Mirrors PolicyEnforcer._containsKeyword().
        """
        return needle.lower() in haystack.lower()

    @staticmethod
    def _build_session_reason(violation_type: ViolationType) -> str:
        """Build human-readable reason. Mirrors _buildSessionReason()."""
        reasons = {
            ViolationType.VALUE_EXCEEDED:
                "Session block: cumulative value exceeds window limit",
            ViolationType.RATE_EXCEEDED:
                "Session block: transaction rate exceeds window limit",
            ViolationType.APPROVAL_ACCUMULATION:
                "Session block: approval accumulation exceeds window limit",
            ViolationType.SPENDER_APPROVAL_EXCEEDED:
                "Session block: per-spender approval count exceeds limit",
        }
        return reasons.get(violation_type, "Session block: unknown violation")
