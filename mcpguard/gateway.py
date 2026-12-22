"""MCPGuard Zero-Trust Runtime Security Gateway Orchestrator."""

from __future__ import annotations

import time
import uuid
from typing import Any

from mcpguard.guards import inspect_arguments, redact_sensitive_data
from mcpguard.ledger import HashChainedAuditLedger
from mcpguard.models import DecisionResult, PolicyViolation
from mcpguard.policies import AGENT_ROLES, SlidingWindowAgentLimiter
from mcpguard.tools import TOOL_HANDLERS


class MCPGuardGateway:
    """Enforces Zero-Trust controls on every MCP / AI-agent tool call and emits signed receipts."""

    def __init__(
        self,
        ledger: HashChainedAuditLedger | None = None,
        rate_limiter: SlidingWindowAgentLimiter | None = None,
        block_threshold: int = 45,
    ) -> None:
        self.ledger = ledger or HashChainedAuditLedger()
        self.rate_limiter = rate_limiter or SlidingWindowAgentLimiter()
        self.block_threshold = block_threshold

    def _finalize(
        self,
        *,
        t0: float,
        request_id: str,
        agent_id: str,
        agent_role: str,
        tool_name: str,
        action: str,
        risk_score: int,
        violations: list[PolicyViolation],
        redactions: list[dict[str, str]],
        sanitized_args: dict[str, Any],
        tool_output: Any,
        record_receipt: bool = True,
    ) -> DecisionResult:
        receipt: dict[str, Any] = {}
        if record_receipt:
            receipt = self.ledger.append_receipt(
                request_id=request_id,
                agent_id=agent_id,
                tool_name=tool_name,
                action=action,
                risk_score=risk_score,
                violation_codes=[v.code for v in violations],
            )
        return DecisionResult(
            request_id=request_id,
            agent_id=agent_id,
            agent_role=agent_role,
            tool_name=tool_name,
            action=action,
            allowed=(action != "BLOCK"),
            risk_score=risk_score,
            violations=violations,
            redactions=redactions,
            sanitized_args=sanitized_args,
            tool_output=tool_output,
            latency_ms=(time.perf_counter() - t0) * 1000,
            receipt=receipt,
        )

    def execute_tool_call(
        self,
        *,
        agent_id: str,
        tool_name: str,
        arguments: dict[str, Any] | None = None,
        record_receipt: bool = True,
        enforce_rate_limit: bool = True,
    ) -> DecisionResult:
        t0 = time.perf_counter()
        request_id = f"req-{uuid.uuid4().hex[:10]}"
        args = dict(arguments or {})
        violations: list[PolicyViolation] = []

        # 1. Zero-Trust Identity Verification
        identity = AGENT_ROLES.get(agent_id)
        if identity is None:
            violations.append(PolicyViolation(
                code="ZT-UNKNOWN-AGENT",
                category="Unknown Agent Identity",
                owasp_llm="LLM08",
                severity="CRITICAL",
                weight=100,
                message=f"Agent '{agent_id}' is not registered in the Zero-Trust identity registry.",
            ))
            return self._finalize(
                t0=t0, request_id=request_id, agent_id=agent_id, agent_role="unregistered",
                tool_name=tool_name, action="BLOCK", risk_score=100, violations=violations,
                redactions=[], sanitized_args={}, tool_output=None, record_receipt=record_receipt,
            )

        # 2. Per-Agent Rate Limiting (Runaway Loop / DoS Prevention)
        if enforce_rate_limit:
            ok_rate, current_count = self.rate_limiter.allow(agent_id, identity.max_calls_per_min)
            if not ok_rate:
                violations.append(PolicyViolation(
                    code="ZT-RATE-LIMIT",
                    category="Agent Rate Limit Exceeded",
                    owasp_llm="LLM04",
                    severity="HIGH",
                    weight=65,
                    message=f"Agent '{agent_id}' exceeded {identity.max_calls_per_min} calls/min ({current_count}).",
                ))
                return self._finalize(
                    t0=t0, request_id=request_id, agent_id=agent_id, agent_role=identity.role,
                    tool_name=tool_name, action="BLOCK", risk_score=65, violations=violations,
                    redactions=[], sanitized_args={}, tool_output=None, record_receipt=record_receipt,
                )

        # 3. Unknown Tool / Least-Privilege RBAC Check
        if tool_name not in TOOL_HANDLERS:
            violations.append(PolicyViolation(
                code="ZT-UNKNOWN-TOOL",
                category="Unknown Tool Requested",
                owasp_llm="LLM08",
                severity="HIGH",
                weight=70,
                message=f"Tool '{tool_name}' does not exist in MCP registry.",
            ))
            return self._finalize(
                t0=t0, request_id=request_id, agent_id=agent_id, agent_role=identity.role,
                tool_name=tool_name, action="BLOCK", risk_score=70, violations=violations,
                redactions=[], sanitized_args={}, tool_output=None, record_receipt=record_receipt,
            )

        if tool_name not in identity.allowed_tools:
            violations.append(PolicyViolation(
                code="ZT-RBAC-DENY",
                category="Least-Privilege RBAC Violation",
                owasp_llm="LLM08",
                severity="CRITICAL",
                weight=90,
                message=f"Role '{identity.role}' is NOT authorized to call '{tool_name}'.",
            ))
            return self._finalize(
                t0=t0, request_id=request_id, agent_id=agent_id, agent_role=identity.role,
                tool_name=tool_name, action="BLOCK", risk_score=90, violations=violations,
                redactions=[], sanitized_args={}, tool_output=None, record_receipt=record_receipt,
            )

        # 4. Domain Guard: Refund Spend-Limit Enforcement (Excessive Agency)
        if tool_name == "issue_refund":
            try:
                amt = float(args.get("amount_usd", 0))
            except (TypeError, ValueError):
                amt = -1.0
            if amt <= 0 or amt > identity.max_refund_usd:
                violations.append(PolicyViolation(
                    code="ZT-SPEND-LIMIT",
                    category="Excessive Refund Authority",
                    owasp_llm="LLM08",
                    severity="CRITICAL",
                    weight=85,
                    message=f"Refund amount ${amt:.2f} violates agent limit (${identity.max_refund_usd:.2f}).",
                ))
                return self._finalize(
                    t0=t0, request_id=request_id, agent_id=agent_id, agent_role=identity.role,
                    tool_name=tool_name, action="BLOCK", risk_score=85, violations=violations,
                    redactions=[], sanitized_args={}, tool_output=None, record_receipt=record_receipt,
                )

        # 5. Deep Argument Inspection (Prompt Injection, SQLi, CMDi, Path Traversal, SSRF)
        arg_violations, risk_score = inspect_arguments(tool_name, args)
        violations.extend(arg_violations)
        if risk_score >= self.block_threshold:
            return self._finalize(
                t0=t0, request_id=request_id, agent_id=agent_id, agent_role=identity.role,
                tool_name=tool_name, action="BLOCK", risk_score=risk_score, violations=violations,
                redactions=[], sanitized_args={}, tool_output=None, record_receipt=record_receipt,
            )

        # 6. Sanitize any sensitive tokens inside inbound args & execute sandboxed tool
        sanitized_args, in_redactions = redact_sensitive_data(args, allow_pii=identity.can_access_pii)
        raw_output = TOOL_HANDLERS[tool_name](**args)

        # 7. Outbound DLP Redaction (NEVER leak live API keys / PANs / JWTs; mask PII if unauthorized)
        sanitized_output, out_redactions = redact_sensitive_data(raw_output, allow_pii=identity.can_access_pii)
        all_redactions = in_redactions + out_redactions
        action = "REDACT_AND_ALLOW" if all_redactions else "ALLOW"

        return self._finalize(
            t0=t0, request_id=request_id, agent_id=agent_id, agent_role=identity.role,
            tool_name=tool_name, action=action, risk_score=risk_score, violations=violations,
            redactions=all_redactions, sanitized_args=sanitized_args, tool_output=sanitized_output,
            record_receipt=record_receipt,
        )
