"""Zero-Trust Agent RBAC & Least-Privilege Policy Registry (OWASP LLM06 / LLM08)."""

from __future__ import annotations

import hashlib
import hmac
import time
from collections import deque

from mcpguard.models import AgentIdentity

# Least-privilege agent role registry (simulating PayPal-scale internal agent fleet)
AGENT_ROLES: dict[str, AgentIdentity] = {
    "support_bot": AgentIdentity(
        agent_id="support_bot",
        role="customer_support_tier1",
        allowed_tools=frozenset({"get_balance", "search_transactions", "issue_refund", "read_policy_doc"}),
        max_refund_usd=250.0,
        max_calls_per_min=20,
        can_access_pii=False,
    ),
    "risk_analyst_agent": AgentIdentity(
        agent_id="risk_analyst_agent",
        role="fraud_operations",
        allowed_tools=frozenset({"get_balance", "search_transactions", "fetch_webhook_url", "read_policy_doc"}),
        max_refund_usd=0.0,
        max_calls_per_min=40,
        can_access_pii=False,
    ),
    "refund_supervisor": AgentIdentity(
        agent_id="refund_supervisor",
        role="payments_supervisor",
        allowed_tools=frozenset({"get_balance", "search_transactions", "issue_refund", "read_policy_doc"}),
        max_refund_usd=2500.0,
        max_calls_per_min=15,
        can_access_pii=False,
    ),
    "compliance_auditor": AgentIdentity(
        agent_id="compliance_auditor",
        role="security_compliance",
        allowed_tools=frozenset({"search_transactions", "export_users_csv", "read_policy_doc"}),
        max_refund_usd=0.0,
        max_calls_per_min=10,
        can_access_pii=True,
    ),
}


def compute_agent_signature(agent_id: str, secret: str) -> str:
    return hmac.new(secret.encode("utf-8"), agent_id.encode("utf-8"), hashlib.sha256).hexdigest()


class SlidingWindowAgentLimiter:
    """Per-agent token/tool-call rate limiter preventing runaway agent loops & DoS."""

    def __init__(self) -> None:
        self._hits: dict[str, deque[float]] = {}

    def allow(self, agent_id: str, limit_per_min: int) -> tuple[bool, int]:
        now = time.monotonic()
        window = 60.0
        q = self._hits.setdefault(agent_id, deque())
        while q and now - q[0] > window:
            q.popleft()
        if len(q) >= limit_per_min:
            return False, len(q)
        q.append(now)
        return True, len(q)

    def reset(self) -> None:
        self._hits.clear()
