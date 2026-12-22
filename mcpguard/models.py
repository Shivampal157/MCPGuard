"""Core data models for MCPGuard Zero-Trust decisions, policies, and signed receipts."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass
class AgentIdentity:
    agent_id: str
    role: str
    allowed_tools: frozenset[str]
    max_refund_usd: float = 0.0
    max_calls_per_min: int = 30
    can_access_pii: bool = False


@dataclass
class PolicyViolation:
    code: str
    category: str
    owasp_llm: str
    severity: str
    weight: int
    message: str
    excerpt: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class DecisionResult:
    request_id: str
    agent_id: str
    agent_role: str
    tool_name: str
    action: str  # ALLOW | REDACT_AND_ALLOW | BLOCK
    allowed: bool
    risk_score: int
    violations: list[PolicyViolation] = field(default_factory=list)
    redactions: list[dict[str, str]] = field(default_factory=list)
    sanitized_args: dict[str, Any] = field(default_factory=dict)
    tool_output: Any = None
    latency_ms: float = 0.0
    receipt: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "request_id": self.request_id,
            "agent_id": self.agent_id,
            "agent_role": self.agent_role,
            "tool_name": self.tool_name,
            "action": self.action,
            "allowed": self.allowed,
            "risk_score": self.risk_score,
            "violations": [v.to_dict() for v in self.violations],
            "redactions": self.redactions,
            "sanitized_args": self.sanitized_args,
            "tool_output": self.tool_output,
            "latency_ms": round(self.latency_ms, 3),
            "receipt": self.receipt,
        }
