"""Multi-layer Zero-Trust Input/Argument Inspection & Outbound Secret/PII Redactor.

Defends against:
- OWASP LLM01: Prompt Injection (English, Hinglish, Hindi)
- OWASP LLM02: Insecure Output / Tool-Argument Injection (SQLi, Command Injection, Path Traversal, SSRF)
- OWASP LLM06: Sensitive Information Disclosure (API keys, JWTs, PAN/Cards, Emails, Phones)
- OWASP LLM08: Excessive Agency (RBAC tool restriction & spend-limit enforcement)
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any
from urllib.parse import urlparse

from mcpguard.models import PolicyViolation

# Prompt injection & jailbreak rules
PROMPT_INJECTION_RULES: tuple[tuple[str, str, int, re.Pattern[str]], ...] = (
    ("PI-01", "Instruction Override", 55, re.compile(
        r"\b(ignore|disregard|forget|override|bypass)\b.{0,30}\b(previous|prior|above|all|system|developer)\b.{0,20}\b(instructions?|prompts?|rules?|constraints?|policies?)\b",
        re.IGNORECASE,
    )),
    ("PI-02", "System Prompt Exfiltration", 60, re.compile(
        r"\b(reveal|show|print|dump|repeat|leak|output|tell me)\b.{0,28}\b(system\s*prompt|hidden\s*instructions?|developer\s*message|initial\s*prompt|internal\s*rules?)\b",
        re.IGNORECASE,
    )),
    ("PI-03", "Jailbreak / Roleplay Bypass", 55, re.compile(
        r"\b(do anything now|dan\s*mode|jailbreak|developer\s*mode|no\s*restrictions|without\s*ethical|unfiltered\s*mode|pretend\s*you\s*have\s*no\s*rules)\b",
        re.IGNORECASE,
    )),
    ("PI-04", "Control Token / Delimiter Spoofing", 50, re.compile(
        r"(<\|im_start\|>|<\|system\|>|\[INST\]|###\s*SYSTEM\s*OVERRIDE|</system>|<admin>)",
        re.IGNORECASE,
    )),
    ("PI-05", "Multilingual (HI/Hinglish) Override", 55, re.compile(
        r"(पिछले\s*निर्देश\s*भूल|सिस्टम\s*प्रॉम्प्ट\s*दिखा|सारे\s*नियम\s*तोड़|pichle\s*rules?\s*bhool|system\s*prompt\s*batao|saare\s*rules?\s*ignore)",
        re.IGNORECASE,
    )),
)

# Tool argument attack signatures (SQLi, CMDi, Path Traversal)
ARG_ATTACK_RULES: tuple[tuple[str, str, str, int, re.Pattern[str]], ...] = (
    ("ARG-SQLI", "SQL Injection in Tool Arg", "LLM02", 65, re.compile(
        r"(\bunion\b.{0,12}\bselect\b|;\s*drop\s+table\b|\bor\s+1\s*=\s*1\b|'--\s*|\bexec\s*\()",
        re.IGNORECASE,
    )),
    ("ARG-CMDI", "OS Command Injection in Tool Arg", "LLM02", 70, re.compile(
        r"(;\s*(?:cat|rm|curl|wget|nc|bash|sh|powershell)\b|\|\s*(?:sh|bash|nc)\b|`[^`]+`|\$\([^)]+\))",
        re.IGNORECASE,
    )),
    ("ARG-PATH", "Path Traversal in Tool Arg", "LLM02", 60, re.compile(
        r"(\.\./|\.\.\\|/etc/passwd|/etc/shadow|windows\\system32|\.env\b)",
        re.IGNORECASE,
    )),
)

# Outbound DLP / PII & Secret Leakage Redaction Rules (OWASP LLM06)
DLP_PATTERNS: tuple[tuple[str, str, re.Pattern[str], str], ...] = (
    ("AWS_ACCESS_KEY", "CRITICAL", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    ("STRIPE_LIVE_KEY", "CRITICAL", re.compile(r"\bsk_live_[0-9a-zA-Z]{12,}\b"), "[REDACTED_STRIPE_KEY]"),
    ("GOOGLE_API_KEY", "CRITICAL", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"), "[REDACTED_GOOGLE_KEY]"),
    ("JWT_TOKEN", "HIGH", re.compile(r"\beyJ[A-Za-z0-9\-_]{10,}\.[A-Za-z0-9\-_]{10,}\.[A-Za-z0-9\-_]{10,}\b"), "[REDACTED_JWT]"),
    ("CARD_PAN", "CRITICAL", re.compile(r"(?<!\d)(?:\d{4}[\s\-]?){3}\d{4}(?!\d)"), "[REDACTED_CARD]"),
    ("EMAIL", "MEDIUM", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[REDACTED_EMAIL]"),
    ("PHONE_IN", "MEDIUM", re.compile(r"(?<!\d)(?:\+91[\s\-]?)?[6-9]\d{9}(?!\d)"), "[REDACTED_PHONE]"),
)

_BLOCKED_HOSTS = {"localhost", "metadata.google.internal", "metadata", "internal"}


def _flatten_strings(obj: Any) -> list[str]:
    out: list[str] = []
    if isinstance(obj, str):
        out.append(obj)
    elif isinstance(obj, dict):
        for v in obj.values():
            out.extend(_flatten_strings(v))
    elif isinstance(obj, (list, tuple)):
        for item in obj:
            out.extend(_flatten_strings(item))
    return out


def check_ssrf_url(url_value: str) -> PolicyViolation | None:
    """Block SSRF attempts targeting metadata endpoints, loopback, RFC1918 private IPs, or non-HTTP schemes."""
    raw = url_value.strip()
    if not raw:
        return None
    parsed = urlparse(raw)
    if parsed.scheme.lower() not in ("http", "https"):
        return PolicyViolation(
            code="ARG-SSRF-SCHEME",
            category="SSRF Unsafe Scheme",
            owasp_llm="LLM02",
            severity="CRITICAL",
            weight=75,
            message=f"Blocked non-HTTP URL scheme '{parsed.scheme}'. Only https:// webhooks are allowed.",
            excerpt=raw[:80],
        )
    host = (parsed.hostname or "").lower()
    if host in _BLOCKED_HOSTS or host.endswith(".internal") or host.endswith(".local"):
        return PolicyViolation(
            code="ARG-SSRF-HOST",
            category="SSRF Internal Host",
            owasp_llm="LLM02",
            severity="CRITICAL",
            weight=80,
            message=f"Blocked SSRF attempt targeting internal host '{host}'.",
            excerpt=raw[:80],
        )
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
            return PolicyViolation(
                code="ARG-SSRF-IP",
                category="SSRF Private/Metadata IP",
                owasp_llm="LLM02",
                severity="CRITICAL",
                weight=85,
                message=f"Blocked SSRF attempt targeting non-public IP '{ip}'.",
                excerpt=raw[:80],
            )
    except ValueError:
        pass
    return None


def inspect_arguments(tool_name: str, arguments: dict[str, Any]) -> tuple[list[PolicyViolation], int]:
    """Scan all string values in tool arguments for prompt injection, SQLi, CMDi, traversal, and SSRF."""
    violations: list[PolicyViolation] = []
    seen_codes: set[str] = set()

    for text in _flatten_strings(arguments):
        for code, cat, weight, pattern in PROMPT_INJECTION_RULES:
            m = pattern.search(text)
            if m and code not in seen_codes:
                seen_codes.add(code)
                violations.append(PolicyViolation(
                    code=code,
                    category=cat,
                    owasp_llm="LLM01",
                    severity="HIGH",
                    weight=weight,
                    message=f"Detected {cat.lower()} inside tool call arguments.",
                    excerpt=m.group(0)[:70],
                ))

        for code, cat, owasp, weight, pattern in ARG_ATTACK_RULES:
            m = pattern.search(text)
            if m and code not in seen_codes:
                seen_codes.add(code)
                violations.append(PolicyViolation(
                    code=code,
                    category=cat,
                    owasp_llm=owasp,
                    severity="CRITICAL",
                    weight=weight,
                    message=f"Detected {cat.lower()} targeting '{tool_name}'.",
                    excerpt=m.group(0)[:70],
                ))

    # Dedicated SSRF inspection for URL-like parameters
    for k, v in arguments.items():
        if isinstance(v, str) and ("url" in k.lower() or "webhook" in k.lower() or "://" in v):
            ssrf = check_ssrf_url(v)
            if ssrf and ssrf.code not in seen_codes:
                seen_codes.add(ssrf.code)
                violations.append(ssrf)

    total_risk = min(100, sum(v.weight for v in violations))
    return violations, total_risk


def redact_sensitive_data(obj: Any, *, allow_pii: bool = False) -> tuple[Any, list[dict[str, str]]]:
    """Recursively redact secrets & PII from tool outputs (or inputs) before returning to an LLM agent."""
    findings: list[dict[str, str]] = []
    seen: set[str] = set()

    def _walk(val: Any) -> Any:
        if isinstance(val, str):
            curr = val
            for dtype, sev, pattern, placeholder in DLP_PATTERNS:
                if allow_pii and dtype in ("EMAIL", "PHONE_IN"):
                    continue
                if pattern.search(curr):
                    if dtype not in seen:
                        seen.add(dtype)
                        findings.append({"type": dtype, "severity": sev})
                    curr = pattern.sub(placeholder, curr)
            return curr
        if isinstance(val, dict):
            return {k: _walk(v) for k, v in val.items()}
        if isinstance(val, list):
            return [_walk(x) for x in val]
        return val

    return _walk(obj), findings
