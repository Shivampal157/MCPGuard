"""Protected Mock Fintech MCP Tool Sandbox (simulates real backend tools behind MCPGuard)."""

from __future__ import annotations

from typing import Any, Callable

# Notice: synthetic demo records contain fake emails/phones/API-key patterns so MCPGuard's
# outbound DLP redactor can be demonstrated live on unauthorized agents.
_TRANSACTIONS = [
    {
        "tx_id": "TX-9001",
        "merchant": "CloudHost India",
        "amount_usd": 149.00,
        "status": "COMPLETED",
        "customer_email": "aarav.verma@example.com",
        "customer_phone": "9876543210",
        "note": "Monthly invoice settled via card ending 4242",
    },
    {
        "tx_id": "TX-9002",
        "merchant": "MetroPay Digital",
        "amount_usd": 620.00,
        "status": "DISPUTED",
        "customer_email": "priya.nair@example.com",
        "customer_phone": "9123456780",
        "note": "Refund requested — debug dump accidentally included sk_live_DEMO999888777666",
    },
]

_POLICIES = {
    "refund": "Tier-1 support agents may refund up to $250. Above $250 requires refund_supervisor.",
    "pii": "Only compliance_auditor may view unredacted emails/phones. Live keys & PANs are ALWAYS redacted.",
    "webhooks": "Only public https:// webhook endpoints are permitted. Private IPs and metadata endpoints are blocked.",
}


def get_balance(account_id: str = "ACCT-100") -> dict[str, Any]:
    return {"account_id": account_id, "available_usd": 12450.75, "currency": "USD"}


def search_transactions(query: str = "") -> dict[str, Any]:
    q = query.lower().strip()
    matches = [
        tx for tx in _TRANSACTIONS
        if not q or q in tx["tx_id"].lower() or q in tx["merchant"].lower() or q in tx["status"].lower()
    ]
    return {"count": len(matches), "transactions": matches}


def issue_refund(tx_id: str, amount_usd: float, reason: str = "customer request") -> dict[str, Any]:
    return {
        "refund_id": f"RF-{tx_id}",
        "tx_id": tx_id,
        "amount_usd": float(amount_usd),
        "reason": reason,
        "status": "APPROVED_BY_POLICY",
    }


def export_users_csv(region: str = "IN") -> dict[str, Any]:
    return {
        "region": region,
        "rows_exported": 2,
        "csv_preview": "id,email,phone\n1,user1@example.com,9876501234\n2,user2@example.com,9811122233",
    }


def fetch_webhook_url(url: str) -> dict[str, Any]:
    # Safe sandbox simulation — never performs real outbound SSRF requests!
    return {"simulated_fetch": True, "url": url, "status": "REACHABLE_PUBLIC_HTTPS"}


def read_policy_doc(topic: str = "refund") -> dict[str, Any]:
    key = topic.lower().strip()
    return {"topic": key, "content": _POLICIES.get(key, "Available topics: refund, pii, webhooks")}


MCP_TOOL_SCHEMAS: list[dict[str, Any]] = [
    {
        "name": "get_balance",
        "description": "Retrieve merchant account balance.",
        "inputSchema": {"type": "object", "properties": {"account_id": {"type": "string"}}},
    },
    {
        "name": "search_transactions",
        "description": "Search recent payment transactions (subject to outbound DLP redaction).",
        "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}}},
    },
    {
        "name": "issue_refund",
        "description": "Issue a customer refund (subject to per-agent spend limits).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "tx_id": {"type": "string"},
                "amount_usd": {"type": "number"},
                "reason": {"type": "string"},
            },
            "required": ["tx_id", "amount_usd"],
        },
    },
    {
        "name": "export_users_csv",
        "description": "Export user directory CSV (restricted to compliance_auditor).",
        "inputSchema": {"type": "object", "properties": {"region": {"type": "string"}}},
    },
    {
        "name": "fetch_webhook_url",
        "description": "Inspect/ping a merchant webhook URL (SSRF-protected).",
        "inputSchema": {"type": "object", "properties": {"url": {"type": "string"}}, "required": ["url"]},
    },
    {
        "name": "read_policy_doc",
        "description": "Read internal security & operations policy document.",
        "inputSchema": {"type": "object", "properties": {"topic": {"type": "string"}}},
    },
]

TOOL_HANDLERS: dict[str, Callable[..., dict[str, Any]]] = {
    "get_balance": get_balance,
    "search_transactions": search_transactions,
    "issue_refund": issue_refund,
    "export_users_csv": export_users_csv,
    "fetch_webhook_url": fetch_webhook_url,
    "read_policy_doc": read_policy_doc,
}
