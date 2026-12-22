# MCPGuard — Zero-Trust AI-Agent & MCP Runtime Security Gateway

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.12+-3776AB?logo=python&logoColor=white" alt="Python" />
  <img src="https://img.shields.io/badge/FastAPI-Hardened-009688?logo=fastapi&logoColor=white" alt="FastAPI" />
  <img src="https://img.shields.io/badge/MCP-JSON--RPC_2.0-0ea5e9" alt="MCP" />
  <img src="https://img.shields.io/badge/OWASP_LLM_Top_10-Defended-ef4444" alt="OWASP LLM Top 10" />
  <img src="https://img.shields.io/badge/Audit_Ledger-SHA256_%2B_HMAC-10b981" alt="Hash-Chained Audit Ledger" />
</p>

**MCPGuard** is a Zero-Trust runtime firewall that sits between **AI Agents / LLMs** and **backend fintech tools (MCP JSON-RPC 2.0)** — stopping prompt injection, unauthorized tool execution, excessive refund authority, SSRF/SQLi/CMDi tool-argument attacks, and secret/PII exfiltration, while recording every allow/redact/block decision in a **tamper-evident, HMAC-SHA256 signed, hash-chained audit ledger**.

> Built as a standalone security engineering project addressing **real 2026 AppSec & AI Security challenges** (moving beyond basic tutorial projects like password checkers or Caesar ciphers).

---

## Why This Problem Matters

Modern fintech and enterprise apps expose internal APIs to AI agents via **Model Context Protocol (MCP)** and function calling. Without a runtime security boundary:
- A prompt injection can trick a Tier-1 support agent into issuing an unauthorized `$900` refund or exporting user CSVs (**OWASP LLM01 / LLM08**).
- A compromised agent argument can trigger **SSRF** against `http://169.254.169.254/latest/meta-data/`, **SQLi**, **OS Command Injection**, or **Path Traversal** (**OWASP LLM02**).
- Raw tool responses can accidentally leak live API keys (`sk_live_...`), JWTs, credit cards, emails, or phone numbers back to an LLM context (**OWASP LLM06**).
- Mutable logs allow post-incident attackers to erase evidence of blocked/malicious calls (**Repudiation**).

---

## Architecture

```mermaid
flowchart LR
    A["AI Agent / LLM Client\n(support_bot / risk_analyst / etc.)"] -->|"MCP JSON-RPC 2.0\nPOST /mcp"| B["MCPGuard Gateway\n(Hardened FastAPI)"]
    B --> C["1. Identity & Sliding-Window\nRate Limiter"]
    C --> D["2. Least-Privilege RBAC\n& Spend-Limit Policy"]
    D --> E["3. Deep Argument Inspector\nPrompt Inj / SQLi / CMDi / SSRF"]
    E -->|"ALLOWED"| F["Sandboxed Fintech Tools\n(balance, tx, refund, webhook)"]
    F --> G["4. Outbound DLP Redactor\n(API Keys, JWT, PAN, Email, Phone)"]
    E -->|"BLOCKED (403)"| H["HMAC-SHA256 Signed\nHash-Chained Audit Ledger (SQLite)"]
    G --> H
    H --> I["Tamper Verifier\nGET /api/ledger/verify"]
```

---

## Key Security Controls Implemented

| Control | Module | OWASP / STRIDE Mapping |
| --- | --- | --- |
| **Zero-Trust Identity & Per-Agent Rate Limiter** | `mcpguard/policies.py` | LLM04 DoS · Spoofing / Availability |
| **Least-Privilege RBAC & Refund Spend Caps** | `mcpguard/gateway.py` | LLM08 Excessive Agency · Elevation of Privilege |
| **Multilingual Prompt-Injection Defense (EN/HI/Hinglish)** | `mcpguard/guards.py` | LLM01 Prompt Injection · Tampering |
| **Tool-Argument Guards (SQLi, CMDi, Path Traversal, SSRF)** | `mcpguard/guards.py` | LLM02 / A03 / A10 SSRF · Tampering |
| **Outbound DLP Secret & PII Redactor** | `mcpguard/guards.py` | LLM06 Sensitive Info Disclosure · Confidentiality |
| **SHA-256 Hash-Chained + HMAC-SHA256 Audit Ledger** | `mcpguard/ledger.py` | Repudiation · Tamper-Evident Integrity |
| **Hardened FastAPI Headers (CSP, `DENY`, `nosniff`, strict CORS)** | `mcpguard/api.py` | A05 Security Misconfiguration |

---

## Threat Model (STRIDE Summary & Explicit Limitations)

- **Protects against:** Unregistered agent spoofing, unauthorized cross-role tool access, excessive refund authority, runaway agent loops, direct/multilingual prompt injection in tool args, SQLi/CMDi/traversal strings, SSRF to loopback/private/metadata endpoints, accidental secret/PII leakage in tool responses, and silent modification of SQLite audit rows.
- **Explicit limitations (honest engineering scope):**
  - Rule-based prompt-injection detection can be evaded by novel obfuscated semantics — production deployments should pair it with an isolated classifier/LLM judge.
  - Mock tool handlers simulate fintech operations safely; production integration should enforce network-level egress firewalls & mTLS alongside MCPGuard.
  - Set `MCPGUARD_SIGNING_KEY` from a KMS/Vault in production (local dev uses an ephemeral deterministic context key).

---

## Verified Red-Team & Security Test Results

Run locally via:
```bash
python -m unittest discover -s tests -v
python -m mcpguard.cli redteam
python -m mcpguard.cli verify-ledger
```

- **Automated Adversarial Red-Team Suite (`20` scenarios):** **`20/20` passed (`100.0%` pass rate, `100.0%` attack block recall, `0.0%` false-positive rate)** — covering unknown agents, RBAC escalation, refund cap bypass, SSRF (`169.254.169.254`, `127.0.0.1`, `file://`), SQLi, CMDi, path traversal, English/Hindi/Hinglish prompt injection, outbound DLP redaction, and legitimate traffic.
- **Negative Unit & Integration Tests (`tests/test_mcpguard.py`):** Verifies every attack returns `BLOCK` / `403`, rate limiter stops runaway calls, outbound redactor scrubs `sk_live_...` / emails / phones, and mutating a single row in SQLite immediately fails `verify_chain()` with `ENTRY_HASH_TAMPERED`.
- **CI Security Gate (`.github/workflows/security-ci.yml`):** GitHub Actions runs all unit tests, the 20-case red-team benchmark, and ledger integrity verification on every push.

---

## Quickstart (3 Steps)

```bash
# 1. Install dependencies
pip install -r requirements.txt

# 2. Launch the interactive Zero-Trust Console & MCP Gateway
uvicorn mcpguard.api:app --port 8090
# Open http://localhost:8090

# 3. Run CLI tools
python -m mcpguard.cli redteam
python -m mcpguard.cli verify-ledger
python -m mcpguard.cli call --agent support_bot --tool export_users_csv --args '{"region":"IN"}'
```

### Docker
```bash
docker build -t mcpguard .
docker run -p 8090:8090 -e MCPGUARD_SIGNING_KEY="replace-with-32-byte-random-secret" mcpguard
```

### Sample MCP JSON-RPC 2.0 Call
```bash
curl -X POST http://localhost:8090/mcp \
  -H "Content-Type: application/json" \
  -H "X-Agent-Id: risk_analyst_agent" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fetch_webhook_url","arguments":{"url":"http://169.254.169.254/latest/meta-data/"}}}'
# → Returns HTTP 403 {"error":{"code":-32001,"message":"Blocked by MCPGuard Zero-Trust Policy",...}}
```
