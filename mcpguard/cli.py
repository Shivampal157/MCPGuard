"""CLI for MCPGuard Zero-Trust AI-Agent Runtime Firewall."""

from __future__ import annotations

import argparse
import json
import sys

from mcpguard.gateway import MCPGuardGateway
from mcpguard.redteam import run_redteam_suite


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="mcpguard", description="MCPGuard — Zero-Trust AI-Agent Runtime Firewall")
    sub = parser.add_subparsers(dest="command", required=True)

    p_call = sub.add_parser("call", help="Execute a tool call through MCPGuard")
    p_call.add_argument("--agent", required=True, help="Agent ID (e.g. support_bot)")
    p_call.add_argument("--tool", required=True, help="MCP tool name")
    p_call.add_argument("--args", default="{}", help="JSON arguments string")

    sub.add_parser("verify-ledger", help="Cryptographically verify the entire SHA-256 hash chain")
    sub.add_parser("receipts", help="Show recent signed audit receipts")
    sub.add_parser("redteam", help="Run the 20-case adversarial red-team benchmark")

    args = parser.parse_args(argv)
    gw = MCPGuardGateway()

    if args.command == "call":
        parsed_args = json.loads(args.args)
        dec = gw.execute_tool_call(agent_id=args.agent, tool_name=args.tool, arguments=parsed_args)
        print(json.dumps(dec.to_dict(), indent=2, ensure_ascii=False))
        return 0 if dec.allowed else 2

    if args.command == "verify-ledger":
        res = gw.ledger.verify_chain()
        print(json.dumps(res, indent=2))
        return 0 if res["valid"] else 1

    if args.command == "receipts":
        print(json.dumps(gw.ledger.list_receipts(limit=15), indent=2, ensure_ascii=False))
        return 0

    if args.command == "redteam":
        bench = run_redteam_suite(gw, record_receipts=True)
        print(
            f"[RED-TEAM] run={bench['run_id']} pass={bench['passed']}/{bench['total_scenarios']} "
            f"({bench['pass_rate_pct']}%) recall={bench['attack_block_recall_pct']}% "
            f"FPR={bench['false_positive_rate_pct']}%"
        )
        print(f"  Confusion: {bench['confusion']}")
        for r in bench["results"]:
            flag = "PASS" if r["passed"] else "FAIL"
            print(f"  [{flag}] {r['id']} {r['agent_id']}->{r['tool']} expected={r['expected']} actual={r['actual']}")
        return 0 if bench["passed"] == bench["total_scenarios"] else 1

    return 1


if __name__ == "__main__":
    sys.exit(main())
