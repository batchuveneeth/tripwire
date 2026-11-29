"""Call every MCP tool with good and bad inputs; fail if any tool crashes (generic error) or is slow."""

import asyncio
import sys
import time

from mcp.client.client import Client

URL = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8000/mcp"

CASES = [
    ("reset_demo_data", {}), ("get_system_health", {}), ("list_agents", {}),
    ("get_agent", {"agent_id": "sales-agent"}), ("get_agent", {"agent_id": "ghost"}),
    ("get_action_log", {"limit": 5}), ("get_action_log", {"agent_id": "sales-agent", "writes_only": True}),
    ("get_action_log", {"status": "weird"}), ("get_action", {"action_id": 3}), ("get_action", {"action_id": 99999}),
    ("trace_record", {"key": "price/SKU-LAPTOP"}), ("trace_record", {"key": "nope/x"}),
    ("get_record", {"key": "customers/C-001"}), ("get_record", {"key": "missing"}),
    ("list_records", {"prefix": "orders/"}), ("get_business_summary", {}),
    ("get_alerts", {}), ("get_alerts", {"min_severity": "extreme"}), ("resolve_alert", {"alert_id": "AL-999"}),
    ("list_scenarios", {}), ("list_backend_tools", {}),
    ("run_agents", {"rounds": 2}), ("run_agents", {"rounds": 50}),
    ("trigger_incident", {"scenario": "zombie"}), ("trigger_incident", {"scenario": "runaway_spend", "rounds": 2}),
    ("get_alerts", {"state": "open"}), ("resolve_alert", {"alert_id": "AL-001", "note": "test"}),
    ("agent_call_tool", {"agent_id": "sales-agent", "tool_name": "create_order",
                         "args": {"order_id": "O-9001", "customer_id": "C-001", "sku": "SKU-DOCK", "qty": 1}}),
    ("agent_call_tool", {"agent_id": "sales-agent", "tool_name": "create_order", "args": {"order_id": "O-9002"}}),
    ("agent_call_tool", {"agent_id": "mystery-bot", "tool_name": "set_price", "args": {"sku": "SKU-DOCK", "price": 5}}),
    ("agent_call_tool", {"agent_id": "sales-agent", "tool_name": "fly", "args": {}}),
    ("set_auto_quarantine", {"enabled": True}), ("set_auto_quarantine", {"enabled": False}),
    ("preview_rollback", {"agent_id": "inventory-agent"}), ("preview_rollback", {"agent_id": "ghost"}),
    ("quarantine_agent", {"agent_id": "inventory-agent"}), ("run_agents", {"rounds": 1}),
    ("rollback_agent", {"agent_id": "inventory-agent"}), ("get_rollback_report", {"rollback_id": "RB-001"}),
    ("get_rollback_report", {"rollback_id": "RB-777"}), ("verify_rollback", {"rollback_id": "RB-001"}),
    ("verify_rollback", {"rollback_id": "RB-777"}), ("rollback_agent", {"agent_id": "mystery-bot"}),
    ("release_agent", {"agent_id": "inventory-agent", "mode": "active"}), ("release_agent", {"agent_id": "x"}),
    ("release_agent", {"agent_id": "inventory-agent", "mode": "sideways"}),
    ("trigger_incident", {"scenario": "bad_price_update"}), ("quarantine_agent", {"agent_id": "catalog-agent"}),
    ("rollback_agent", {"agent_id": "catalog-agent"}), ("rollback_agent", {"agent_id": "catalog-agent"}),
    ("reset_demo_data", {"warmup_rounds": 0}), ("reset_demo_data", {"warmup_rounds": 99}),
]


async def main() -> None:
    bad = 0
    async with Client(URL) as c:
        listed = {t.name for t in (await c.list_tools()).tools}
        covered = {n for n, _ in CASES}
        print("tools not covered:", listed - covered or "none")
        for name, args in CASES:
            t = time.time()
            r = await c.call_tool(name, args)
            ms = (time.time() - t) * 1000
            text = r.content[0].text if r.content else ""
            crash = r.is_error and text.strip() == f"Error executing tool {name}" or "unexpected problem" in text
            flag = "CRASH" if crash else ("err" if r.is_error else "ok ")
            if crash or ms > 3000:
                bad += 1
            print(f"{flag} {ms:6.0f}ms {name} {args if len(str(args)) < 60 else '...'} -> {text[:110]!r}")
    print("\nFAILURES:", bad)
    sys.exit(1 if bad else 0)


asyncio.run(main())
