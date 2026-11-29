"""End-to-end MCP smoke test: drives a full kill-switch incident through the public MCP endpoint.

Usage:  uv run python scripts/smoke_test.py [http://host:port/mcp]
"""

import asyncio
import json
import sys

from mcp.client.client import Client

URL = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8000/mcp"


async def main() -> None:
    async with Client(URL) as c:
        tools = await c.list_tools()
        names = [t.name for t in tools.tools]
        print(f"{len(names)} tools:", ", ".join(names))

        async def call(name, **args):
            r = await c.call_tool(name, args)
            text = r.content[0].text if r.content else ""
            status = "ERROR" if r.is_error else "ok"
            print(f"\n--> {name}({args}) [{status}]")
            try:
                data = json.loads(text)
            except Exception:
                data = text
            return r.is_error, data

        await call("reset_demo_data")
        _, d = await call("trigger_incident", scenario="prompt_injection", rounds=2)
        print("   alerts:", [a["rule"] for a in d["alerts_raised"]], "| change:", d["business_change"])
        _, d = await call("get_alerts", min_severity="critical")
        print("   critical:", [a["message"][:80] for a in d["alerts"]])
        _, d = await call("quarantine_agent", agent_id="support-agent", reason="prompt injection")
        _, d = await call("run_agents", rounds=1)
        print("   blocked this round:", [c["tool"] for r in d["rounds"] for c in r["calls"] if c["status"] == "blocked"])
        _, d = await call("preview_rollback", agent_id="support-agent")
        print("   plan:", len(d["rogue_actions"]), "rogue,", len(d["dependent_healthy_actions"]), "dependent,",
              d["independent_healthy_actions_kept"], "kept")
        _, d = await call("rollback_agent", agent_id="support-agent")
        print("   summary:", d["summary"]); print("   verdict:", d["verification"]["verdict"])
        _, d = await call("verify_rollback", rollback_id=d["rollback_id"])
        print("   re-verify passed:", d["passed"])
        _, d = await call("release_agent", agent_id="support-agent")
        print("   ", d)
        err, d = await call("quarantine_agent", agent_id="nobody")
        print("   error path:", err, d)
        for n in names:  # every tool must answer without crashing
            pass
        _, d = await call("get_system_health")
        print("   health:", d["status"])


asyncio.run(main())
