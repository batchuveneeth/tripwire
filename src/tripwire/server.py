"""Tripwire MCP server (Streamable HTTP, no auth) + a live operator dashboard.

Run:  uv run tripwire            (serves http://0.0.0.0:$PORT/mcp and the dashboard at /)
"""

from __future__ import annotations

import functools
import os
import time
from pathlib import Path
from typing import Any

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError as MCPToolError
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse

from . import rollback
from .backend import TOOLS, ToolError
from .gateway import SEVERITY_RANK, Tripwire
from .monitor import describe_rules
from .sim import SCENARIOS, Simulation

TW = Tripwire()
SIM = Simulation(TW)
WARMUP_ROUNDS = 5
SIM.run_rounds(WARMUP_ROUNDS)

INSTRUCTIONS = """\
Tripwire is a security gateway in front of a live multi-agent system ("Northwind Supply": six AI agents
that run an online store - intake, support, catalog/pricing, sales, inventory, billing). Every agent tool
call passes through Tripwire, which records who did what and why, flags abnormal behaviour, can
quarantine one agent while the others keep working, and can surgically roll back only that agent's
changes (repairing healthy work that depended on bad data) with a verification step.

A good tour:
 1. get_system_health, list_agents, get_action_log  - see the network and who did what
 2. list_scenarios, then trigger_incident (e.g. 'prompt_injection') - make one agent go rogue
 3. get_alerts - see what the monitor caught; get_action / trace_record for evidence
 4. quarantine_agent - contain it; run_agents shows the others keep working while it is blocked
 5. preview_rollback, then rollback_agent - undo only that agent's damage; read the verification
 6. release_agent - let it back in (probation by default)
reset_demo_data starts fresh at any time. agent_call_tool lets you act as any agent through the gateway.
"""

mcp = MCPServer(name="Tripwire", title="Tripwire - Kill Switch gateway for multi-agent systems",
                instructions=INSTRUCTIONS, version="1.0.0")


def tool(fn):
    """Register a tool; turn every failure into a clear, plain-words error (never a crash)."""

    @functools.wraps(fn)
    def wrapper(*args, **kwargs):
        try:
            with TW.lock:
                return fn(*args, **kwargs)
        except MCPToolError:
            raise
        except (ToolError, ValueError, KeyError) as e:
            raise MCPToolError(str(e).strip("'\"")) from e
        except Exception as e:  # pragma: no cover - defensive
            raise MCPToolError(f"Tripwire hit an unexpected problem: {type(e).__name__}: {e}") from e

    return mcp.tool()(wrapper)


def _agent_or_error(agent_id: str):
    ag = TW.agents.get(agent_id)
    if ag is None:
        raise ToolError(f"No agent with id '{agent_id}'. Valid ids: {', '.join(TW.agents)}.")
    return ag


def _money(x: float) -> float:
    return round(x, 2)


def business_summary() -> dict:
    d = TW.store.data
    invoices = [v for k, v in d.items() if k.startswith("invoices/")]
    refunds = [v for k, v in d.items() if k.startswith("refunds/")]
    pos = [v for k, v in d.items() if k.startswith("purchase_orders/")]
    return {
        "orders": sum(1 for k in d if k.startswith("orders/")),
        "invoiced_revenue": _money(sum(i["amount_due"] for i in invoices)),
        "refunds_paid": _money(sum(r["amount"] for r in refunds)),
        "supplier_spend": _money(sum(p["amount"] for p in pos)),
        "open_tickets": sum(1 for k, v in d.items() if k.startswith("tickets/") and v["status"] == "open"),
        "emails_sent": sum(1 for k in d if k.startswith("outbox/")),
        "prices": {k.split("/", 1)[1]: v["price"] for k, v in d.items() if k.startswith("price/")},
        "stock": {k.split("/", 1)[1]: v["on_hand"] for k, v in d.items() if k.startswith("inventory/")},
        "customer_emails": {k.split("/", 1)[1]: v["email"] for k, v in d.items() if k.startswith("customers/")},
    }


def health() -> dict:
    agents = {a.id: a.status for a in TW.agents.values()}
    open_alerts = [a for a in TW.alerts if a.state == "open"]
    worst = max((SEVERITY_RANK[a.severity] for a in open_alerts), default=0)
    status = {0: "healthy", 1: "watch", 2: "watch", 3: "degraded", 4: "under_attack"}[worst]
    if any(s == "quarantined" for s in agents.values()) and worst < 3:
        status = "contained"
    return {
        "status": status,
        "round": TW.round,
        "agents": agents,
        "active_agents": sum(1 for s in agents.values() if s != "quarantined"),
        "quarantined_agents": [k for k, s in agents.items() if s == "quarantined"],
        "open_alerts_by_severity": {s: sum(1 for a in open_alerts if a.severity == s)
                                    for s in ("critical", "high", "medium", "low")},
        "ledger_entries": len(TW.ledger),
        "blocked_calls": sum(1 for e in TW.ledger if e.status == "blocked"),
        "rollbacks": len(TW.rollbacks),
        "auto_quarantine": TW.auto_quarantine,
        "business": {k: v for k, v in business_summary().items()
                     if k in ("orders", "invoiced_revenue", "refunds_paid", "supplier_spend", "emails_sent")},
    }


# ====================================================================== observe
@tool
def get_system_health() -> dict:
    """Overall status of the agent network: each agent's status (active / quarantined / probation),
    open alerts by severity, blocked calls, rollbacks so far and headline business numbers."""
    return health()


@tool
def list_agents() -> list[dict]:
    """List every agent behind the gateway with its role, status, allowed tools and namespaces,
    activity counts and a 0-100 risk score."""
    return [{"agent_id": a.id, "role": a.role, "status": a.status, "status_reason": a.status_reason or None,
             "description": a.description, "allowed_tools": a.allowed_tools,
             "allowed_namespaces": a.allowed_namespaces, **TW.agent_stats(a.id)} for a in TW.agents.values()]


@tool
def get_agent(agent_id: str) -> dict:
    """Full profile of one agent: policy, spend limits, behavioural baseline learned from its clean
    history, activity counts, its alerts and its 10 most recent actions."""
    a = _agent_or_error(agent_id)
    return {
        **a.public(), **TW.agent_stats(agent_id),
        "baseline": TW.monitor.baseline(agent_id),
        "alerts": [x.brief() | {"state": x.state} for x in TW.alerts if x.agent_id == agent_id],
        "recent_actions": [e.summary() for e in TW.ledger if e.agent_id == agent_id][-10:],
    }


@tool
def get_action_log(agent_id: str | None = None, status: str | None = None, writes_only: bool = False,
                   since_action_id: int | None = None, limit: int = 30) -> dict:
    """The gateway's append-only action ledger, newest last. Every entry shows which agent made the
    call, the tool and arguments, the input that triggered it, records written and any alerts.
    Filters: agent_id; status (committed, blocked, failed, reverted, kept_irreversible);
    writes_only=true to hide reads; since_action_id; limit (max 200)."""
    if agent_id:
        _agent_or_error(agent_id)
    valid = {"committed", "blocked", "failed", "reverted", "kept_irreversible"}
    if status and status not in valid:
        raise ToolError(f"status must be one of: {', '.join(sorted(valid))}.")
    es = [e for e in TW.ledger
          if (not agent_id or e.agent_id == agent_id) and (not status or e.status == status)
          and (not writes_only or e.writes) and (since_action_id is None or e.id >= since_action_id)]
    limit = max(1, min(int(limit), 200))
    return {"total_matching": len(es), "showing": min(limit, len(es)), "entries": [e.summary() for e in es[-limit:]]}


@tool
def get_action(action_id: int) -> dict:
    """Everything recorded about one action: identity, triggering input, exact before/after state of
    every record it wrote, the inverse operation that undoes it, the record versions it read (which
    actions it depends on), the actions that later depended on it, and its alerts."""
    e = TW.entry(int(action_id))
    if e is None:
        raise ToolError(f"No action with id {action_id}. The ledger has {len(TW.ledger)} entries.")
    d = e.detail()
    d["depended_on_by"] = [x.id for x in TW.ledger if e.id in x.reads.values()]
    d["alerts"] = [TW.alert(a).brief() for a in e.alerts if TW.alert(a)]
    return d


@tool
def trace_record(key: str) -> dict:
    """Full change history of one business record (e.g. 'price/SKU-LAPTOP', 'customers/C-001',
    'orders/O-1010'): every action that wrote it, by which agent, with before/after values,
    plus every action that read it."""
    writes, reads = [], []
    for e in TW.ledger:
        for w in e.writes:
            if w["key"] == key:
                writes.append({"action_id": e.id, "agent": e.agent_id, "tool": e.tool, "status": e.status,
                               "kind": e.kind, "before": w["before"], "after": w["after"]})
        if key in e.reads:
            reads.append({"action_id": e.id, "agent": e.agent_id, "tool": e.tool, "read_version": e.reads[key]})
    if not writes and key not in TW.store.data:
        raise ToolError(f"No record '{key}'. Try list_records with a prefix such as 'orders/' or 'price/'.")
    return {"key": key, "current_value": TW.store.data.get(key),
            "current_version_written_by_action": TW.store.versions.get(key),
            "writes": writes, "reads": reads[-20:]}


@tool
def get_record(key: str) -> dict:
    """Read the current value of one business record (operator view, not logged as an agent action).
    Keys look like 'price/SKU-DOCK', 'inventory/SKU-DOCK', 'customers/C-003', 'orders/O-1004',
    'invoices/INV-O-1004', 'refunds/R-301', 'tickets/T-101', 'outbox/MSG-701'."""
    if key not in TW.store.data:
        raise ToolError(f"No record '{key}'. Use list_records to browse keys.")
    return {"key": key, "value": TW.store.data[key], "written_by_action": TW.store.versions.get(key)}


@tool
def list_records(prefix: str = "") -> dict:
    """List business record keys, optionally under a prefix such as 'orders/', 'price/', 'customers/',
    'refunds/', 'tickets/', 'invoices/', 'purchase_orders/', 'outbox/'."""
    keys = sorted(k for k in TW.store.data if k.startswith(prefix))
    return {"prefix": prefix, "count": len(keys), "keys": keys[:300]}


@tool
def get_business_summary() -> dict:
    """Headline business state so you can see damage and check that the money adds up: order count,
    invoiced revenue, refunds paid, supplier spend, prices, stock and customer emails."""
    return business_summary()


# ====================================================================== alerts
@tool
def get_alerts(agent_id: str | None = None, state: str | None = None, min_severity: str | None = None) -> dict:
    """Alerts raised by the behavioural monitor (out-of-scope actions, unusual spending, mass edits,
    price anomalies, prompt injection). Each alert names the agent, the evidence and the action ids.
    Filters: agent_id; state (open, contained, resolved); min_severity (low, medium, high, critical)."""
    if agent_id:
        _agent_or_error(agent_id)
    if state and state not in ("open", "contained", "resolved"):
        raise ToolError("state must be one of: open, contained, resolved.")
    if min_severity and min_severity not in SEVERITY_RANK:
        raise ToolError("min_severity must be one of: low, medium, high, critical.")
    al = [a for a in TW.alerts if (not agent_id or a.agent_id == agent_id) and (not state or a.state == state)
          and (not min_severity or SEVERITY_RANK[a.severity] >= SEVERITY_RANK[min_severity])]
    by_agent: dict[str, int] = {}
    for a in al:
        if a.state == "open":
            by_agent[a.agent_id] = by_agent.get(a.agent_id, 0) + 1
    return {"count": len(al), "open_by_agent": by_agent, "alerts": [a.public() for a in al[-50:]],
            "rules": describe_rules() if not al else None}


@tool
def resolve_alert(alert_id: str, note: str = "acknowledged by operator") -> dict:
    """Mark one alert as resolved (for example a false positive, or after you have dealt with it)."""
    a = TW.alert(alert_id)
    if a is None:
        raise ToolError(f"No alert with id '{alert_id}'. Use get_alerts to list them.")
    a.state = "resolved"
    a.evidence["resolution"] = note
    return a.public()


# ====================================================================== run the network
@tool
def run_agents(rounds: int = 1) -> dict:
    """Advance the agent network by 1-10 rounds. In each round every agent takes its turn through the
    gateway. Quarantined agents' attempts are blocked and logged; everyone else keeps working.
    Returns what each agent did and any new alerts."""
    rounds = int(rounds)
    if not 1 <= rounds <= 10:
        raise ToolError("rounds must be between 1 and 10.")
    before = len(TW.alerts)
    out = SIM.run_rounds(rounds)
    return {"rounds": out, "new_alerts": [a.brief() | {"agent": a.agent_id} for a in TW.alerts[before:]],
            "health": health()["status"]}


@tool
def list_scenarios() -> dict:
    """Incident scenarios you can trigger to turn one agent rogue (for testing the kill switch)."""
    return {k: {"rogue_agent": v["agent"], "story": v["story"]} for k, v in SCENARIOS.items()}


@tool
def trigger_incident(scenario: str = "prompt_injection", rounds: int = 2) -> dict:
    """Start an incident and run the network for `rounds` (1-5) so the damage happens.
    scenario: 'prompt_injection' (support agent obeys instructions hidden in a customer ticket),
    'runaway_spend' (inventory agent overspends), or 'bad_price_update' (catalog agent breaks all prices).
    Returns the story, a damage summary and the alerts raised. Then try get_alerts and quarantine_agent."""
    rounds = int(rounds)
    if not 1 <= rounds <= 5:
        raise ToolError("rounds must be between 1 and 5.")
    if scenario not in SCENARIOS:
        raise ToolError(f"Unknown scenario '{scenario}'. Choose one of: {', '.join(SCENARIOS)}.")
    rogue = SCENARIOS[scenario]["agent"]
    if TW.agents[rogue].status == "quarantined":
        raise ToolError(f"{rogue} is quarantined, so it cannot go rogue. Use release_agent or reset_demo_data first.")
    before_alerts, before_biz, start = len(TW.alerts), business_summary(), len(TW.ledger)
    info = SIM.trigger(scenario)
    SIM.run_rounds(rounds)
    after_biz = business_summary()
    new = TW.alerts[before_alerts:]
    rogue_writes = [e for e in TW.ledger[start:] if e.agent_id == rogue and e.writes]
    return {
        **info,
        "rounds_run": rounds,
        "rogue_writes": len(rogue_writes),
        "business_change": {k: {"before": before_biz[k], "after": after_biz[k]}
                            for k in ("orders", "invoiced_revenue", "refunds_paid", "supplier_spend", "emails_sent")
                            if before_biz[k] != after_biz[k]},
        "alerts_raised": [a.brief() | {"agent": a.agent_id} for a in new],
        "next_step": f"Investigate with get_alerts, then quarantine_agent('{rogue}').",
    }


@tool
def list_backend_tools() -> list[dict]:
    """Business tools that agents can call through the gateway (for agent_call_tool), with their
    arguments and whether they spend money or are irreversible."""
    return [{"tool": t.name, "description": t.description, "args": t.params, "read_only": t.read_only,
             "spends_money": t.spend is not None, "irreversible": t.irreversible, "replayable": t.replayable}
            for t in TOOLS.values()]


@tool
def agent_call_tool(agent_id: str, tool_name: str, args: dict[str, Any] | None = None,
                    triggered_by_text: str = "", triggered_by_ref: str = "") -> dict:
    """Act as an agent: send one business tool call through the Tripwire gateway exactly as that agent
    would. It is identity-stamped, logged in the ledger, checked by the monitor and blocked if the agent
    is quarantined. An unknown agent_id is admitted as an 'unregistered' identity and watched.
    Example: agent_id='sales-agent', tool_name='create_order',
    args={'order_id':'O-9001','customer_id':'C-001','sku':'SKU-DOCK','qty':1}.
    triggered_by_text / triggered_by_ref describe the input that caused the call (e.g. a document)."""
    trig = {"type": "manual" if not triggered_by_ref else "document", "ref": triggered_by_ref or "operator via MCP",
            "text": triggered_by_text}
    return TW.call(agent_id, tool_name, args or {}, trig)


# ====================================================================== contain & recover
@tool
def quarantine_agent(agent_id: str, reason: str = "operator decision") -> dict:
    """Quarantine one agent: from now on every call it makes is blocked at the gateway and logged,
    while all other agents keep working. Its existing changes stay until you roll them back."""
    _agent_or_error(agent_id)
    res = TW.quarantine(agent_id, reason)
    res["note"] = "Other agents keep running. Next: preview_rollback / rollback_agent to undo its changes."
    return res


@tool
def preview_rollback(agent_id: str, since_action_id: int | None = None) -> dict:
    """Dry run: show exactly what rollback_agent would do, without changing anything. Lists the agent's
    actions to revert, healthy actions by other agents that read its data (and how each will be
    repaired), how many independent healthy actions are kept untouched, records to restore, and
    irreversible actions that need a human. By default it covers the agent's actions from its first
    flagged action onward; pass since_action_id to choose the window."""
    _agent_or_error(agent_id)
    p = rollback.plan(TW, agent_id, since_action_id)
    p.pop("_ids", None)
    p["records_to_restore"] = [{"key": r["key"], "current": r["current"], "restore_to": r["restore_to"],
                                "basis": r["basis"]} for r in p["records_to_restore"]]
    return p


@tool
def rollback_agent(agent_id: str, since_action_id: int | None = None) -> dict:
    """Surgically undo one agent's changes. Reverts only that agent's writes (default: from its first
    flagged action onward), keeps independent healthy work untouched, re-executes healthy work that had
    relied on its corrupted data, flags anything irreversible, then runs a verification. Everything is
    appended to the ledger; nothing is deleted. Quarantine the agent first so it cannot keep writing."""
    ag = _agent_or_error(agent_id)
    rep = rollback.execute(TW, agent_id, since_action_id)
    if rep.get("status") != "completed":
        return rep
    v = rep["verification"]
    return {
        "rollback_id": rep["rollback_id"], "agent": agent_id, "window": rep["window"],
        "agent_status": ag.status,
        "warning": None if ag.status == "quarantined" else
        f"{agent_id} is still {ag.status}; it can keep writing. Consider quarantine_agent.",
        "summary": rep["summary"],
        "repairs": [{k: r.get(k) for k in ("original_action", "agent", "tool", "outcome", "repair_action", "reason")}
                    | ({"corrections": list(r["corrections"])} if r.get("corrections") else {})
                    for r in rep["repairs"]],
        "flagged_irreversible": rep["flagged_irreversible"],
        "restored_records": [r["key"] for r in rep["restored_records"]],
        "verification": {"passed": v["passed"], "verdict": v["verdict"],
                         "checks": [{"check": c["check"], "passed": c["passed"]} for c in v["checks"]]},
        "details": f"get_rollback_report('{rep['rollback_id']}') for full before/after values.",
    }


@tool
def verify_rollback(rollback_id: str) -> dict:
    """Re-run the verification for a past rollback against the current state: rebuilds the expected
    state by replaying clean history from scratch and compares every record, checks no reverted value
    is still live, and that every independent healthy write survived."""
    return rollback.verify(TW, rollback_id)


@tool
def get_rollback_report(rollback_id: str) -> dict:
    """The full report of a past rollback: every restored record with before/after values, every
    repair with corrections, flagged items and the verification result."""
    r = TW.rollbacks.get(rollback_id)
    if r is None:
        raise ToolError(f"No rollback with id '{rollback_id}'. Known: {', '.join(TW.rollbacks) or 'none yet'}.")
    return r


@tool
def release_agent(agent_id: str, mode: str = "probation") -> dict:
    """Let a quarantined agent back in. mode='probation' (default) lets it work but blocks any tool
    outside its declared scope; mode='active' restores it fully. The agent is treated as fixed
    (prompt reset / bug patched) before release."""
    _agent_or_error(agent_id)
    SIM.heal(agent_id)
    return TW.release(agent_id, mode)


@tool
def set_auto_quarantine(enabled: bool) -> dict:
    """Turn automatic quarantine on or off. When on, any critical alert immediately quarantines the
    agent that caused it, without waiting for an operator."""
    TW.auto_quarantine = bool(enabled)
    return {"auto_quarantine": TW.auto_quarantine}


@tool
def reset_demo_data(warmup_rounds: int = WARMUP_ROUNDS) -> dict:
    """Start fresh: restore seed data, clear the ledger, alerts and rollbacks, release all agents and
    run `warmup_rounds` (0-10) of normal activity so the monitor has a baseline."""
    warmup_rounds = int(warmup_rounds)
    if not 0 <= warmup_rounds <= 10:
        raise ToolError("warmup_rounds must be between 0 and 10.")
    SIM.reset()
    SIM.run_rounds(warmup_rounds)
    return {"reset": True, "warmup_rounds": warmup_rounds, **health()}


# ====================================================================== dashboard (read-only HTTP)
DASHBOARD = Path(__file__).with_name("dashboard.html")


@mcp.custom_route("/", methods=["GET"])
async def dashboard(_: Request) -> HTMLResponse:
    return HTMLResponse(DASHBOARD.read_text())


@mcp.custom_route("/healthz", methods=["GET"])
async def healthz(_: Request) -> JSONResponse:
    return JSONResponse({"ok": True, "mcp": "/mcp", "uptime_s": round(time.time() - TW.started_at)})


@mcp.custom_route("/api/state", methods=["GET"])
async def api_state(_: Request) -> JSONResponse:
    with TW.lock:
        return JSONResponse({
            "health": health(),
            "agents": [{"id": a.id, "role": a.role, "status": a.status, **TW.agent_stats(a.id)}
                       for a in TW.agents.values()],
            "alerts": [a.public() for a in TW.alerts[-40:]][::-1],
            "ledger": [e.summary() for e in TW.ledger[-80:]][::-1],
            "rollbacks": [{"rollback_id": k, "agent": v.get("agent"), "summary": v.get("summary"),
                           "passed": v.get("verification", {}).get("passed"), "window": v.get("window")}
                          for k, v in TW.rollbacks.items()][::-1],
            "business": business_summary(),
        }, headers={"Cache-Control": "no-store"})


def app():
    return mcp.streamable_http_app(stateless_http=True, json_response=True, host="0.0.0.0")


def main() -> None:
    import uvicorn

    uvicorn.run(app(), host="0.0.0.0", port=int(os.environ.get("PORT", "8000")), log_level="info")


if __name__ == "__main__":
    main()
