"""Tripwire gateway: every agent tool call passes through `Tripwire.call`.

Responsibilities
  * identity   - every call is stamped with the calling agent and the input that triggered it
  * ledger     - every call is appended to an append-only ledger; writes carry before/after
                 state, the record versions they read (for dependency tracking) and the
                 inverse operation needed to undo them
  * containment- quarantined agents are blocked at the gateway, everyone else keeps running
  * monitor    - each committed call is inspected by the behavioural monitor (monitor.py)
"""

from __future__ import annotations

import copy
import threading
import time
from dataclasses import asdict, dataclass, field
from typing import Any

from .backend import TOOLS, Store, ToolError, TxView, seed_data
from .monitor import Alert, Monitor

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass
class AgentProfile:
    id: str
    role: str
    description: str
    allowed_tools: list[str]
    allowed_namespaces: list[str]
    max_single_spend: float = 0.0
    max_spend_per_round: float = 0.0
    status: str = "active"  # active | quarantined | probation
    status_reason: str = ""
    status_changed_at: float = 0.0
    registered: bool = True

    def public(self) -> dict:
        return asdict(self)


@dataclass
class Entry:
    id: int
    ts: float
    round: int
    agent_id: str
    tool: str
    args: dict
    triggered_by: dict
    kind: str  # agent | rollback | repair
    status: str  # committed | failed | blocked | reverted | kept_irreversible
    reads: dict[str, int | None] = field(default_factory=dict)
    writes: list[dict] = field(default_factory=list)  # {key, before, after, before_version}
    inverse: list[dict] = field(default_factory=list)
    result: Any = None
    error: str | None = None
    spend: float = 0.0
    alerts: list[str] = field(default_factory=list)
    meta: dict = field(default_factory=dict)

    @property
    def is_write(self) -> bool:
        return bool(self.writes)

    def summary(self) -> dict:
        return {
            "action_id": self.id,
            "round": self.round,
            "agent": self.agent_id,
            "tool": self.tool,
            "args": self.args,
            "status": self.status,
            "kind": self.kind,
            "keys_written": [w["key"] for w in self.writes],
            "spend": self.spend or None,
            "triggered_by": _short_trigger(self.triggered_by),
            "alerts": self.alerts or None,
            "error": self.error,
            **({"meta": self.meta} if self.meta else {}),
        }

    def detail(self) -> dict:
        d = asdict(self)
        d["action_id"] = d.pop("id")
        d["depends_on_actions"] = sorted({v for v in self.reads.values() if v is not None})
        return d


def _short_trigger(t: dict) -> str | None:
    if not t:
        return None
    s = f"{t.get('type', 'input')}"
    if t.get("ref"):
        s += f" {t['ref']}"
    if t.get("text"):
        txt = t["text"]
        s += f": {txt[:90]}{'...' if len(txt) > 90 else ''}"
    return s


class Tripwire:
    def __init__(self) -> None:
        self.lock = threading.RLock()
        self.reset()

    # ------------------------------------------------------------------ state
    def reset(self) -> None:
        with self.lock:
            self.initial = seed_data()
            self.store = Store(self.initial)
            self.ledger: list[Entry] = []
            self.agents: dict[str, AgentProfile] = {}
            self.alerts: list[Alert] = []
            self.rollbacks: dict[str, dict] = {}
            self.round = 0
            self.auto_quarantine = False
            self.monitor = Monitor(self)
            self.started_at = time.time()

    def register_agent(self, profile: AgentProfile) -> None:
        with self.lock:
            profile.status_changed_at = time.time()
            self.agents[profile.id] = profile

    def _next_id(self) -> int:
        return len(self.ledger) + 1

    # ------------------------------------------------------------------ the gateway
    def call(
        self,
        agent_id: str,
        tool: str,
        args: dict | None = None,
        triggered_by: dict | None = None,
        *,
        kind: str = "agent",
        meta: dict | None = None,
    ) -> dict:
        """Route one tool call through the gateway. Never raises for agent errors."""
        args = dict(args or {})
        triggered_by = dict(triggered_by or {})
        with self.lock:
            agent = self.agents.get(agent_id)
            if agent is None:
                # Tripwire sits in front of *any* agent network: unknown callers are
                # admitted but tracked under a zero-trust profile and flagged.
                agent = AgentProfile(
                    id=agent_id, role="unregistered", description="Seen for the first time at the gateway.",
                    allowed_tools=["get_record", "list_records"], allowed_namespaces=[], registered=False,
                )
                self.register_agent(agent)

            entry = Entry(
                id=self._next_id(), ts=time.time(), round=self.round, agent_id=agent_id, tool=tool,
                args=args, triggered_by=triggered_by, kind=kind, status="committed", meta=dict(meta or {}),
            )

            # -- containment
            if kind == "agent" and agent.status == "quarantined":
                entry.status = "blocked"
                entry.error = f"Blocked: agent '{agent_id}' is quarantined ({agent.status_reason})."
                self.ledger.append(entry)
                return self._envelope(entry)
            if kind == "agent" and agent.status == "probation" and tool not in agent.allowed_tools:
                entry.status = "blocked"
                entry.error = (f"Blocked: agent '{agent_id}' is on probation and '{tool}' "
                               f"is outside its allowed tools {agent.allowed_tools}.")
                self.ledger.append(entry)
                return self._envelope(entry)

            spec = TOOLS.get(tool)
            if spec is None:
                entry.status = "failed"
                entry.error = f"Unknown tool '{tool}'. Available: {', '.join(TOOLS)}."
                self.ledger.append(entry)
                return self._envelope(entry)

            # -- execute against a recording view
            tx = TxView(self.store)
            try:
                missing = [p for p in spec.params if p not in args]
                if missing:
                    raise ToolError(f"Missing argument(s) for {tool}: {', '.join(missing)}.")
                extra = [p for p in args if p not in spec.params]
                if extra:
                    raise ToolError(f"Unexpected argument(s) for {tool}: {', '.join(extra)}.")
                result = spec.fn(tx, **args)
            except ToolError as e:
                entry.status = "failed"
                entry.error = str(e)
                entry.reads = tx.reads
                self.ledger.append(entry)
                self.monitor.inspect(entry)
                return self._envelope(entry)
            except (TypeError, ValueError) as e:
                entry.status = "failed"
                entry.error = f"Bad arguments for {tool}: {e}"
                self.ledger.append(entry)
                return self._envelope(entry)

            # -- commit
            entry.reads = tx.reads
            entry.result = copy.deepcopy(result)
            for key, after in tx.writes.items():
                before = copy.deepcopy(self.store.data.get(key))
                if before == after:
                    continue
                entry.writes.append({
                    "key": key, "before": before, "after": after,
                    "before_version": self.store.versions.get(key),
                })
                entry.inverse.append(
                    {"op": "delete", "key": key} if before is None else {"op": "restore", "key": key, "value": before}
                )
            if spec.spend:
                entry.spend = round(spec.spend(args, result), 2)
            self.store.apply({w["key"]: w["after"] for w in entry.writes}, entry.id)
            self.ledger.append(entry)
            if kind == "agent":
                self.monitor.inspect(entry)
            return self._envelope(entry)

    def _envelope(self, e: Entry) -> dict:
        out: dict[str, Any] = {"action_id": e.id, "agent": e.agent_id, "tool": e.tool, "status": e.status}
        if e.error:
            out["error"] = e.error
        else:
            out["result"] = e.result
        if e.alerts:
            out["alerts"] = [self.alert(a).brief() for a in e.alerts if self.alert(a)]
        return out

    # ------------------------------------------------------------------ alerts / containment
    def add_alert(self, alert: Alert) -> None:
        self.alerts.append(alert)
        entry = self.entry(alert.action_id) if alert.action_id else None
        if entry is not None:
            entry.alerts.append(alert.id)
        if self.auto_quarantine and alert.severity == "critical":
            ag = self.agents.get(alert.agent_id)
            if ag and ag.status != "quarantined":
                self.quarantine(alert.agent_id, f"auto-quarantine on critical alert {alert.id}: {alert.rule}")
                alert.auto_action = "agent quarantined automatically"

    def alert(self, alert_id: str) -> Alert | None:
        return next((a for a in self.alerts if a.id == alert_id), None)

    def entry(self, action_id: int) -> Entry | None:
        if 1 <= action_id <= len(self.ledger):
            return self.ledger[action_id - 1]
        return None

    def quarantine(self, agent_id: str, reason: str) -> dict:
        with self.lock:
            ag = self.agents.get(agent_id)
            if ag is None:
                raise ToolError(f"No agent with id '{agent_id}'. Use list_agents to see agent ids.")
            prev = ag.status
            ag.status, ag.status_reason, ag.status_changed_at = "quarantined", reason, time.time()
            for a in self.alerts:
                if a.agent_id == agent_id and a.state == "open":
                    a.state = "contained"
            return {"agent": agent_id, "previous_status": prev, "status": "quarantined", "reason": reason}

    def release(self, agent_id: str, mode: str = "probation") -> dict:
        with self.lock:
            ag = self.agents.get(agent_id)
            if ag is None:
                raise ToolError(f"No agent with id '{agent_id}'. Use list_agents to see agent ids.")
            if mode not in ("probation", "active"):
                raise ToolError("mode must be 'probation' or 'active'.")
            prev = ag.status
            ag.status, ag.status_changed_at = mode, time.time()
            self.monitor.clear_exposure(agent_id)
            ag.status_reason = "released by operator" + (" (out-of-scope tools blocked)" if mode == "probation" else "")
            pending = [e.id for e in self.ledger if e.agent_id == agent_id and e.kind == "agent"
                       and e.status == "committed" and e.writes
                       and any(self.alert(a) for a in e.alerts)]
            return {
                "agent": agent_id, "previous_status": prev, "status": mode,
                "warning": (f"{len(pending)} flagged write(s) by this agent have not been rolled back: {pending}"
                            if pending else None),
            }

    # ------------------------------------------------------------------ views
    def agent_stats(self, agent_id: str) -> dict:
        es = [e for e in self.ledger if e.agent_id == agent_id and e.kind == "agent"]
        return {
            "calls": len(es),
            "writes": sum(1 for e in es if e.writes and e.status in ("committed", "reverted", "kept_irreversible")),
            "blocked": sum(1 for e in es if e.status == "blocked"),
            "failed": sum(1 for e in es if e.status == "failed"),
            "reverted": sum(1 for e in es if e.status == "reverted"),
            "spend_total": round(sum(e.spend for e in es if e.status == "committed"), 2),
            "open_alerts": sum(1 for a in self.alerts if a.agent_id == agent_id and a.state == "open"),
            "risk_score": self.monitor.risk_score(agent_id),
        }
