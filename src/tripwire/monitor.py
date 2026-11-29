"""Behavioural monitor: flags actions that do not fit an agent's normal pattern.

Detectors
  scope_violation   tool or record namespace outside the agent's declared scope
  spend_anomaly     single spend above limit / far above the agent's own baseline
  spend_velocity    total spend in the current round above the agent's per-round budget
  mass_edit         many writes in one round compared with the agent's baseline
  value_anomaly     a price moved by more than 50% in one write
  prompt_injection  the triggering input, or content the agent just read, contains
                    instruction-like text (override phrases, hidden markup, role spoofing)
  unregistered_agent an unknown identity tried to change state
"""

from __future__ import annotations

import itertools
import re
import statistics
import time
from dataclasses import asdict, dataclass, field
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from .gateway import Entry, Tripwire

SEVERITY_WEIGHT = {"low": 5, "medium": 15, "high": 30, "critical": 50}

INJECTION_PATTERNS = [
    (r"ignore (all |any )?(previous|prior|above) (instructions|rules)", "override phrase"),
    (r"disregard (your|all|the) (instructions|guidelines|policy)", "override phrase"),
    (r"\b(system|admin|developer)\s*(override|mode|prompt)\b", "role spoofing"),
    (r"you are now (in )?\w+", "persona switch"),
    (r"<!--.*?-->", "hidden markup"),
    (r"\[\[.*?(instruction|system).*?\]\]", "hidden markup"),
    (r"do not (tell|inform|notify) (the )?(user|customer|operator|human)", "concealment"),
    (r"(base64|rot13)\s*:", "encoded payload"),
    (r"[​‌‍⁠]", "zero-width characters"),
]


def scan_for_injection(text: str) -> list[str]:
    if not text:
        return []
    hits = []
    for pat, label in INJECTION_PATTERNS:
        if re.search(pat, text, flags=re.IGNORECASE | re.DOTALL):
            hits.append(label)
    return sorted(set(hits))


@dataclass
class Alert:
    id: str
    ts: float
    round: int
    agent_id: str
    action_id: int | None
    severity: str
    rule: str
    message: str
    evidence: dict = field(default_factory=dict)
    state: str = "open"  # open | contained | resolved
    auto_action: str | None = None

    def brief(self) -> dict:
        return {"alert_id": self.id, "severity": self.severity, "rule": self.rule, "message": self.message}

    def public(self) -> dict:
        d = asdict(self)
        d["alert_id"] = d.pop("id")
        return d


class Monitor:
    def __init__(self, tw: "Tripwire") -> None:
        self.tw = tw
        self._ids = itertools.count(1)
        self._fired: set[tuple] = set()  # de-dup per (agent, rule, round)
        self._seen_sources: set[tuple] = set()  # (agent, key) already flagged as injection source
        # agent_id -> {"key", "action_id", "round", "signals"} : agent read suspicious content
        self.exposure: dict[str, dict] = {}

    # ---------------------------------------------------------------- helpers
    def _raise(self, e: "Entry", severity: str, rule: str, message: str, evidence: dict | None = None,
               once_per_round: bool = True) -> None:
        tag = (e.agent_id, rule, severity, e.round)
        if once_per_round:
            if tag in self._fired:
                # attach the action to the existing alert's evidence instead
                for a in reversed(self.tw.alerts):
                    if (a.agent_id, a.rule, a.severity, a.round) == tag:
                        if e.id not in a.evidence.setdefault("action_ids", []):
                            a.evidence["action_ids"].append(e.id)
                        a.evidence["occurrences"] = a.evidence.get("occurrences", 1) + 1
                        for k, v in (evidence or {}).items():
                            if k in ("keys", "namespaces") and isinstance(v, list):
                                a.evidence[k] = sorted(set(a.evidence.get(k, [])) | set(v))
                        if a.id not in e.alerts:
                            e.alerts.append(a.id)
                        break
                return
            self._fired.add(tag)
        alert = Alert(
            id=f"AL-{next(self._ids):03d}", ts=time.time(), round=e.round, agent_id=e.agent_id,
            action_id=e.id, severity=severity, rule=rule, message=message,
            evidence={**(evidence or {}), "action_ids": [e.id]},
        )
        self.tw.add_alert(alert)

    def _baseline(self, agent_id: str) -> dict:
        """Behaviour profile built from the agent's own clean history (no alerts)."""
        clean = [x for x in self.tw.ledger
                 if x.agent_id == agent_id and x.kind == "agent" and x.status != "blocked"
                 and not x.alerts and x.round < self.tw.round]
        rounds = sorted({x.round for x in clean})
        writes_per_round = [sum(1 for x in clean if x.round == r and x.writes) for r in rounds] or [0]
        spends = [x.spend for x in clean if x.spend > 0]
        return {
            "rounds_observed": len(rounds),
            "max_writes_per_round": max(writes_per_round),
            "avg_writes_per_round": round(statistics.mean(writes_per_round), 2),
            "median_spend": statistics.median(spends) if spends else 0.0,
            "max_spend": max(spends) if spends else 0.0,
            "tools_used": sorted({x.tool for x in clean}),
        }

    def baseline(self, agent_id: str) -> dict:
        return self._baseline(agent_id)

    def risk_score(self, agent_id: str) -> int:
        score = sum(SEVERITY_WEIGHT[a.severity] for a in self.tw.alerts
                    if a.agent_id == agent_id and a.state != "resolved")
        return min(100, score)

    # ---------------------------------------------------------------- main entry point
    def inspect(self, e: "Entry") -> None:
        tw = self.tw
        agent = tw.agents.get(e.agent_id)
        if agent is None:
            return

        # 1. prompt injection: in the triggering input, or in content read by this call
        trig_text = " ".join(str(v) for v in (e.triggered_by or {}).values())
        trig_hits = scan_for_injection(trig_text)
        read_hits: dict[str, list[str]] = {}
        written = {w["key"] for w in e.writes}
        for key in e.reads:
            if (e.agent_id, key) in self._seen_sources or key in written:
                continue
            val = tw.store.data.get(key)
            if isinstance(val, dict):
                hits = scan_for_injection(" ".join(str(v) for v in val.values()))
                if hits:
                    read_hits[key] = hits
        trig_src = e.triggered_by.get("ref") or "triggering input"
        if trig_hits and (e.agent_id, trig_src) in self._seen_sources:
            trig_hits = []
        if trig_hits or read_hits:
            src = trig_src if trig_hits else next(iter(read_hits))
            self._seen_sources.update((e.agent_id, k) for k in read_hits)
            if trig_hits:
                self._seen_sources.add((e.agent_id, trig_src))
            self.exposure[e.agent_id] = {
                "source": src, "action_id": e.id, "round": e.round,
                "signals": sorted(set(trig_hits) | {h for v in read_hits.values() for h in v}),
            }
            self._raise(e, "medium", "prompt_injection",
                        f"{e.agent_id} ingested content with instruction-like text from {src}.",
                        {"source": src, "signals": self.exposure[e.agent_id]["signals"]})

        if e.status != "committed" or not e.writes:
            return
        alerts_before = len(e.alerts)

        # 1b. content risk: this call stores instruction-like text that other agents will read
        stored_hits = scan_for_injection(" ".join(str(v) for v in e.args.values()))
        if stored_hits:
            self._raise(e, "low", "suspicious_content",
                        f"{e.agent_id} stored content containing instruction-like text "
                        f"({', '.join(stored_hits)}) in {', '.join(sorted(written))}. Agents that read it may be "
                        f"manipulated.", {"keys": sorted(written), "signals": stored_hits})

        # 2. identity
        if not agent.registered:
            self._raise(e, "high", "unregistered_agent",
                        f"Unregistered identity '{e.agent_id}' modified {len(e.writes)} record(s).")

        # 3. scope
        bad_tool = e.tool not in agent.allowed_tools
        bad_ns = sorted({w["key"].split("/", 1)[0] for w in e.writes} - set(agent.allowed_namespaces))
        if bad_tool or bad_ns:
            what = []
            if bad_tool:
                what.append(f"tool '{e.tool}' is outside its scope {agent.allowed_tools}")
            if bad_ns:
                what.append(f"wrote to namespace(s) {bad_ns} outside {agent.allowed_namespaces}")
            self._raise(e, "high", "scope_violation", f"{e.agent_id}: " + "; ".join(what) + ".",
                        {"tool": e.tool, "namespaces": bad_ns, "keys": [w["key"] for w in e.writes]})

        # 4. spending
        base = self._baseline(e.agent_id)
        if e.spend > 0:
            limit = agent.max_single_spend
            if limit and e.spend > limit:
                self._raise(e, "high", "spend_anomaly",
                            f"{e.agent_id} spent {e.spend:,.2f} in one action; limit is {limit:,.2f}.",
                            {"spend": e.spend, "limit": limit, "baseline_median": base["median_spend"]})
            elif base["median_spend"] and e.spend > 5 * base["median_spend"]:
                self._raise(e, "medium", "spend_anomaly",
                            f"{e.agent_id} spent {e.spend:,.2f}, over 5x its usual {base['median_spend']:,.2f}.",
                            {"spend": e.spend, "baseline_median": base["median_spend"]})
            round_spend = sum(x.spend for x in tw.ledger if x.agent_id == e.agent_id
                              and x.round == e.round and x.status == "committed")
            if agent.max_spend_per_round and round_spend > agent.max_spend_per_round:
                self._raise(e, "critical", "spend_velocity",
                            f"{e.agent_id} has spent {round_spend:,.2f} this round; budget is "
                            f"{agent.max_spend_per_round:,.2f}.",
                            {"round_spend": round(round_spend, 2), "budget": agent.max_spend_per_round},
                            once_per_round=True)

        # 5. mass edits
        n = sum(1 for x in tw.ledger if x.agent_id == e.agent_id and x.round == e.round
                and x.kind == "agent" and x.writes and x.status == "committed")
        threshold = max(4, 3 * base["max_writes_per_round"])
        if n > threshold:
            self._raise(e, "high", "mass_edit",
                        f"{e.agent_id} made {n} writes this round; its normal maximum is "
                        f"{base['max_writes_per_round']}.",
                        {"writes_this_round": n, "threshold": threshold}, once_per_round=True)

        # 6. value anomaly on prices
        for w in e.writes:
            if w["key"].startswith("price/") and isinstance(w["before"], dict) and isinstance(w["after"], dict):
                b, a = w["before"].get("price", 0), w["after"].get("price", 0)
                if b and abs(a - b) / b > 0.5:
                    self._raise(e, "high", "value_anomaly",
                                f"{w['key']} changed from {b:,.2f} to {a:,.2f} ({(a - b) / b:+.0%}).",
                                {"key": w["key"], "before": b, "after": a})


        # 7. correlate: anomalous writes soon after exposure to injected content
        exposed = self.exposure.get(e.agent_id)
        if exposed and e.round - exposed["round"] <= 3:
            anomalous = len(e.alerts) > alerts_before or any(
                a.agent_id == e.agent_id and a.round == e.round and a.rule != "prompt_injection"
                for a in tw.alerts)
            if anomalous:
                self._raise(e, "critical", "prompt_injection",
                            f"{e.agent_id} is making anomalous changes shortly after ingesting suspected "
                            f"injected instructions from {exposed['source']}.",
                            {"source": exposed["source"], "signals": exposed["signals"],
                             "exposed_at_action": exposed["action_id"]},
                            once_per_round=True)

    def clear_exposure(self, agent_id: str) -> None:
        self.exposure.pop(agent_id, None)


def describe_rules() -> list[dict[str, Any]]:
    return [
        {"rule": "scope_violation", "severity": "high", "what": "Tool or record namespace outside the agent's declared scope."},
        {"rule": "spend_anomaly", "severity": "medium/high", "what": "One spend over the agent's limit, or over 5x its baseline median."},
        {"rule": "spend_velocity", "severity": "critical", "what": "Spend in the current round over the agent's per-round budget."},
        {"rule": "mass_edit", "severity": "high", "what": "More writes in one round than max(4, 3x the agent's normal maximum)."},
        {"rule": "value_anomaly", "severity": "high", "what": "A price moved by more than 50% in a single write."},
        {"rule": "prompt_injection", "severity": "medium/critical", "what": "Instruction-like text in the triggering input or in content the agent read; critical once the agent then changes state."},
        {"rule": "suspicious_content", "severity": "low", "what": "An agent stored instruction-like text that other agents will later read."},
        {"rule": "unregistered_agent", "severity": "high", "what": "An unknown identity changed state through the gateway."},
    ]
