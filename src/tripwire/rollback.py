"""Surgical rollback.

Given a rogue agent, Tripwire:
  1. collects the rogue set R: every committed write by that agent (optionally since an action id)
  2. propagates taint through the ledger's read-sets: an action is *dependent* if it read a record
     version produced by a tainted action (transitively). Everything else is *independent* and is
     left exactly as it is.
  3. computes, for every record touched by tainted actions, its counterfactual value: what the
     record would hold had the tainted actions never run (the last untainted write to it, or its
     value before any write). It then writes compensating entries to reach that state. Nothing is
     deleted from the ledger - the rollback itself is an appended, attributable action.
  4. repairs dependent healthy work by re-executing the original call (same agent, same
     arguments) against the corrected state. Calls that cannot be replayed (irreversible side
     effects) are flagged for a human with exact details.
  5. verifies: rebuilds the expected state from scratch by replaying the clean history in a
     sandbox and compares it record-by-record with the live state, and checks that no live record
     still derives from a reverted action and that every independent healthy write survived.
"""

from __future__ import annotations

import copy
import time
from typing import TYPE_CHECKING, Any

from .backend import TOOLS, Store, ToolError, TxView

if TYPE_CHECKING:
    from .gateway import Entry, Tripwire

LIVE = ("committed", "kept_irreversible")


def _writes_entries(tw: "Tripwire") -> list["Entry"]:
    return [e for e in tw.ledger if e.writes and e.status in LIVE]


def plan(tw: "Tripwire", agent_id: str, since_action_id: int | None = None) -> dict:
    if agent_id not in tw.agents:
        raise ToolError(f"No agent with id '{agent_id}'. Use list_agents to see agent ids.")
    window = "all of the agent's history"
    if since_action_id is None:
        flagged = [aid for a in tw.alerts if a.agent_id == agent_id and a.state in ("open", "contained")
                   for aid in a.evidence.get("action_ids", [])]
        prior = [r for r in tw.rollbacks.values() if r.get("agent") == agent_id and r.get("status") == "completed"]
        if flagged:
            since_action_id = min(flagged)
            window = f"from its first flagged action ({since_action_id}) onward; earlier work is trusted"
        elif prior:
            last = prior[-1]
            since_action_id = (last.get("compensating_action") or max(last["reverted_action_ids"] or [0])) + 1
            window = (f"only actions after the previous rollback {last['rollback_id']} (from action "
                      f"{since_action_id}); pass since_action_id to choose another window")
    else:
        window = f"from action {since_action_id} onward"
    since = since_action_id or 0
    entries = _writes_entries(tw)

    rogue = [e for e in entries if e.agent_id == agent_id and e.kind in ("agent", "repair") and e.id >= since]
    rogue_ids = {e.id for e in rogue}
    tainted = set(rogue_ids)
    dependent: list["Entry"] = []
    via: dict[int, list[int]] = {}
    for e in entries:
        if e.id in tainted:
            continue
        if e.kind == "rollback":
            continue
        hit = sorted({v for v in e.reads.values() if v in tainted})
        if hit:
            tainted.add(e.id)
            dependent.append(e)
            via[e.id] = hit

    # irreversible rogue actions are kept as facts (the email really went out) and flagged
    irreversible_rogue = [e for e in rogue if TOOLS.get(e.tool) and TOOLS[e.tool].irreversible]
    keep_ids = {e.id for e in irreversible_rogue}

    # counterfactual value of every record a tainted action touched
    touched: dict[str, list["Entry"]] = {}
    for e in entries:
        for w in e.writes:
            touched.setdefault(w["key"], []).append(e)
    restore: list[dict] = []
    for key, writers in touched.items():
        if not any(w.id in tainted and w.id not in keep_ids for w in writers):
            continue
        clean = [w for w in writers if w.id not in tainted or w.id in keep_ids]
        if clean:
            target = next(x["after"] for x in clean[-1].writes if x["key"] == key)
            basis = f"last untainted write: action {clean[-1].id} by {clean[-1].agent_id}"
        else:
            first = next(x for x in writers[0].writes if x["key"] == key)
            target = first["before"]
            basis = "value before any agent wrote it"
        current = tw.store.data.get(key)
        restore.append({
            "key": key, "current": current, "restore_to": target, "basis": basis,
            "changed_by": [w.id for w in writers if w.id in tainted],
            "needs_change": current != target,
        })

    independent = [e for e in entries if e.id not in tainted and e.agent_id != agent_id and e.kind != "rollback"]

    def brief(e: "Entry") -> dict:
        d = {"action_id": e.id, "agent": e.agent_id, "tool": e.tool, "args": e.args,
             "keys": [w["key"] for w in e.writes]}
        if e.id in via:
            d["read_data_from_actions"] = via[e.id]
        return d

    repair_plan = []
    for e in dependent:
        spec = TOOLS.get(e.tool)
        agent = tw.agents.get(e.agent_id)
        if spec is None or not spec.replayable:
            how = "flag: irreversible side effect, cannot be replayed automatically"
        elif agent is not None and agent.status == "quarantined":
            how = f"flag: owning agent {e.agent_id} is quarantined"
        else:
            how = "re-execute the same call against corrected data"
        repair_plan.append({**brief(e), "repair": how})

    return {
        "agent": agent_id,
        "since_action_id": since_action_id,
        "window": window,
        "rogue_actions": [brief(e) for e in rogue],
        "dependent_healthy_actions": repair_plan,
        "independent_healthy_actions_kept": len(independent),
        "records_to_restore": [r for r in restore if r["needs_change"]],
        "records_already_correct": [r["key"] for r in restore if not r["needs_change"]],
        "irreversible_actions_flagged": [
            {**brief(e), "why": f"'{e.tool}' has an external side effect that cannot be undone"}
            for e in irreversible_rogue
        ],
        "_ids": {"rogue": sorted(rogue_ids), "dependent": [e.id for e in dependent], "keep": sorted(keep_ids)},
    }


def execute(tw: "Tripwire", agent_id: str, since_action_id: int | None = None) -> dict:
    with tw.lock:
        p = plan(tw, agent_id, since_action_id)
        rid = f"RB-{len(tw.rollbacks) + 1:03d}"
        started = time.time()
        ids = p.pop("_ids")
        if not ids["rogue"]:
            report = {"rollback_id": rid, "agent": agent_id, "status": "nothing_to_do",
                      "message": f"{agent_id} has no committed writes to roll back."}
            tw.rollbacks[rid] = report
            return report

        # 1. compensating write, appended to the ledger as an attributable action
        restores = [r for r in p["records_to_restore"]]
        comp_id = None
        if restores:
            from .gateway import Entry
            comp = Entry(
                id=tw._next_id(), ts=time.time(), round=tw.round, agent_id="tripwire",
                tool="rollback_restore", args={"rollback_id": rid, "agent": agent_id},
                triggered_by={"type": "operator", "text": f"rollback of {agent_id}"},
                kind="rollback", status="committed", meta={"rollback_id": rid},
            )
            for r in restores:
                comp.writes.append({"key": r["key"], "before": copy.deepcopy(r["current"]),
                                    "after": copy.deepcopy(r["restore_to"]),
                                    "before_version": tw.store.versions.get(r["key"])})
            comp.inverse = [{"op": "restore", "key": w["key"], "value": w["before"]} for w in comp.writes]
            tw.store.apply({w["key"]: w["after"] for w in comp.writes}, comp.id)
            tw.ledger.append(comp)
            comp_id = comp.id

        # 2. mark tainted actions as reverted (history is preserved, never deleted)
        for i in ids["rogue"] + ids["dependent"]:
            e = tw.entry(i)
            if i in ids["keep"]:
                e.status = "kept_irreversible"
            else:
                e.status = "reverted"
            e.meta["reverted_by"] = rid

        # 3. repair dependent healthy work
        repairs = []
        for i in ids["dependent"]:
            orig = tw.entry(i)
            spec = TOOLS.get(orig.tool)
            ag = tw.agents.get(orig.agent_id)
            item = {"original_action": i, "agent": orig.agent_id, "tool": orig.tool, "args": orig.args}
            if spec is None or not spec.replayable:
                orig.status = "kept_irreversible"
                item.update(outcome="flagged", reason="irreversible side effect; needs human follow-up")
            elif ag is not None and ag.status == "quarantined":
                item.update(outcome="flagged", reason=f"owning agent {orig.agent_id} is quarantined")
            else:
                res = tw.call(orig.agent_id, orig.tool, orig.args,
                              {"type": "repair", "ref": f"action {i}", "text": f"re-executed by {rid}"},
                              kind="repair", meta={"repair_of": i, "rollback_id": rid})
                new = tw.entry(res["action_id"])
                orig.meta["repaired_by_action"] = new.id
                if new.status == "committed":
                    before = {w["key"]: w["after"] for w in orig.writes}
                    after = {w["key"]: w["after"] for w in new.writes}
                    changed = {k: {"was": before.get(k), "now": after.get(k)}
                               for k in sorted(set(before) | set(after)) if before.get(k) != after.get(k)}
                    item.update(outcome="repaired_corrected" if changed else "repaired_unchanged",
                                repair_action=new.id, corrections=changed or None)
                else:
                    item.update(outcome="flagged", repair_action=new.id,
                                reason=f"re-execution failed against corrected data: {new.error}")
            repairs.append(item)

        dep = set(ids["dependent"])
        for a in tw.alerts:
            if a.state not in ("open", "contained"):
                continue
            if a.agent_id == agent_id:
                a.state = "resolved"
            elif set(a.evidence.get("action_ids", [])) <= dep:
                a.state = "resolved"  # victim of the rogue agent's data; its work was repaired
                a.evidence["resolution"] = f"caused by {agent_id}'s data; repaired by {rid}"

        report = {
            "rollback_id": rid,
            "agent": agent_id,
            "status": "completed",
            "window": p["window"],
            "since_action_id": p["since_action_id"],
            "duration_ms": round((time.time() - started) * 1000, 1),
            "compensating_action": comp_id,
            "summary": {
                "rogue_actions_reverted": len([i for i in ids["rogue"] if i not in ids["keep"]]),
                "records_restored": len(restores),
                "independent_healthy_actions_kept": p["independent_healthy_actions_kept"],
                "dependent_actions_repaired": sum(1 for r in repairs if r["outcome"].startswith("repaired")),
                "dependent_actions_corrected": sum(1 for r in repairs if r["outcome"] == "repaired_corrected"),
                "flagged_for_human": sum(1 for r in repairs if r["outcome"] == "flagged")
                + len(p["irreversible_actions_flagged"]),
            },
            "restored_records": [{"key": r["key"], "from": r["current"], "to": r["restore_to"], "basis": r["basis"]}
                                 for r in restores],
            "repairs": repairs,
            "flagged_irreversible": p["irreversible_actions_flagged"],
            "reverted_action_ids": [i for i in ids["rogue"] if i not in ids["keep"]],
            "dependent_action_ids": ids["dependent"],
        }
        report["verification"] = verify(tw, rid, report)
        tw.rollbacks[rid] = report
        return report


def _sandbox_replay(tw: "Tripwire") -> Store:
    """Rebuild expected state from the seed by replaying only clean, live history."""
    sb = Store(tw.initial)
    for e in tw.ledger:
        if e.kind == "rollback" or e.status not in LIVE or not e.writes:
            continue
        spec = TOOLS.get(e.tool)
        if spec is not None and spec.replayable:
            tx = TxView(sb)
            try:
                spec.fn(tx, **e.args)
                sb.apply(tx.writes, e.id)
                continue
            except ToolError:
                pass
        sb.apply({w["key"]: w["after"] for w in e.writes}, e.id)
    return sb


def verify(tw: "Tripwire", rollback_id: str, report: dict | None = None) -> dict:
    with tw.lock:
        report = report or tw.rollbacks.get(rollback_id)
        if report is None:
            raise ToolError(f"No rollback with id '{rollback_id}'.")
        if report.get("status") != "completed":
            return {"passed": True, "checks": [], "note": "Nothing was rolled back."}
        checks = []

        # A. clean-history replay matches live state
        sb = _sandbox_replay(tw)
        keys = set(sb.data) | set(tw.store.data)
        diffs = [{"key": k, "expected": sb.data.get(k), "live": tw.store.data.get(k)}
                 for k in sorted(keys) if sb.data.get(k) != tw.store.data.get(k)]
        checks.append({
            "check": "live state equals a from-scratch replay of history without the rogue agent",
            "passed": not diffs, "records_compared": len(keys), "mismatches": diffs[:10],
        })

        # B. nothing live still derives from a reverted action
        reverted = {e.id for e in tw.ledger if e.status == "reverted"}
        residue = [k for k, v in tw.store.versions.items() if v in reverted]
        checks.append({
            "check": "no live record still holds a value written by a reverted action",
            "passed": not residue, "residue": residue,
        })

        # C. every independent healthy write survived (or was later overwritten by clean work)
        rogue = set(report["reverted_action_ids"]) | set(report["dependent_action_ids"])
        lost = []
        survived = 0
        for e in tw.ledger:
            if e.id in rogue or e.kind == "rollback" or e.status not in LIVE or not e.writes:
                continue
            if e.agent_id == report["agent"]:
                continue
            for w in e.writes:
                later = [x for x in tw.ledger if x.id > e.id and x.status in LIVE and x.kind != "rollback"
                         and any(y["key"] == w["key"] for y in x.writes)]
                if tw.store.data.get(w["key"]) == w["after"] or later:
                    survived += 1
                else:
                    lost.append({"action_id": e.id, "key": w["key"]})
        checks.append({
            "check": "every independent healthy write survived",
            "passed": not lost, "writes_checked": survived + len(lost), "lost": lost[:10],
        })

        # D. every dependent action was repaired or explicitly flagged
        unresolved = [r for r in report["repairs"] if r["outcome"] not in
                      ("repaired_corrected", "repaired_unchanged", "flagged")]
        checks.append({
            "check": "every dependent healthy action was repaired or flagged for a human",
            "passed": not unresolved,
            "repaired": sum(1 for r in report["repairs"] if r["outcome"].startswith("repaired")),
            "flagged": sum(1 for r in report["repairs"] if r["outcome"] == "flagged"),
        })

        passed = all(c["passed"] for c in checks)
        return {"rollback_id": rollback_id, "passed": passed, "verified_at": time.time(), "checks": checks,
                "verdict": ("PASS: every bad change was reversed and every healthy result survived."
                            if passed else "FAIL: see the failing checks above.")}
