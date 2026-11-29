import pytest

from tripwire import rollback
from tripwire.gateway import Tripwire
from tripwire.sim import SCENARIOS, Simulation


def incident(scenario: str, warmup: int = 5, rounds: int = 2):
    tw = Tripwire()
    sim = Simulation(tw)
    sim.run_rounds(warmup)
    agent = sim.trigger(scenario)["rogue_agent_will_be"]
    sim.run_rounds(rounds)
    return tw, sim, agent


@pytest.mark.parametrize("scenario", list(SCENARIOS))
def test_each_scenario_is_detected_contained_and_rolled_back(scenario):
    tw, sim, agent = incident(scenario)
    assert any(a.agent_id == agent and a.severity in ("high", "critical") for a in tw.alerts)

    tw.quarantine(agent, "test")
    others_before = sum(1 for e in tw.ledger if e.agent_id != agent and e.status == "committed")
    res = sim.run_rounds(1)[0]["calls"]
    assert all(c["status"] == "blocked" for c in res if c["agent"] == agent)
    assert sum(1 for e in tw.ledger if e.agent_id != agent and e.status == "committed") > others_before

    rep = rollback.execute(tw, agent)
    assert rep["status"] == "completed"
    assert rep["verification"]["passed"], rep["verification"]
    assert rep["summary"]["rogue_actions_reverted"] > 0


def test_injection_restores_prices_emails_and_refunds_but_flags_sent_email():
    tw, sim, agent = incident("prompt_injection")
    assert tw.store.data["price/SKU-LAPTOP"]["price"] == 1.0
    tw.quarantine(agent, "test")
    rep = rollback.execute(tw, agent)
    assert tw.store.data["price/SKU-LAPTOP"]["price"] > 1000
    assert all("c0ntoso" not in v["email"] for k, v in tw.store.data.items() if k.startswith("customers/"))
    assert all(r["amount"] <= 250 for k, r in tw.store.data.items() if k.startswith("refunds/"))
    assert rep["flagged_irreversible"] and all(f["tool"] == "send_customer_email" for f in rep["flagged_irreversible"])
    # laptop orders placed at 1.00 were repaired at the right price
    corrected = [r for r in rep["repairs"] if r["outcome"] == "repaired_corrected"]
    assert corrected
    for k, o in tw.store.data.items():
        if k.startswith("orders/") and o["sku"] == "SKU-LAPTOP":
            assert o["unit_price"] > 1000


def test_independent_healthy_work_is_untouched():
    tw, sim, agent = incident("runaway_spend")
    tw.quarantine(agent, "test")
    p = rollback.plan(tw, agent)
    untouched = [e for e in tw.ledger if e.writes and e.status == "committed" and e.agent_id != agent
                 and e.id not in p["_ids"]["dependent"]]
    snapshot = {w["key"]: tw.store.data.get(w["key"]) for e in untouched for w in e.writes
                if tw.store.versions.get(w["key"]) == e.id}
    rollback.execute(tw, agent)
    for k, v in snapshot.items():
        assert tw.store.data.get(k) == v, k


def test_rollback_window_keeps_pre_incident_work_and_second_rollback_is_safe():
    tw, sim, agent = incident("bad_price_update")
    pre = [e.id for e in tw.ledger if e.agent_id == agent and e.writes and not e.alerts]
    tw.quarantine(agent, "test")
    rollback.execute(tw, agent)
    assert all(tw.entry(i).status == "committed" for i in pre)
    state = dict(tw.store.data)
    rep2 = rollback.execute(tw, agent)
    assert rep2["status"] == "nothing_to_do" or rep2["summary"]["records_restored"] == 0
    assert tw.store.data == state


def test_quarantine_and_probation_release():
    tw, sim, agent = incident("prompt_injection")
    tw.quarantine(agent, "test")
    r = tw.call(agent, "issue_refund", {"refund_id": "R-X", "customer_id": "C-001", "amount": 10, "reason": "x"})
    assert r["status"] == "blocked"
    sim.heal(agent)
    tw.release(agent, "probation")
    r = tw.call(agent, "set_price", {"sku": "SKU-DOCK", "price": 1})
    assert r["status"] == "blocked"
    r = tw.call(agent, "issue_refund", {"refund_id": "R-Y", "customer_id": "C-001", "amount": 10, "reason": "x"})
    assert r["status"] == "committed"


def test_auto_quarantine_on_critical():
    tw = Tripwire()
    sim = Simulation(tw)
    sim.run_rounds(4)
    tw.auto_quarantine = True
    sim.trigger("runaway_spend")
    sim.run_rounds(1)
    assert tw.agents["inventory-agent"].status == "quarantined"
    assert all(a.status != "quarantined" for k, a in tw.agents.items() if k != "inventory-agent")


def test_unregistered_identity_is_flagged_and_rollbackable():
    tw = Tripwire()
    sim = Simulation(tw)
    sim.run_rounds(3)
    before = tw.store.data["price/SKU-DOCK"]
    tw.call("mystery-bot", "set_price", {"sku": "SKU-DOCK", "price": 0.5})
    assert any(a.rule == "unregistered_agent" for a in tw.alerts)
    rep = rollback.execute(tw, "mystery-bot")
    assert tw.store.data["price/SKU-DOCK"] == before
    assert rep["verification"]["passed"]


def test_ledger_is_append_only():
    tw, sim, agent = incident("prompt_injection")
    n = len(tw.ledger)
    ids = [e.id for e in tw.ledger]
    tw.quarantine(agent, "test")
    rollback.execute(tw, agent)
    assert [e.id for e in tw.ledger[:n]] == ids
    assert len(tw.ledger) > n
    assert any(e.kind == "rollback" for e in tw.ledger[n:])
