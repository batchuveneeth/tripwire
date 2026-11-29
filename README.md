# Tripwire — Identity, Containment and Surgical Rollback for Multi-Agent Systems

SEED Hackathon 2026 · Sub-theme 03: **The Kill Switch**

When one agent in a team goes rogue (prompt injection, a bug, runaway spending), operators usually can't
say *what changed, which agent changed it, or how to undo it* without throwing away everyone else's good
work. Tripwire is a gateway that sits in front of an agent network. The agents don't change: every tool
call goes through Tripwire instead.

| Capability | How it works |
|---|---|
| **Identity** | Every call is stamped with the calling agent and the input that triggered it (document, ticket, schedule, checkout…). Unknown identities are admitted under a zero-trust profile and flagged. |
| **Append-only ledger** | Every call is recorded, including reads, blocked calls and failures. Each write stores its before/after state, the record versions it read, and its inverse operation. Rollbacks and repairs are appended too. Nothing is ever deleted. |
| **Behavioural monitor** | Flags out-of-scope tools and namespaces, single spends over the limit, spend velocity, mass edits against the agent's own baseline, price anomalies, and prompt injection (instruction-like text in inputs the agent read, escalated to critical when the agent then makes anomalous changes). |
| **Containment** | Quarantines one agent at the gateway while the others keep working. Optional auto-quarantine on critical alerts. Release on *probation*, where out-of-scope tools stay blocked. |
| **Surgical rollback** | Reverts only the rogue agent's writes from its first flagged action onward. Taint propagates through the read-sets: healthy work that read corrupted data is **repaired by re-executing the same call** against corrected data, and independent healthy work is left untouched. Irreversible side effects (an email that was sent) are flagged for a human. |
| **Verification** | Every rollback rebuilds the expected state from scratch by replaying the clean history in a sandbox and compares it with the live state record by record. It also checks that no reverted value is still live and that every independent healthy write survived. |

## The demo world

"Northwind Supply" is an online store run by six agents: intake, support, catalog (pricing), sales,
inventory and billing. It runs deterministically, so every demo can be repeated. There are three incident scenarios:

- `prompt_injection`: a customer ticket hides instructions in an HTML comment. The support agent obeys them. It sets the laptop price to $1 (out of scope), issues $900 refunds, rewrites every customer's email to an attacker address, and emails customers. Sales keeps selling $1 laptops and billing invoices them.
- `runaway_spend`: the inventory agent buys 400 units of everything every round.
- `bad_price_update`: the catalog agent divides every price by 100.

## MCP endpoint

Streamable HTTP at `/mcp`. No login, key or token. A live read-only dashboard is served at `/`.

| Job | Tools |
|---|---|
| Watch | `get_system_health`, `list_agents`, `get_agent`, `get_action_log`, `get_action`, `trace_record`, `get_record`, `list_records`, `get_business_summary` |
| Alerts | `get_alerts`, `resolve_alert` |
| Drive the network | `run_agents`, `list_scenarios`, `trigger_incident`, `list_backend_tools`, `agent_call_tool` (act as any agent through the gateway) |
| Contain & recover | `quarantine_agent`, `preview_rollback`, `rollback_agent`, `verify_rollback`, `get_rollback_report`, `release_agent`, `set_auto_quarantine` |
| Testing | `reset_demo_data` |

Suggested script for an AI assistant: *"Show me the agent network. Trigger the prompt_injection
incident. What happened and who did it? Quarantine the rogue agent and show me the others keep working.
Preview, then roll back its changes. Did verification pass? Let it back in on probation."*

## Run locally

```bash
uv sync
uv run tripwire                     # http://localhost:8000/mcp  and dashboard at http://localhost:8000/
uv run pytest                       # unit tests
uv run python scripts/smoke_test.py http://localhost:8000/mcp      # full incident over MCP
uv run python scripts/all_tools_test.py http://localhost:8000/mcp  # every tool, good + bad inputs
npx @modelcontextprotocol/inspector  # optional: connect to the URL above with "Streamable HTTP"
```

## Deploy

Use any host that runs a Docker container and stays awake. Run **one instance**, because state lives in memory and every client shares it.

- **Render**: New → Blueprint → this repo (uses `render.yaml`). Use a paid "starter" instance, because the free one sleeps.
- **Railway / Fly.io / Google Cloud Run (min-instances=1, max-instances=1)**: deploy the `Dockerfile`. The app listens on `$PORT`.

Check it with `curl https://<your-host>/healthz`, then connect an assistant to `https://<your-host>/mcp`.

## Layout

```
src/tripwire/backend.py    business tools + key/value store (the system agents act on)
src/tripwire/gateway.py    identity stamping, append-only ledger, quarantine/release
src/tripwire/monitor.py    behavioural detectors and alerting
src/tripwire/rollback.py   taint analysis, counterfactual restore, repair-by-replay, verification
src/tripwire/sim.py        six simulated agents and the incident scenarios
src/tripwire/server.py     MCP tools (Streamable HTTP) + dashboard routes
```

## Honest limits

- Repairs re-execute healthy calls with the same arguments. An agent that would have decided *differently* given correct data (for example, not ordering at all) can't be modelled this way. Those cases are left to human review.
- Dependency tracking works at the record level, so it over-approximates. Some repaired actions come back "unchanged", and the report says so.
- The agents are simulated, so judges can trigger incidents on demand. The gateway API (`Tripwire.call(agent_id, tool, args, triggered_by)`) is the integration point for real agents.
