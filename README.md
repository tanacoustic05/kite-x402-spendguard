# kite-x402-spendguard

x402 spend-guard for autonomous agent payments on **Kite testnet**. Every payment an agent wants to make passes through one small, inspectable decision graph before any value moves.

## What / Why

Autonomous agents that pay for APIs with x402 (HTTP 402 + payment header) can loop, retry, or be pointed at hostile or unknown resources. kite-x402-spendguard sits between the agent's payment intent and the wallet and enforces hard bounds:

- **Payee allowlist** - payments only to known, vetted addresses.
- **Per-transaction cap** - no single payment above a fixed ceiling.
- **Session budget** - cumulative spend per run cannot exceed a hard bound.
- **Receipt verification** - a payment only counts as done when its x402 receipt verifies; unverifiable receipts are failures, never silent successes.

The decision flow is defined as a **SERV Graph**: a bounded reasoning graph in the BRAID style. Fixed nodes, fixed edges, bounded loops (retry counts are explicit), and every terminal state is typed - `APPROVE` (with a verified receipt), `DENY` (with a machine-readable reason), or `FAIL`. The graph cannot invent new edges at runtime, which is the point: an agent under prompt injection or a buggy retry loop can only ever walk edges that were reviewed.

## Decision flow (SERV Graph, BRAID style)

```mermaid
flowchart TD
    REQ["x402 payment intent<br/>(resource, amount, payto)"] --> PARSE["Normalize request"]
    PARSE --> G1{"Guard 1:<br/>payto allowlisted?"}
    G1 -- "no" --> DENY1["DENY: payee_not_allowed"]
    G1 -- "yes" --> G2{"Guard 2:<br/>amount <= per-tx cap?"}
    G2 -- "no" --> DENY2["DENY: cap_exceeded"]
    G2 -- "yes" --> G3{"Guard 3:<br/>session spend + amount <= budget?"}
    G3 -- "no" --> DENY3["DENY: budget_exhausted"]
    G3 -- "yes" --> ACT["Authorize payment"]
    ACT --> VERIFY["Verify x402 receipt"]
    VERIFY --> G4{"Receipt valid?"}
    G4 -- "no" --> RETRY["Re-check<br/>(bounded: max 2)"]
    RETRY -- "retries left" --> VERIFY
    RETRY -- "exhausted" --> FAIL["FAIL: receipt_unverifiable<br/>(not counted as success)"]
    G4 -- "yes" --> RECORD["Append receipt,<br/>decrement budget"]
    RECORD --> APPROVE["APPROVE: payment confirmed"]
```

## Architecture

| Path | Role |
|---|---|
| `graphs/GRAPH-SPEC.md` | Normative graph definition: nodes, guard conditions, edges, terminal states, loop bounds. The code implements the spec, not the other way around. |
| `src/x402_spendguard.py` | Pure-Python implementation: policy evaluation (allowlist, caps, budget) plus receipt verification. Standard library only - no third-party dependencies, no network access in the default path. |

Design rules:

- The guard is a **library first**: no wallet, no keys, no RPC. It decides; the caller executes.
- Both allow and deny paths produce structured, loggable results (`decision`, `reason`, `remaining_budget`).
- Receipt verification is deterministic and offline - a receipt either checks out against the recorded payment parameters or it does not.

## Quickstart

```bash
python src/x402_spendguard.py --selftest
```

Runs the built-in self-test: synthetic x402 payment requests driven through the graph, covering the approve path, each deny guard, and the receipt-failure path. No network access, no wallet, no keys required.

## Roadmap

- [ ] **Kite RPC adapter** - submit payments and poll receipts against Kite testnet RPC behind the same decision interface.
- [ ] **x402 client wiring** - plug the guard into an x402-enabled HTTP client as a pre-payment middleware hook.
- [ ] **pytest suite** - replace the inline `--selftest` with a parametrized test suite and CI.

## Repository hygiene

This repo contains **no secrets**: no private keys, no credentialed endpoints, no API tokens. Configuration is policy-shaped (caps, allowlists, budgets), never credential-shaped. Do not commit `.env` files or wallet material.

## License

MIT - see [LICENSE](LICENSE).
