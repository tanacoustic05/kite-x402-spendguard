# GRAPH-SPEC — kite-x402-spendguard SERV Graph

- **Spec version:** 0.1.0
- **Status:** Normative. `src/x402_spendguard.py` implements this spec; the spec does not follow the code.
- **Graph style:** SERV Graph, BRAID-style bounded reasoning graph.

The key words MUST, MUST NOT, SHOULD, and MAY are to be interpreted as described in RFC 2119.

## 1. Scope

This document defines the complete, closed decision graph that every x402 payment intent
must traverse before value moves on **Kite testnet**. It specifies:

- the typed input (`SpendRequest`) and typed output (`Decision`) of the graph;
- the fixed set of nodes and edges, including guard conditions;
- the bounded retry loop and its exact bound;
- the terminal states and their machine-readable reasons;
- the invariants any conforming implementation MUST hold.

Out of scope for v0: wallet execution, key handling, RPC transport, concurrency control of
the caller, and any network I/O. The graph **decides**; the caller **executes**. The graph
cannot invent nodes or edges at runtime — an agent under prompt injection or a buggy retry
loop can only ever walk edges that were reviewed in this file.

## 2. Typed interface

### 2.1 Input: `SpendRequest`

| Field | Type | Constraints | Notes |
|---|---|---|---|
| `payee` | `str` | hex address, non-empty | Destination of the payment. README's informal label `payto` corresponds to this field. |
| `amount_wei` | `int` | `>= 0` | Amount in wei. README's informal label `amount` corresponds to this field. |
| `token` | `str` | non-empty asset identifier | Asset being spent (e.g. `"USDC"`). The README's informal `resource` label is request metadata, not a `SpendRequest` field in v0. |
| `nonce` | `str` | non-empty, unique per session | Replay-detection key; each session consumes nonces exactly once. |
| `ts` | `int` | Unix seconds | Request timestamp; checked against the receipt-freshness window. |

A `SpendRequest` with any field missing, wrongly typed, or violating its constraints is
**invalid**; the graph routes it to `FAIL` (see §5, `invalid_request`). It never reaches
the policy guards.

### 2.2 Secondary input: policy (session-scoped)

The guards evaluate against policy configuration supplied by the caller:

| Field | Type | Notes |
|---|---|---|
| `allowlist` | `set[str]` | Vetted payee addresses. |
| `per_tx_cap_wei` | `int` | Hard ceiling for a single payment. |
| `session_budget_wei` | `int` | Hard bound on cumulative spend per run. |
| `seen_nonces` | `set[str]` | Nonces already consumed this session. |
| `now` | `int` | Current Unix seconds, passed explicitly so checks stay pure. |
| `ts_window_s` | `int` | Receipt-freshness window. |

Policy is **configuration-shaped, never credential-shaped** — caps, allowlists, budgets. No
keys, no endpoints, no tokens.

### 2.3 Output: `Decision`

Every graph run produces exactly one `Decision`:

| Field | Type | Constraints |
|---|---|---|
| `verdict` | `str` | One of `APPROVE`, `DENY`, `FAIL`. No other values exist. |
| `reason` | `str` | Machine-readable token from the reason registry (§5). Always present; `APPROVE` uses `payment_confirmed`. |
| `checks` | `list[CheckResult]` | One entry per check evaluated, in graph order. |

`CheckResult` is `{id: str, passed: bool, detail: str}` over the canonical check IDs in §4.

Conforming implementations SHOULD also emit `remaining_budget` for logging, per the README.
Both allow and deny paths produce structured, loggable results; nothing is reported as a
bare boolean.

## 3. Node graph

The diagram below is the authoritative topology and MUST match the README byte-for-byte.
Node IDs (`REQ`, `PARSE`, `G1`, `G2`, `G3`, `ACT`, `VERIFY`, `G4`, `RETRY`, `RECORD`,
`DENY1`, `DENY2`, `DENY3`, `FAIL`, `APPROVE`) are normative.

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

### 3.1 Node semantics

| Node | Kind | Semantics |
|---|---|---|
| `REQ` | entry | Read the incoming x402 payment intent. |
| `PARSE` | process | **Validate fields**: normalize the request and enforce the `SpendRequest` schema (§2.1). Invalid input exits via `FAIL(invalid_request)`. |
| `G1` | guard | **Payee allowlist**: `payee in allowlist`. Fail → `DENY1`. |
| `G2` | guard | **Per-tx cap**: `amount_wei <= per_tx_cap_wei`. Fail → `DENY2`. |
| `G3` | guard | **Session budget**: `session spend + amount_wei <= session_budget_wei`. Fail → `DENY3`. |
| `ACT` | effect | Authorize the payment (hand off to the caller; no execution in v0). |
| `VERIFY` | process | **Receipt verify** (deterministic, offline). Evaluates three sub-checks: **scheme is x402**, **nonce replay** (receipt nonce not in `seen_nonces`), **ts window** (receipt timestamp within `ts_window_s` of `now`). |
| `G4` | guard | **Receipt valid?** True only if all three `VERIFY` sub-checks pass. |
| `RETRY` | bounded loop | **Shadow verify re-check**: one bounded re-evaluation of `VERIFY` per retry. Max 2 (§4). |
| `RECORD` | effect | Append the verified receipt, decrement session budget. |
| `DENY1` / `DENY2` / `DENY3` | terminal | `DENY` with reason `payee_not_allowed` / `cap_exceeded` / `budget_exhausted`. |
| `FAIL` | terminal | `FAIL` with reason `invalid_request` or `receipt_unverifiable`. A failed receipt is **never** counted as a success and never decrements budget. |
| `APPROVE` | terminal | `APPROVE` — payment confirmed with a verified receipt. |

### 3.2 Canonical check IDs

| ID | Stage | Node |
|---|---|---|
| `REQ_SCHEMA` | field validation | `PARSE` |
| `PAYEE_ALLOWLIST` | policy | `G1` |
| `PER_TX_CAP` | policy | `G2` |
| `SESSION_BUDGET` | policy | `G3` |
| `RECEIPT_SCHEME_X402` | receipt | `VERIFY` |
| `RECEIPT_NONCE_REPLAY` | receipt | `VERIFY` |
| `RECEIPT_TS_WINDOW` | receipt | `VERIFY` |

On early exit, checks downstream of the failing guard MUST NOT be reported as passed or
failed; they are absent from `checks` (or reported as `skipped` with `passed: false` and
`detail: "not reached"` — pick one and apply it uniformly).

## 4. Bounded loop

The only cycle in the graph is `VERIFY → G4 → RETRY → VERIFY`.

- The initial `VERIFY` evaluation is attempt 1 and is not a retry.
- The `G4 -- "no"` edge MAY be taken at most **2** times (max 2 re-checks).
- Total `VERIFY` evaluations per request MUST be `<= 3`.
- When the bound is reached, the `RETRY -- "exhausted"` edge is mandatory:
  `FAIL(receipt_unverifiable)`.
- No other node may loop, jump, or be re-entered. There is no fallback path, no
  "try another payee" edge, no implicit approval on retry exhaustion.

## 5. Terminals and reason registry

| Verdict | Reason token | Reached via |
|---|---|---|
| `APPROVE` | `payment_confirmed` | `RECORD` (all guards passed, receipt verified) |
| `DENY` | `payee_not_allowed` | `G1` no |
| `DENY` | `cap_exceeded` | `G2` no |
| `DENY` | `budget_exhausted` | `G3` no |
| `FAIL` | `invalid_request` | `PARSE` (schema violation) |
| `FAIL` | `receipt_unverifiable` | `G4` no with retries exhausted |

Reason tokens are closed: implementations MUST NOT emit tokens outside this registry.
Free-form detail belongs in `CheckResult.detail`, never in `reason`.

## 6. Invariants

A conforming implementation MUST satisfy all of the following:

1. **Pure functions.** All checks are deterministic functions of their explicit inputs;
   no hidden state, no ambient reads. Time (`now`) and session state (`seen_nonces`,
   session spend) are passed in, not fetched.
2. **No network in v0.** The default code path performs no I/O beyond local calls.
   Receipt verification is offline: a receipt either checks out against the recorded
   payment parameters or it does not.
3. **Standard library only.** No third-party dependencies.
4. **Closed topology.** The set of nodes and edges is exactly §3. No edge may be added,
   removed, or reweighted at runtime.
5. **Fail-closed.** Unknown states, malformed input, and unverifiable receipts terminate
   in `FAIL`, never in a silent `APPROVE`.
6. **Typed terminals.** Every run ends in exactly one typed terminal with a registry
   reason; there is no partial or boolean-only outcome.
7. **Bounded work.** Total node visits per request are bounded (≤ 3 `VERIFY`
   evaluations, ≤ 2 retries); the graph cannot spin.
8. **Library first.** No wallet, no keys, no RPC in the guard. It decides; the caller
   executes.

## 7. Versioning and change control

- This document is version **0.1.0**.
- Any change to nodes, edges, guard conditions, the retry bound, the reason registry, or
  the `SpendRequest`/`Decision` schemas is a **breaking** change and MUST bump the spec
  major or minor version and update the README diagram in the same commit.
- Additions that do not alter existing semantics (new check detail strings, prose
  clarifications) MAY bump the patch version.
- The code implements the spec, not the other way around: a mismatch is a bug in the
  code, resolved by changing the code unless the spec itself is wrong — in which case the
  spec changes first, with a version bump, before the code does.
