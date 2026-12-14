#!/usr/bin/env python3
"""x402_spendguard — SERV/BRAID spend-decision graph for x402 payments.

Normative implementation of ``graphs/GRAPH-SPEC.md`` version 0.1.0. The code
implements the spec; the spec does not follow the code (§7).

Topology (§3, closed — no edge may be added, removed, or reweighted at runtime):

    REQ --> PARSE --> G1 --> G2 --> G3 --> ACT --> VERIFY --> G4
            |          |      |      |              |       |
            v          v      v      v              |       +-- yes --> RECORD --> APPROVE
         FAIL      DENY1  DENY2  DENY3             |       +-- no ---> RETRY (max 2)
      (invalid_request)                                |                       |
                                                       +------ re-check -------+
                                                               | exhausted
                                                               v
                                                             FAIL (receipt_unverifiable)

Guarantees (§6):
  1. Pure functions — ``now``, ``seen_nonces`` and session spend are passed in,
     never fetched. ``evaluate`` mutates nothing.
  2. No network — receipt verification is offline and deterministic.
  3. Standard library only.
  4. Closed topology — the node/edge set is exactly §3 of the spec.
  5. Fail-closed — malformed input, malformed policy and unverifiable receipts
     terminate in ``FAIL`` or ``DENY``, never a silent ``APPROVE``.
  6. Typed terminals — every run yields one ``Decision`` with a reason token
     from the closed registry (§5).
  7. Bounded work — at most ``MAX_VERIFY_EVALUATIONS`` (3) VERIFY evaluations,
     i.e. at most ``MAX_RETRIES`` (2) re-checks; the graph cannot spin.
  8. Library first — no wallet, no keys, no RPC. It decides; the caller executes.

Conventions chosen where the spec offers an option (applied uniformly):
  * Early exit: checks downstream of the failing guard ARE reported, as
    ``passed=False`` with ``detail="not reached"`` (§3.2 "skipped" option).
    Every ``Decision.checks`` therefore always lists all seven canonical check
    IDs in graph order.
  * Hex addresses are case-insensitive: ``payee`` is lowercased at PARSE and
    compared against a lowercased view of the allowlist (EVM semantics).
  * The ``RECEIPT_TS_WINDOW`` check requires BOTH the receipt timestamp and the
    request timestamp (§2.1 note) to be within ``ts_window_s`` of ``now``.
  * A malformed *policy* (caller configuration) is an invalid graph input and
    routes to ``FAIL(invalid_request)`` — fail-closed, registry stays closed.
  * ``RECORD`` is reported via ``Decision.remaining_budget`` (budget minus the
    approved amount); appending the receipt to session storage is caller-side
    in v0 (no I/O in this module).

Run ``python x402_spendguard.py --selftest`` to assert every invariant.
Exit code 0 on pass.
"""

from __future__ import annotations

import argparse
import re
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Callable, Dict, FrozenSet, List, Optional, Set, Tuple

# ---------------------------------------------------------------------------
# Spec identity
# ---------------------------------------------------------------------------

SPEC_NAME = "GRAPH-SPEC"
SPEC_VERSION = "0.1.0"

# ---------------------------------------------------------------------------
# Terminals and reason registry (§5) — closed
# ---------------------------------------------------------------------------

APPROVE = "APPROVE"
DENY = "DENY"
FAIL = "FAIL"
VERDICTS: FrozenSet[str] = frozenset({APPROVE, DENY, FAIL})

REASON_PAYMENT_CONFIRMED = "payment_confirmed"
REASON_PAYEE_NOT_ALLOWED = "payee_not_allowed"
REASON_CAP_EXCEEDED = "cap_exceeded"
REASON_BUDGET_EXHAUSTED = "budget_exhausted"
REASON_INVALID_REQUEST = "invalid_request"
REASON_RECEIPT_UNVERIFIABLE = "receipt_unverifiable"

REASON_REGISTRY: FrozenSet[str] = frozenset(
    {
        REASON_PAYMENT_CONFIRMED,
        REASON_PAYEE_NOT_ALLOWED,
        REASON_CAP_EXCEEDED,
        REASON_BUDGET_EXHAUSTED,
        REASON_INVALID_REQUEST,
        REASON_RECEIPT_UNVERIFIABLE,
    }
)

# verdict -> set of reasons it may carry (§5 table)
VERDICT_REASONS: Dict[str, FrozenSet[str]] = {
    APPROVE: frozenset({REASON_PAYMENT_CONFIRMED}),
    DENY: frozenset({REASON_PAYEE_NOT_ALLOWED, REASON_CAP_EXCEEDED, REASON_BUDGET_EXHAUSTED}),
    FAIL: frozenset({REASON_INVALID_REQUEST, REASON_RECEIPT_UNVERIFIABLE}),
}

# ---------------------------------------------------------------------------
# Canonical check IDs (§3.2), in graph order
# ---------------------------------------------------------------------------

CHECK_REQ_SCHEMA = "REQ_SCHEMA"
CHECK_PAYEE_ALLOWLIST = "PAYEE_ALLOWLIST"
CHECK_PER_TX_CAP = "PER_TX_CAP"
CHECK_SESSION_BUDGET = "SESSION_BUDGET"
CHECK_RECEIPT_SCHEME_X402 = "RECEIPT_SCHEME_X402"
CHECK_RECEIPT_NONCE_REPLAY = "RECEIPT_NONCE_REPLAY"
CHECK_RECEIPT_TS_WINDOW = "RECEIPT_TS_WINDOW"

CHECK_IDS: Tuple[str, ...] = (
    CHECK_REQ_SCHEMA,
    CHECK_PAYEE_ALLOWLIST,
    CHECK_PER_TX_CAP,
    CHECK_SESSION_BUDGET,
    CHECK_RECEIPT_SCHEME_X402,
    CHECK_RECEIPT_NONCE_REPLAY,
    CHECK_RECEIPT_TS_WINDOW,
)
RECEIPT_CHECK_IDS: Tuple[str, ...] = (
    CHECK_RECEIPT_SCHEME_X402,
    CHECK_RECEIPT_NONCE_REPLAY,
    CHECK_RECEIPT_TS_WINDOW,
)

# ---------------------------------------------------------------------------
# Bounded loop (§4) and closed node set (§3)
# ---------------------------------------------------------------------------

MAX_RETRIES = 2
MAX_VERIFY_EVALUATIONS = MAX_RETRIES + 1  # initial VERIFY + at most 2 re-checks

NODE_IDS: Tuple[str, ...] = (
    "REQ", "PARSE", "G1", "G2", "G3", "ACT", "VERIFY", "G4",
    "RETRY", "RECORD", "DENY1", "DENY2", "DENY3", "FAIL", "APPROVE",
)

X402_SCHEME = "x402"
_NOT_REACHED = "not reached"

_HEX_ADDRESS_RE = re.compile(r"^0[xX][0-9a-fA-F]{40}$")

# ---------------------------------------------------------------------------
# Typed interface (§2)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SpendRequest:
    """Typed graph input (§2.1). Invalid instances route to FAIL, never to guards."""

    payee: str        # hex address, non-empty (README informal label: payto)
    amount_wei: int   # >= 0 (README informal label: amount)
    token: str        # non-empty asset identifier, e.g. "USDC"
    nonce: str        # non-empty, unique per session; consumed exactly once
    ts: int           # Unix seconds; checked against the freshness window


@dataclass(frozen=True)
class X402Receipt:
    """Offline x402 receipt evaluated by VERIFY (§3.1).

    Deterministic, no network: the receipt either checks out against the
    recorded payment parameters / session state, or it does not (§6.2).
    """

    scheme: str       # must be "x402"
    nonce: str        # replay key, checked against policy.seen_nonces
    ts: int           # Unix seconds, checked against policy.now / ts_window_s


@dataclass(frozen=True)
class PolicyConfig:
    """Session-scoped policy (§2.2). Configuration-shaped, never credential-shaped.

    ``session_spent_wei`` is the cumulative spend already recorded this session;
    per §6.1 it is passed in, never fetched.
    """

    allowlist: Set[str]        # vetted payee addresses
    per_tx_cap_wei: int        # hard ceiling for a single payment
    session_budget_wei: int    # hard bound on cumulative spend per run
    seen_nonces: Set[str]      # nonces already consumed this session
    now: int                   # current Unix seconds, explicit for purity
    ts_window_s: int           # receipt-freshness window
    session_spent_wei: int = 0  # cumulative spend so far this session (§6.1)


@dataclass(frozen=True)
class CheckResult:
    """One evaluated (or explicitly skipped) check: ``{id, passed, detail}`` (§2.3)."""

    id: str
    passed: bool
    detail: str

    def as_dict(self) -> Dict[str, Any]:
        return {"id": self.id, "passed": self.passed, "detail": self.detail}


@dataclass(frozen=True)
class Decision:
    """Typed graph output (§2.3): exactly one per run, never a bare boolean."""

    verdict: str                     # APPROVE | DENY | FAIL
    reason: str                      # token from the closed registry (§5)
    checks: List[CheckResult]        # one entry per canonical check, graph order
    remaining_budget: Optional[int] = None  # SHOULD-emit logging field (§2.3)

    def as_dict(self) -> Dict[str, Any]:
        return {
            "verdict": self.verdict,
            "reason": self.reason,
            "checks": [c.as_dict() for c in self.checks],
            "remaining_budget": self.remaining_budget,
        }


# A verifier maps (receipt, request, policy) -> one CheckResult per receipt
# check ID. The default is the pure offline ``verify_receipt``; callers MAY
# inject their own (still offline in v0) — the retry bound applies regardless.
VerifyFn = Callable[[Any, Any, "PolicyConfig"], List[CheckResult]]


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------


def _is_int(value: Any) -> bool:
    """True for genuine ints; bool is an int subclass but is NOT accepted."""
    return isinstance(value, int) and not isinstance(value, bool)


def _skips_after(checks: List[CheckResult]) -> List[CheckResult]:
    """Pad ``checks`` with skipped entries so all canonical IDs are reported."""
    out = list(checks)
    for cid in CHECK_IDS[len(out):]:
        out.append(CheckResult(cid, False, _NOT_REACHED))
    return out


def _normalize_allowlist(allowlist: Set[str]) -> FrozenSet[str]:
    return frozenset(a.lower() for a in allowlist)


# ---------------------------------------------------------------------------
# PARSE node (§3.1): validate + normalize the request
# ---------------------------------------------------------------------------


def parse_request(raw: Any) -> Tuple[Optional[SpendRequest], str]:
    """Validate a candidate ``SpendRequest`` and normalize it.

    Returns ``(normalized_request, "")`` on success, or ``(None, problems)``
    where ``problems`` is a free-form detail string for the ``REQ_SCHEMA``
    check. Validation is total: missing, wrongly typed, or constraint-violating
    fields all invalidate the request (§2.1). Never raises.
    """
    if not isinstance(raw, SpendRequest):
        return None, "request is not a SpendRequest"

    problems: List[str] = []
    payee_norm: Optional[str] = None
    if not isinstance(raw.payee, str) or not _HEX_ADDRESS_RE.match(raw.payee):
        problems.append("payee must be a 0x-prefixed 20-byte hex address")
    else:
        payee_norm = raw.payee.lower()
    if not _is_int(raw.amount_wei) or raw.amount_wei < 0:
        problems.append("amount_wei must be an int >= 0")
    if not isinstance(raw.token, str) or not raw.token.strip():
        problems.append("token must be a non-empty string")
    if not isinstance(raw.nonce, str) or raw.nonce == "":
        problems.append("nonce must be a non-empty string")
    if not _is_int(raw.ts):
        problems.append("ts must be an int (Unix seconds)")

    if problems:
        return None, "; ".join(problems)
    assert payee_norm is not None
    return (
        SpendRequest(
            payee=payee_norm,
            amount_wei=raw.amount_wei,
            token=raw.token.strip(),
            nonce=raw.nonce,
            ts=raw.ts,
        ),
        "",
    )


def validate_policy(policy: Any) -> Optional[str]:
    """Return ``None`` if ``policy`` is a well-formed ``PolicyConfig``.

    Otherwise returns a free-form problem description. A malformed policy is an
    invalid graph input: the caller routes it to ``FAIL(invalid_request)``
    (fail-closed, §6.5) with the registry untouched.
    """
    if not isinstance(policy, PolicyConfig):
        return "policy is not a PolicyConfig"
    if not isinstance(policy.allowlist, (set, frozenset)) or any(
        not isinstance(a, str) for a in policy.allowlist
    ):
        return "policy.allowlist must be a set of strings"
    if not isinstance(policy.seen_nonces, (set, frozenset)) or any(
        not isinstance(n, str) for n in policy.seen_nonces
    ):
        return "policy.seen_nonces must be a set of strings"
    for name in ("per_tx_cap_wei", "session_budget_wei", "session_spent_wei"):
        value = getattr(policy, name)
        if not _is_int(value) or value < 0:
            return f"policy.{name} must be an int >= 0"
    if not _is_int(policy.now):
        return "policy.now must be an int (Unix seconds)"
    if not _is_int(policy.ts_window_s) or policy.ts_window_s < 0:
        return "policy.ts_window_s must be an int >= 0"
    return None


# ---------------------------------------------------------------------------
# VERIFY node (§3.1): deterministic, offline receipt verification
# ---------------------------------------------------------------------------


def _receipt_fields(receipt: Any) -> Tuple[Any, Any, Any, Optional[str]]:
    """Extract (scheme, nonce, ts) from an ``X402Receipt`` or a mapping.

    The fourth element is an error string when the object is unusable at all
    (fail-closed: every receipt sub-check then fails).
    """
    if isinstance(receipt, X402Receipt):
        return receipt.scheme, receipt.nonce, receipt.ts, None
    if isinstance(receipt, Mapping):
        return receipt.get("scheme"), receipt.get("nonce"), receipt.get("ts"), None
    return None, None, None, "receipt is not an X402Receipt or mapping"


def verify_receipt(receipt: Any, request: SpendRequest, policy: PolicyConfig) -> List[CheckResult]:
    """Default offline verifier: exactly the three §3.1 sub-checks, in order.

    1. ``RECEIPT_SCHEME_X402``  — receipt scheme is ``x402``.
    2. ``RECEIPT_NONCE_REPLAY`` — receipt nonce is well-formed and not already
       consumed this session (``not in policy.seen_nonces``).
    3. ``RECEIPT_TS_WINDOW``    — receipt ts AND request ts are each within
       ``policy.ts_window_s`` of ``policy.now``.
    """
    scheme, nonce, ts, err = _receipt_fields(receipt)
    if err is not None:
        return [CheckResult(cid, False, err) for cid in RECEIPT_CHECK_IDS]

    checks: List[CheckResult] = []

    # -- scheme is x402 -----------------------------------------------------
    scheme_ok = isinstance(scheme, str) and scheme.strip().lower() == X402_SCHEME
    checks.append(
        CheckResult(
            CHECK_RECEIPT_SCHEME_X402,
            scheme_ok,
            f"scheme={scheme!r}" + ("" if scheme_ok else f" (expected {X402_SCHEME!r})"),
        )
    )

    # -- nonce replay --------------------------------------------------------
    if not isinstance(nonce, str) or nonce == "":
        checks.append(
            CheckResult(CHECK_RECEIPT_NONCE_REPLAY, False, "receipt nonce missing or malformed")
        )
    elif nonce in policy.seen_nonces:
        checks.append(
            CheckResult(
                CHECK_RECEIPT_NONCE_REPLAY,
                False,
                f"nonce {nonce!r} already consumed this session",
            )
        )
    else:
        checks.append(
            CheckResult(
                CHECK_RECEIPT_NONCE_REPLAY,
                True,
                f"nonce {nonce!r} is fresh ({len(policy.seen_nonces)} consumed this session)",
            )
        )

    # -- ts freshness window --------------------------------------------------
    if not _is_int(ts):
        checks.append(
            CheckResult(CHECK_RECEIPT_TS_WINDOW, False, "receipt ts is not an int (Unix seconds)")
        )
    elif not _is_int(request.ts):
        checks.append(
            CheckResult(CHECK_RECEIPT_TS_WINDOW, False, "request ts is not an int (Unix seconds)")
        )
    else:
        receipt_delta = abs(ts - policy.now)
        request_delta = abs(request.ts - policy.now)
        window = policy.ts_window_s
        fresh = receipt_delta <= window and request_delta <= window
        checks.append(
            CheckResult(
                CHECK_RECEIPT_TS_WINDOW,
                fresh,
                f"receipt ts delta {receipt_delta}s, request ts delta {request_delta}s, "
                f"window {window}s",
            )
        )

    return checks


def _normalize_receipt_results(
    results: Any, attempts: int
) -> List[CheckResult]:
    """Shape a verifier's output; malformed output fails closed (§6.5)."""
    prefix = f"attempt {attempts}/{MAX_VERIFY_EVALUATIONS}: "
    ids_ok = (
        isinstance(results, (list, tuple))
        and len(results) == len(RECEIPT_CHECK_IDS)
        and all(isinstance(r, CheckResult) for r in results)
        and {r.id for r in results} == set(RECEIPT_CHECK_IDS)
    )
    if not ids_ok:
        return [
            CheckResult(cid, False, prefix + "verifier returned malformed results")
            for cid in RECEIPT_CHECK_IDS
        ]
    return [
        CheckResult(r.id, bool(r.passed), prefix + r.detail) for r in results
    ]


# ---------------------------------------------------------------------------
# The graph (§3): PARSE -> G1 -> G2 -> G3 -> ACT -> VERIFY -> G4 -> RECORD
# ---------------------------------------------------------------------------


def evaluate(
    request: Any,
    policy: Any,
    receipt: Any,
    verify_fn: Optional[VerifyFn] = None,
) -> Decision:
    """Run one payment intent through the closed graph; return one ``Decision``.

    Pure: reads only its explicit arguments, mutates nothing, performs no I/O.
    An injected ``verify_fn`` (defaults to the offline ``verify_receipt``) does
    not relax any bound: VERIFY is evaluated at most ``MAX_VERIFY_EVALUATIONS``
    times (initial attempt + at most ``MAX_RETRIES`` re-checks).
    """
    verifier: VerifyFn = verify_fn if verify_fn is not None else verify_receipt
    checks: List[CheckResult] = []

    # ---- PARSE (REQ_SCHEMA): validate + normalize request and policy schema.
    parsed, req_detail = parse_request(request)
    pol_problem = validate_policy(policy)
    problems: List[str] = []
    if req_detail:
        problems.append(req_detail)
    if pol_problem is not None:
        problems.append(f"policy: {pol_problem}")
    schema_ok = parsed is not None and pol_problem is None
    checks.append(
        CheckResult(
            CHECK_REQ_SCHEMA,
            schema_ok,
            "; ".join(problems) if problems else "request and policy schema valid",
        )
    )
    if not schema_ok:
        # FAIL terminal: invalid input never reaches the policy guards (§2.1).
        return Decision(FAIL, REASON_INVALID_REQUEST, _skips_after(checks), None)

    assert isinstance(parsed, SpendRequest) and isinstance(policy, PolicyConfig)
    budget_left_now = policy.session_budget_wei - policy.session_spent_wei

    # ---- G1: payee allowlist ------------------------------------------------
    allowlist = _normalize_allowlist(policy.allowlist)
    g1_pass = parsed.payee in allowlist
    checks.append(
        CheckResult(
            CHECK_PAYEE_ALLOWLIST,
            g1_pass,
            f"payee {parsed.payee} "
            + (f"is allowlisted ({len(allowlist)} vetted)" if g1_pass else "is NOT allowlisted"),
        )
    )
    if not g1_pass:
        return Decision(DENY, REASON_PAYEE_NOT_ALLOWED, _skips_after(checks), budget_left_now)

    # ---- G2: per-tx cap ------------------------------------------------------
    g2_pass = parsed.amount_wei <= policy.per_tx_cap_wei
    checks.append(
        CheckResult(
            CHECK_PER_TX_CAP,
            g2_pass,
            f"{parsed.amount_wei} wei "
            + (f"<= per-tx cap {policy.per_tx_cap_wei} wei"
               if g2_pass else
               f"exceeds per-tx cap {policy.per_tx_cap_wei} wei"),
        )
    )
    if not g2_pass:
        return Decision(DENY, REASON_CAP_EXCEEDED, _skips_after(checks), budget_left_now)

    # ---- G3: session budget --------------------------------------------------
    g3_pass = policy.session_spent_wei + parsed.amount_wei <= policy.session_budget_wei
    checks.append(
        CheckResult(
            CHECK_SESSION_BUDGET,
            g3_pass,
            f"session spend {policy.session_spent_wei} + {parsed.amount_wei} wei "
            + (f"<= session budget {policy.session_budget_wei} wei"
               if g3_pass else
               f"exceeds session budget {policy.session_budget_wei} wei"),
        )
    )
    if not g3_pass:
        return Decision(DENY, REASON_BUDGET_EXHAUSTED, _skips_after(checks), budget_left_now)

    # ---- ACT: authorize (hand-off to caller; no execution in v0) -------------
    # No node content in v0 — the graph decides, the caller executes (§1, §6.8).

    # ---- VERIFY -> G4 -> RETRY (bounded: max 2 re-checks) --------------------
    attempts = 0
    results: List[CheckResult] = []
    verified = False
    while attempts < MAX_VERIFY_EVALUATIONS:
        attempts += 1
        try:
            raw_results = verifier(receipt, parsed, policy)
        except Exception as exc:  # noqa: BLE001 — fail-closed on any verifier error (§6.5)
            raw_results = [
                CheckResult(cid, False, f"verifier raised: {exc!r}") for cid in RECEIPT_CHECK_IDS
            ]
        results = _normalize_receipt_results(raw_results, attempts)
        verified = all(r.passed for r in results)
        if verified:
            break  # G4 yes — leave the loop; no further evaluation is performed.
        # G4 no -> RETRY edge; taken at most MAX_RETRIES times (loop bound).

    checks.extend(results)
    if not verified:
        # RETRY exhausted -> mandatory FAIL; a failed receipt is never counted
        # as a success and never decrements budget (§3.1 FAIL, §4).
        return Decision(FAIL, REASON_RECEIPT_UNVERIFIABLE, checks, budget_left_now)

    # ---- RECORD -> APPROVE ---------------------------------------------------
    # Append-verified-receipt is caller-side in v0; the graph reports the
    # decremented budget (§3.1 RECORD, §2.3 remaining_budget).
    remaining = policy.session_budget_wei - policy.session_spent_wei - parsed.amount_wei
    return Decision(APPROVE, REASON_PAYMENT_CONFIRMED, checks, remaining)


# ---------------------------------------------------------------------------
# --selftest (§6 invariants + every terminal/reason in the registry)
# ---------------------------------------------------------------------------


def _selftest() -> int:
    failures: List[str] = []
    decisions: List[Decision] = []

    def expect(name: str, cond: bool) -> None:
        print(f"[{'PASS' if cond else 'FAIL'}] {name}")
        if not cond:
            failures.append(name)

    def record(d: Decision) -> Decision:
        decisions.append(d)
        return d

    NOW = 1_700_000_000
    PAYEE_A = "0x" + "a1" * 20   # allowlisted
    PAYEE_B = "0x" + "b2" * 20   # allowlisted (unused payee)
    PAYEE_X = "0x" + "ff" * 20   # NOT allowlisted

    def base_policy(**kw: Any) -> PolicyConfig:
        fields: Dict[str, Any] = dict(
            allowlist=frozenset({PAYEE_A, PAYEE_B}),
            per_tx_cap_wei=1_000_000,
            session_budget_wei=5_000_000,
            seen_nonces=frozenset(),
            now=NOW,
            ts_window_s=300,
            session_spent_wei=0,
        )
        fields.update(kw)
        return PolicyConfig(**fields)

    def base_request(**kw: Any) -> SpendRequest:
        fields: Dict[str, Any] = dict(
            payee=PAYEE_A, amount_wei=500_000, token="USDC", nonce="n-1", ts=NOW
        )
        fields.update(kw)
        return SpendRequest(**fields)

    def base_receipt(**kw: Any) -> X402Receipt:
        fields: Dict[str, Any] = dict(scheme="x402", nonce="n-1", ts=NOW)
        fields.update(kw)
        return X402Receipt(**fields)

    def counting_verify(counter: Dict[str, int]) -> VerifyFn:
        def vf(receipt: Any, request: Any, pol: Any) -> List[CheckResult]:
            counter["evals"] += 1
            return verify_receipt(receipt, request, pol)
        return vf

    def flaky_verify(fail_first: int, state: Dict[str, int]) -> VerifyFn:
        def vf(receipt: Any, request: Any, pol: Any) -> List[CheckResult]:
            state["evals"] += 1
            state["calls"] += 1
            if state["calls"] <= fail_first:
                return [
                    CheckResult(CHECK_RECEIPT_SCHEME_X402, False, "injected transient failure"),
                    CheckResult(CHECK_RECEIPT_NONCE_REPLAY, True, "nonce fresh"),
                    CheckResult(CHECK_RECEIPT_TS_WINDOW, True, "ts fresh"),
                ]
            return verify_receipt(receipt, request, pol)
        return vf

    def skipped_from(d: Decision, index: int) -> bool:
        return all(
            (not c.passed) and c.detail == _NOT_REACHED for c in d.checks[index:]
        )

    # -- constant sanity (closed registry / bounded loop) ---------------------
    expect("registry closed: 6 reasons", len(REASON_REGISTRY) == 6)
    expect("7 canonical check IDs", len(CHECK_IDS) == 7 and len(set(CHECK_IDS)) == 7)
    expect("retry bound: evaluations == retries + 1",
           MAX_VERIFY_EVALUATIONS == MAX_RETRIES + 1 == 3)
    expect("node set matches spec topology", len(NODE_IDS) == 15)

    # -- 1. happy path: APPROVE / payment_confirmed ---------------------------
    pol = base_policy()
    counter = {"evals": 0}
    d = record(evaluate(base_request(), pol, base_receipt(), verify_fn=counting_verify(counter)))
    expect("happy path verdict APPROVE", d.verdict == APPROVE)
    expect("happy path reason payment_confirmed", d.reason == REASON_PAYMENT_CONFIRMED)
    expect("happy path: all 7 checks passed",
           len(d.checks) == 7 and all(c.passed for c in d.checks))
    expect("happy path: single VERIFY evaluation", counter["evals"] == 1)
    expect("happy path: budget decremented (remaining 4,500,000)",
           d.remaining_budget == 4_500_000)

    # -- 2. G1 deny: payee not on allowlist -----------------------------------
    d = record(evaluate(base_request(payee=PAYEE_X), base_policy(), base_receipt()))
    expect("allowlist deny verdict DENY", d.verdict == DENY)
    expect("allowlist deny reason payee_not_allowed", d.reason == REASON_PAYEE_NOT_ALLOWED)
    expect("allowlist deny: G1 check failed",
           d.checks[1].id == CHECK_PAYEE_ALLOWLIST and not d.checks[1].passed)
    expect("allowlist deny: downstream 5 checks skipped", skipped_from(d, 2))
    expect("allowlist deny: REQ_SCHEMA still passed", d.checks[0].passed)
    expect("allowlist deny: budget untouched",
           d.remaining_budget == 5_000_000)

    # -- 3. G2 deny: cap exceeded ----------------------------------------------
    d = record(evaluate(base_request(amount_wei=1_000_001), base_policy(), base_receipt()))
    expect("cap deny verdict DENY", d.verdict == DENY)
    expect("cap deny reason cap_exceeded", d.reason == REASON_CAP_EXCEEDED)
    expect("cap deny: PER_TX_CAP failed, allowlist passed",
           d.checks[2].id == CHECK_PER_TX_CAP and not d.checks[2].passed and d.checks[1].passed)
    expect("cap deny: downstream 4 checks skipped", skipped_from(d, 3))

    # -- 4. G3 deny: session budget exhausted ----------------------------------
    # Amount stays under the per-tx cap (600k <= 1M) but crosses the remaining
    # budget (4.5M spent + 600k > 5M) so G3 â not G2 â is the failing guard.
    d = record(evaluate(
        base_request(amount_wei=600_000),
        base_policy(session_spent_wei=4_500_000),
        base_receipt(),
    ))
    expect("budget deny verdict DENY", d.verdict == DENY)
    expect("budget deny reason budget_exhausted", d.reason == REASON_BUDGET_EXHAUSTED)
    expect("budget deny: SESSION_BUDGET failed, guards 1-2 passed",
           d.checks[3].id == CHECK_SESSION_BUDGET and not d.checks[3].passed
           and d.checks[1].passed and d.checks[2].passed)
    expect("budget deny: 3 receipt checks skipped", skipped_from(d, 4))

    # -- 5. nonce replay: bounded retry then FAIL, budget NOT decremented ------
    pol = base_policy(seen_nonces=frozenset({"n-1"}))
    counter = {"evals": 0}
    d = record(evaluate(
        base_request(), pol, base_receipt(nonce="n-1"), verify_fn=counting_verify(counter)
    ))
    expect("replay verdict FAIL", d.verdict == FAIL)
    expect("replay reason receipt_unverifiable", d.reason == REASON_RECEIPT_UNVERIFIABLE)
    expect("replay: RECEIPT_NONCE_REPLAY failed",
           d.checks[5].id == CHECK_RECEIPT_NONCE_REPLAY and not d.checks[5].passed)
    expect("replay: scheme + ts still passed", d.checks[4].passed and d.checks[6].passed)
    expect("replay: exactly 3 VERIFY evaluations (bound held)", counter["evals"] == 3)
    expect("replay: budget NOT decremented", d.remaining_budget == 5_000_000)

    # -- 6. stale receipt ts ----------------------------------------------------
    d = record(evaluate(base_request(), base_policy(), base_receipt(ts=NOW - 301)))
    expect("stale receipt ts verdict FAIL", d.verdict == FAIL)
    expect("stale receipt ts reason receipt_unverifiable",
           d.reason == REASON_RECEIPT_UNVERIFIABLE)
    expect("stale receipt ts: RECEIPT_TS_WINDOW failed",
           d.checks[6].id == CHECK_RECEIPT_TS_WINDOW and not d.checks[6].passed)

    # -- 7. stale request ts (receipt fresh) ------------------------------------
    d = record(evaluate(base_request(ts=NOW + 301), base_policy(), base_receipt()))
    expect("stale request ts: RECEIPT_TS_WINDOW failed -> FAIL",
           d.verdict == FAIL and d.reason == REASON_RECEIPT_UNVERIFIABLE
           and not d.checks[6].passed)

    # -- 8. wrong scheme ---------------------------------------------------------
    d = record(evaluate(base_request(), base_policy(), base_receipt(scheme="HTTP_402")))
    expect("wrong scheme: RECEIPT_SCHEME_X402 failed -> FAIL",
           d.verdict == FAIL and d.reason == REASON_RECEIPT_UNVERIFIABLE
           and not d.checks[4].passed and d.checks[5].passed)

    # -- 9. invalid requests -> FAIL(invalid_request), guards never reached -----
    for label, bad in [
        ("bad payee", base_request(payee="0x1234")),
        ("empty nonce", base_request(nonce="")),
        ("bool amount_wei", base_request(amount_wei=True)),
        ("float amount_wei", base_request(amount_wei=1.5)),
        ("negative amount_wei", base_request(amount_wei=-1)),
        ("str ts", base_request(ts="1700000000")),
        ("empty token", base_request(token="   ")),
    ]:
        d = record(evaluate(bad, base_policy(), base_receipt()))
        expect(
            f"invalid request ({label}) -> FAIL(invalid_request), downstream skipped",
            d.verdict == FAIL and d.reason == REASON_INVALID_REQUEST
            and not d.checks[0].passed and skipped_from(d, 1),
        )
    d = record(evaluate(None, base_policy(), base_receipt()))
    expect("non-SpendRequest input -> FAIL(invalid_request)",
           d.verdict == FAIL and d.reason == REASON_INVALID_REQUEST)

    # -- 10. malformed policy -> fail-closed FAIL(invalid_request) --------------
    d = record(evaluate(base_request(), base_policy(per_tx_cap_wei=-5), base_receipt()))
    expect("malformed policy -> FAIL(invalid_request), remaining_budget None",
           d.verdict == FAIL and d.reason == REASON_INVALID_REQUEST
           and d.remaining_budget is None)
    d = record(evaluate(base_request(), {"allowlist": []}, base_receipt()))
    expect("non-PolicyConfig policy -> FAIL(invalid_request)",
           d.verdict == FAIL and d.reason == REASON_INVALID_REQUEST)

    # -- 11. bounded retry: transient verifier failure recovers within bound ----
    state = {"evals": 0, "calls": 0}
    d = record(evaluate(
        base_request(), base_policy(), base_receipt(), verify_fn=flaky_verify(2, state)
    ))
    expect("flaky verifier (fails twice): APPROVE on 3rd evaluation",
           d.verdict == APPROVE and d.reason == REASON_PAYMENT_CONFIRMED)
    expect("flaky verifier: exactly 3 evaluations (never exceeds bound)",
           state["evals"] == 3)

    # -- 12. bounded retry exhaustion: mandatory FAIL ---------------------------
    state = {"evals": 0, "calls": 0}
    d = record(evaluate(
        base_request(), base_policy(), base_receipt(), verify_fn=flaky_verify(99, state)
    ))
    expect("always-failing verifier: FAIL(receipt_unverifiable)",
           d.verdict == FAIL and d.reason == REASON_RECEIPT_UNVERIFIABLE)
    expect("always-failing verifier: stopped at exactly 3 evaluations",
           state["evals"] == 3)
    expect("retry-exhausted FAIL: budget NOT decremented", d.remaining_budget == 5_000_000)

    # -- 13. boundary conditions -------------------------------------------------
    d = record(evaluate(base_request(amount_wei=1_000_000), base_policy(), base_receipt()))
    expect("amount == cap approves", d.verdict == APPROVE)
    d = record(evaluate(
        base_request(amount_wei=500_000),
        base_policy(session_spent_wei=4_500_000),
        base_receipt(nonce="n-boundary"),
    ))
    expect("spent + amount == budget approves", d.verdict == APPROVE)
    expect("boundary approve decrements correctly", d.remaining_budget == 0)
    d = record(evaluate(base_request(), base_policy(), base_receipt(ts=NOW - 300)))
    expect("receipt ts exactly at window edge passes", d.checks[6].passed)
    d = record(evaluate(base_request(amount_wei=0), base_policy(), base_receipt(nonce="n-0")))
    expect("zero-amount spend approves", d.verdict == APPROVE)

    # -- 14. case-insensitive hex payee matching --------------------------------
    d = record(evaluate(
        base_request(payee="0X" + PAYEE_A[2:].upper()), base_policy(), base_receipt()
    ))
    expect("checksummed/uppercase payee matches lowercased allowlist", d.verdict == APPROVE)

    # -- 15. purity: same inputs -> same decision; no state mutated --------------
    pol = base_policy(seen_nonces=frozenset({"used"}))
    before = frozenset(pol.seen_nonces)
    d1 = evaluate(base_request(nonce="fresh"), pol, base_receipt(nonce="fresh"))
    d2 = evaluate(base_request(nonce="fresh"), pol, base_receipt(nonce="fresh"))
    expect("evaluate is pure: identical inputs -> identical decisions", d1 == d2)
    expect("evaluate never mutates seen_nonces", frozenset(pol.seen_nonces) == before)

    # -- 16. typed terminals: every decision well-formed, registry respected ----
    expect("all decisions well-formed (typed terminals)",
           all(
               d.verdict in VERDICTS
               and d.reason in REASON_REGISTRY
               and d.reason in VERDICT_REASONS[d.verdict]
               and [c.id for c in d.checks] == list(CHECK_IDS)
               and all(isinstance(c.detail, str) and c.detail for c in d.checks)
               for d in decisions
           ))
    expect("every registry reason exercised",
           {d.reason for d in decisions} == REASON_REGISTRY)
    expect("all three verdicts exercised",
           {d.verdict for d in decisions} == VERDICTS)

    if failures:
        print(f"\nSELFTEST FAIL: {len(failures)} assertion(s) failed:")
        for name in failures:
            print(f"  - {name}")
        return 1
    print(f"\nSELFTEST OK: GRAPH-SPEC v{SPEC_VERSION} invariants hold "
          f"({len(decisions)} graph runs asserted).")
    return 0


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="x402_spendguard",
        description=(
            f"SERV spend-guard graph implementing {SPEC_NAME} v{SPEC_VERSION}. "
            "Library first: decides x402 payments; performs no I/O and no network."
        ),
    )
    parser.add_argument(
        "--selftest",
        action="store_true",
        help="assert all spec invariants and exit 0 on pass",
    )
    args = parser.parse_args(argv)
    if args.selftest:
        return _selftest()
    parser.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
