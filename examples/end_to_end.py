"""semguard v0.2.0 end-to-end walkthrough: every verdict, one script.

Run from a checkout with the package installed (``pip install -e .``)::

    python examples/end_to_end.py

The demo walks the shop catalog (``examples/catalog.yaml``) through all
five verdicts, then follows the approval flow to a human denial and a
human-approved execution, then shows the increment-10 pagination guard:
a window half a million rows deep is refused with the policy spelled
out. The guard never reads a wall clock: mint, decision and resume all
run on the explicit times below, so the transcript is deterministic.
The release suite executes this script as a subprocess and checks it
exits clean - a doc that cannot rot.
"""

from datetime import UTC, datetime
from pathlib import Path

import semguard
from semguard import (
    ActorContext,
    ApprovalAuthority,
    ApprovalDecision,
    ApprovalKey,
    ApprovalSubmission,
    ApproverContext,
    GuardPolicy,
    InMemoryApprovalRegistry,
    ProposedQuery,
    Verdict,
    VerdictStatus,
    evaluate,
    evaluate_approval,
)
from semguard.catalog import load_catalog

RULE = "=" * 76
ANALYST = ActorContext(tenant_id="t1", role="analyst")
SUPPORT = ActorContext(actor_id="agent-7", tenant_id="t1", role="support", bypass_tenant=True)
MINT_AT = datetime(2026, 12, 19, 9, 0, tzinfo=UTC)
RESUME_AT = datetime(2026, 12, 19, 9, 59, tzinfo=UTC)
APPROVER = ApproverContext(approver_id="rev-42", role="reviewer", decided_at=RESUME_AT)


def show(title: str, sql: str, actor: ActorContext, verdict: Verdict) -> None:
    """Print one scenario: what was asked, what the guard answered, and why."""
    print(RULE)
    print(title)
    tail = " (bypass_tenant active)" if actor.bypass_tenant else ""
    print(f"actor  : tenant={actor.tenant_id} role={actor.role}{tail}")
    print(f"sql    : {sql}")
    print(f"status : {verdict.status.value}  [risk {verdict.trace.risk_level.value}]")
    for change in verdict.changes:
        print(f"change : {change.kind.value}: {change.before or '<nothing>'} -> {change.after}")
    for violation in verdict.violations:
        print(f"refused: {violation.code.value}: {violation.message}")
        print(f"hint   : {violation.hint}")
    if verdict.clarification is not None:
        print(f"ask    : {verdict.clarification.question}")
        for option in verdict.clarification.options:
            print(f"option : [{option.key}] {option.label}")
    if verdict.pending_action is not None:
        for reason in verdict.pending_action.reasons:
            print(f"reason : {reason}")
        print(f"pending: {verdict.pending_action.sql}")
        print("signed : approval_token minted, "
              f"expires at {verdict.pending_action.expires_at.isoformat()}")
    executed = f" -> {verdict.sql}" if verdict.executable else ""
    print(f"execute: {verdict.executable}{executed}")


def main() -> None:
    catalog = load_catalog(Path(__file__).resolve().parent / "catalog.yaml")
    checks: list[tuple[str, bool]] = []

    def record(name: str, ok: bool) -> None:
        checks.append((name, ok))
        print(f"check  : {name} -> {'OK' if ok else 'UNEXPECTED'}")

    # 1 - REJECT: a column the actor is not cleared to read ---------------------
    sql1 = (
        "SELECT email FROM users "
        "WHERE tenant_id = 't1' AND deleted_at IS NULL LIMIT 50"
    )
    v1 = evaluate(ProposedQuery(sql=sql1, actor=ANALYST, request_id="demo-1"), catalog)
    show("1. REJECT - a PII column without clearance", sql1, ANALYST, v1)
    record(
        "PII column refused, nothing executable",
        v1.status is VerdictStatus.REJECT
        and v1.violations[0].code.value == "PII_DENIED"
        and not v1.executable,
    )

    # 2 - REWRITE: the guard injects what the agent forgot ----------------------
    sql2 = "SELECT status, count(*) FROM orders WHERE tenant_id = 't1' GROUP BY status"
    v2 = evaluate(ProposedQuery(sql=sql2, actor=ANALYST, request_id="demo-2"), catalog)
    show("2. REWRITE - the guard injects what the agent forgot", sql2, ANALYST, v2)
    record(
        "soft-delete and LIMIT injected, result executable",
        v2.status is VerdictStatus.REWRITE
        and {c.kind.value for c in v2.changes} == {"ADD_SOFT_DELETE_FILTER", "ADD_LIMIT"}
        and v2.executable
        and "deleted_at IS NULL" in (v2.sql or "")
        and "LIMIT 100" in (v2.sql or ""),
    )

    # 3 - ALLOW: a fully guarded query runs untouched ---------------------------
    sql3 = (
        "SELECT o.status, o.total_amount FROM orders o "
        "WHERE o.tenant_id = 't1' AND o.deleted_at IS NULL LIMIT 20"
    )
    v3 = evaluate(ProposedQuery(sql=sql3, actor=ANALYST, request_id="demo-3"), catalog)
    show("3. ALLOW - a fully guarded query runs untouched", sql3, ANALYST, v3)
    record(
        "clean query allowed byte for byte",
        v3.status is VerdictStatus.ALLOW and v3.sql == sql3 and not v3.changes,
    )

    # 4 - CLARIFY: an ambiguous column is a question, never a guess -------------
    sql4 = (
        "SELECT id FROM orders o JOIN users u ON o.user_id = u.id "
        "WHERE o.tenant_id = 't1' AND u.tenant_id = 't1' "
        "AND o.deleted_at IS NULL AND u.deleted_at IS NULL LIMIT 10"
    )
    v4 = evaluate(ProposedQuery(sql=sql4, actor=ANALYST, request_id="demo-4"), catalog)
    show("4. CLARIFY - an ambiguous column is a question, never a guess", sql4, ANALYST, v4)
    record(
        "catalog-verified options, nothing executable",
        v4.status is VerdictStatus.CLARIFY
        and v4.clarification is not None
        and [o.key for o in v4.clarification.options] == ["o.id", "u.id"]
        and not v4.executable,
    )

    # 5 - APPROVAL_REQUIRED: a bypass read needs a human ------------------------
    sql5 = "SELECT status, count(*) FROM orders"
    key = ApprovalKey.generate()
    v5 = evaluate(
        ProposedQuery(sql=sql5, actor=SUPPORT, request_id="demo-5"),
        catalog,
        authority=ApprovalAuthority(key, 3600, MINT_AT),
    )
    show("5. APPROVAL_REQUIRED - a bypass read needs a human", sql5, SUPPORT, v5)
    record(
        "pending action signed, carries the rewrites, never executable",
        v5.status is VerdictStatus.APPROVAL_REQUIRED
        and v5.pending_action is not None
        and v5.pending_action.approval_token is not None
        and v5.pending_action.sql != sql5
        and not v5.executable,
    )
    pending = v5.pending_action
    assert pending is not None

    def submit(decision: ApprovalDecision, request_id: str) -> Verdict:
        proposal = ProposedQuery(sql=pending.sql, actor=SUPPORT, request_id=request_id)
        submission = ApprovalSubmission(
            decision=decision,
            approver=APPROVER,
            pending=pending,
            original_request_id="demo-5",
        )
        return evaluate_approval(
            proposal,
            submission,
            catalog,
            authority=ApprovalAuthority(key, 3600, RESUME_AT),
        )

    # 6 - the human says no: nothing runs ----------------------------------------
    v6 = submit(ApprovalDecision.DENIED, "demo-6")
    show("6. The human says no - nothing runs", pending.sql, SUPPORT, v6)
    record(
        "denial refuses and audits the denier",
        v6.status is VerdictStatus.REJECT
        and v6.violations[0].code.value == "APPROVAL_DENIED"
        and v6.trace.approver is not None,
    )

    # 7 - the human approves: the exact approved bytes execute -------------------
    v7 = submit(ApprovalDecision.APPROVED, "demo-7")
    show("7. The human approves - the exact approved bytes execute", pending.sql, SUPPORT, v7)
    record(
        "approved bytes allowed, approver recorded",
        v7.status is VerdictStatus.ALLOW
        and v7.sql == pending.sql
        and v7.trace.approver is APPROVER
        and v7.trace.approved_request_id == "demo-5",
    )

    # 8 - REJECT: deep pagination is a bound, not a question ---------------------
    sql8 = "SELECT id FROM orders LIMIT 100 OFFSET 500000"
    v8 = evaluate(ProposedQuery(sql=sql8, actor=ANALYST, request_id="demo-8"), catalog)
    show("8. REJECT - deep pagination beyond the max_offset policy", sql8, ANALYST, v8)
    record(
        "deep window refused with the policy spelled out",
        v8.status is VerdictStatus.REJECT
        and v8.violations[0].code.value == "OFFSET_TOO_DEEP"
        and "10000" in v8.violations[0].hint
        and not v8.executable,
    )

    # 9 - REWRITE: a declared synonym is a mapping, never a question ----------
    sql9 = (
        "SELECT status FROM factures "
        "WHERE tenant_id = 't1' AND deleted_at IS NULL LIMIT 10"
    )
    v9 = evaluate(ProposedQuery(sql=sql9, actor=ANALYST, request_id="demo-9"), catalog)
    show("9. REWRITE - a declared synonym is canonicalised", sql9, ANALYST, v9)
    record(
        "synonym renamed to the canonical table, guards intact",
        v9.status is VerdictStatus.REWRITE
        and v9.executable
        and "FROM orders" in (v9.sql or "")
        and "factures" not in (v9.sql or "")
        and {c.kind.value for c in v9.changes} == {"RENAME_TABLE"},
    )

    # 10 - APPROVAL_REQUIRED: declarative policy triggers (increment 13) ------
    # same analyst, same catalog: the DEPLOYMENT armed a cost ceiling and
    # listed a role, and an ordinary guarded join now needs a human - with
    # reasons the approver can audit, signed like any approval
    sql10 = (
        "SELECT o.status FROM orders o JOIN users u ON o.user_id = u.id "
        "WHERE o.tenant_id = 't1' AND o.deleted_at IS NULL "
        "AND u.tenant_id = 't1' AND u.deleted_at IS NULL LIMIT 20"
    )
    armed = GuardPolicy(approval_cost_over=2, approval_roles={"analyst"})
    v10 = evaluate(
        ProposedQuery(sql=sql10, actor=ANALYST, request_id="demo-10"),
        catalog,
        armed,
        authority=ApprovalAuthority(key, 3600, MINT_AT),
    )
    show(
        "10. APPROVAL_REQUIRED - armed policy triggers (listed role, cost over ceiling)",
        sql10,
        ANALYST,
        v10,
    )
    record(
        "policy triggers escalate with auditable reasons, signed pending action",
        v10.status is VerdictStatus.APPROVAL_REQUIRED
        and not v10.executable
        and any(r.startswith("role 'analyst'") for r in v10.pending_action.reasons)
        and any(
            r.startswith("estimated cost 3 is over the policy ceiling 2")
            for r in v10.pending_action.reasons
        )
        and v10.pending_action.approval_token is not None,
    )

    pending10 = v10.pending_action
    assert pending10 is not None

    def submit10(policy: GuardPolicy) -> Verdict:
        proposal = ProposedQuery(sql=pending10.sql, actor=ANALYST, request_id="demo-10b")
        submission = ApprovalSubmission(
            decision=ApprovalDecision.APPROVED,
            approver=APPROVER,
            pending=pending10,
            original_request_id="demo-10",
        )
        return evaluate_approval(
            proposal,
            submission,
            catalog,
            policy,
            authority=ApprovalAuthority(key, 3600, RESUME_AT),
        )

    v10b = submit10(armed)
    show("10b. The human approves - armed triggers recompute identically",
         pending10.sql, ANALYST, v10b)
    record(
        "approved bytes allowed under the unchanged policy",
        v10b.status is VerdictStatus.ALLOW and v10b.sql == pending10.sql,
    )

    drifted = GuardPolicy(approval_cost_over=99, approval_roles={"analyst"})
    v10c = submit10(drifted)
    show("10c. The ceiling was relaxed after mint - the approval is stale",
         pending10.sql, ANALYST, v10c)
    record(
        "policy drift between mint and resume refuses the approval",
        v10c.status is VerdictStatus.REJECT
        and v10c.violations[0].code.value == "APPROVAL_STALE",
    )

    # 11 - one-time-use approvals (increment 14) ----------------------------
    # The deployment arms single execution and supplies the host's registry
    # (here the shipped in-memory one): an approved action resumes EXACTLY
    # ONCE, and a replay inside the TTL is refused with the reason spelled
    # out. Refused resumes consume nothing - only executable SQL does.
    one_time = GuardPolicy(
        approval_cost_over=2, approval_roles={"analyst"}, approval_one_time_use=True
    )
    v11 = evaluate(
        ProposedQuery(sql=sql10, actor=ANALYST, request_id="demo-11"),
        catalog,
        one_time,
        authority=ApprovalAuthority(key, 3600, MINT_AT),
    )
    show("11. APPROVAL_REQUIRED - one-time-use armed", sql10, ANALYST, v11)
    pending11 = v11.pending_action
    assert pending11 is not None

    registry = InMemoryApprovalRegistry()

    def submit11() -> Verdict:
        proposal = ProposedQuery(sql=pending11.sql, actor=ANALYST, request_id="demo-11b")
        submission = ApprovalSubmission(
            decision=ApprovalDecision.APPROVED,
            approver=APPROVER,
            pending=pending11,
            original_request_id="demo-11",
        )
        return evaluate_approval(
            proposal,
            submission,
            catalog,
            one_time,
            authority=ApprovalAuthority(key, 3600, RESUME_AT),
            registry=registry,
        )

    v11b = submit11()
    show("11b. The human approves - the token is consumed, once",
         pending11.sql, ANALYST, v11b)
    record(
        "approved bytes execute exactly once under one-time-use",
        v11b.status is VerdictStatus.ALLOW and v11b.sql == pending11.sql,
    )

    v11c = submit11()
    show("11c. The same approval is replayed inside its TTL - refused",
         pending11.sql, ANALYST, v11c)
    record(
        "a replayed one-time approval is refused, never executed",
        v11c.status is VerdictStatus.REJECT
        and v11c.violations[0].code.value == "APPROVAL_REPLAY",
    )

    # The one invariant an executor can rely on, demonstrated live ---------------
    record(
        "invariant: sql is set iff the verdict is executable",
        all(
            v.executable == (v.sql is not None)
            for v in (v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v10b, v10c, v11, v11b, v11c)
        ),
    )

    unexpected = [name for name, ok in checks if not ok]
    print(RULE)
    print(f"semguard {semguard.__version__} end-to-end demo: "
          f"{len(checks)} checks, {len(unexpected)} unexpected")
    print("replay note: one-time-use is armed through the policy and enforced "
          "by the host's registry - the guard itself stays stateless")
    if unexpected:
        raise SystemExit("unexpected: " + ", ".join(unexpected))


if __name__ == "__main__":
    main()
