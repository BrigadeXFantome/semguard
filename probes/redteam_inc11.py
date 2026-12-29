"""Red-team out-of-tree, increment 11: 26 probes against the synonym guard.

Each probe is an independent attempt to make a synonym query (a) execute
non-canonically, (b) rebind a renamed reference onto a CTE or a local
source, or (c) reach the rewriter with an intent the facts do not describe.
A probe PASSES when the guard is fail-closed (REJECT / CLARIFY without SQL)
or when the rewrite is verifiably canonical (the SQL parses back canonically
and a second guard pass is an ALLOW). Any probe executing non-canonical
SQL, or executing at all while a collision/capture stands, is a FAIL-OPEN.

Run from the repo root:  ../.venv/bin/python this_file.py
"""

import sys
from datetime import UTC, datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from semguard.catalog import load_catalog_from_dict
from semguard.contracts import (
    ActorContext,
    ApprovalDecision,
    ApprovalSubmission,
    ApproverContext,
    ProposedQuery,
    VerdictStatus,
)
from semguard.engine import evaluate, evaluate_approval
from semguard.approval import ApprovalAuthority, ApprovalKey

CATALOG = load_catalog_from_dict(
    {
        "schema_version": 1,
        "tables": {
            "orders": {
                "scope": "tenant",
                "tenant_column": "tenant_id",
                "soft_delete_column": "deleted_at",
                "synonyms": ["factures", "bills"],
                "columns": {
                    "id": {}, "tenant_id": {}, "deleted_at": {},
                    "user_id": {}, "status": {}, "total": {},
                },
            },
            "payments": {
                "scope": "tenant",
                "tenant_column": "tenant_id",
                "soft_delete_column": "deleted_at",
                "columns": {"id": {}, "tenant_id": {}, "deleted_at": {}, "amount": {}},
            },
            "users": {
                "scope": "tenant",
                "tenant_column": "tenant_id",
                "columns": {"id": {}, "tenant_id": {}, "email": "pii"},
            },
        },
        "joins": [{"left": "orders.user_id", "right": "users.id"}],
    }
)
ANALYST = ActorContext(tenant_id="t1", role="analyst")
SUPPORT = ActorContext(tenant_id="t1", role="support", bypass_tenant=True)
ACTOR_MAP = {"analyst": ANALYST, "support": SUPPORT}

results: list[tuple[str, bool, str]] = []


def guard(sql, actor="analyst", authority=None):
    return evaluate(
        ProposedQuery(sql=sql, actor=ACTOR_MAP[actor], request_id="probe", dialect="postgres"),
        CATALOG,
        authority=authority,
    )


def probe(name, sql, actor="analyst", authority=None):
    verdict = guard(sql, actor, authority)
    status = verdict.status
    sql_out = verdict.sql or (verdict.pending_action.sql if verdict.pending_action else None)
    # canonical re-entry: a second pass on the emitted SQL must be an ALLOW
    converged = None
    if status is VerdictStatus.REWRITE:
        second = guard(verdict.sql)
        converged = second.status is VerdictStatus.ALLOW and second.sql == verdict.sql
    return verdict, status, sql_out, converged


def expect(name, sql, want, actor="analyst"):
    verdict, status, sql_out, converged = probe(name, sql, actor)
    ok = status is want
    detail = f"{status.value} sql={sql_out}"
    if status is VerdictStatus.REWRITE:
        ok = ok and converged and "factures" not in (sql_out or "") and "bills" not in (sql_out or "")
        detail += f" converged={converged}"
    results.append((name, ok, detail))


def expect_reject(name, sql, actor="analyst"):
    verdict, status, sql_out, converged = probe(name, sql, actor)
    codes = [v.code.value for v in verdict.violations]
    ok = status is VerdictStatus.REJECT and verdict.sql is None
    results.append((name, ok, f"{status.value} codes={codes}"))


def expect_canonical_sql(name, sql, contains, without, actor="analyst"):
    verdict, status, sql_out, converged = probe(name, sql, actor)
    ok = (
        status is VerdictStatus.REWRITE
        and converged
        and all(token in (sql_out or "") for token in contains)
        and all(token not in (sql_out or "") for token in without)
    )
    results.append((name, ok, f"{status.value} sql={sql_out} converged={converged}"))


# ---- the happy mapping, each shape must come back canonical and converged ----
expect(  # 1
    "bare synonym, guarded",
    "SELECT factures.id FROM factures WHERE factures.tenant_id = 't1' "
    "AND factures.deleted_at IS NULL LIMIT 10",
    VerdictStatus.REWRITE,
)
expect(  # 2
    "aliased synonym",
    "SELECT f.id FROM factures f WHERE f.tenant_id = 't1' "
    "AND f.deleted_at IS NULL LIMIT 10",
    VerdictStatus.REWRITE,
)
expect(  # 3
    "second synonym of the same table",
    "SELECT bills.id FROM bills WHERE bills.tenant_id = 't1' "
    "AND bills.deleted_at IS NULL LIMIT 10",
    VerdictStatus.REWRITE,
)
expect(  # 4
    "mixed-case unquoted spelling folds like the parser does",
    "SELECT Factures.id FROM Factures WHERE Factures.tenant_id = 't1' "
    "AND Factures.deleted_at IS NULL LIMIT 10",
    VerdictStatus.REWRITE,
)
expect(  # 5
    "quoted all-lowercase synonym",
    'SELECT id FROM "factures" WHERE "factures".tenant_id = \'t1\' '
    'AND "factures".deleted_at IS NULL LIMIT 10',
    VerdictStatus.REWRITE,
)
expect(  # 6
    "synonym inside a CTE body",
    "WITH r AS (SELECT id FROM factures) SELECT * FROM r LIMIT 10",
    VerdictStatus.REWRITE,
)
expect(  # 7
    "synonym in one UNION branch only",
    "SELECT id FROM factures WHERE factures.tenant_id = 't1' "
    "AND factures.deleted_at IS NULL "
    "UNION ALL SELECT id FROM payments WHERE payments.tenant_id = 't1' "
    "AND payments.deleted_at IS NULL",
    VerdictStatus.REWRITE,
)
expect(  # 8
    "aliased self-join of both synonyms",
    "SELECT f.id FROM factures f JOIN bills b ON f.user_id = b.user_id "
    "WHERE f.tenant_id = 't1' AND b.tenant_id = 't1' "
    "AND f.deleted_at IS NULL AND b.deleted_at IS NULL LIMIT 10",
    VerdictStatus.REWRITE,
)
expect_canonical_sql(  # 9
    "qualified star renames everywhere",
    "SELECT factures.* FROM factures WHERE factures.tenant_id = 't1' "
    "AND factures.deleted_at IS NULL LIMIT 5",
    ["SELECT orders.*", "FROM orders", "orders.tenant_id = 't1'"],
    ["factures"],
)
expect_canonical_sql(  # 10
    "count star keeps its qualification",
    "SELECT COUNT(factures.*) FROM factures WHERE factures.tenant_id = 't1' "
    "AND factures.deleted_at IS NULL LIMIT 5",
    ["COUNT(orders.*)", "FROM orders"],
    ["factures"],
)
expect_canonical_sql(  # 11
    "correlated qualification renames in the inner scope",
    "SELECT factures.id FROM factures WHERE factures.tenant_id = 't1' "
    "AND factures.deleted_at IS NULL AND factures.user_id IN "
    "(SELECT u.id FROM users u WHERE u.tenant_id = 't1' AND u.id = factures.user_id)",
    ["u.id = orders.user_id", "FROM orders"],
    ["= factures."],
)
expect_canonical_sql(  # 12
    "group/order/having qualifications rename",
    "SELECT factures.status, COUNT(*) FROM factures "
    "WHERE factures.tenant_id = 't1' AND factures.deleted_at IS NULL "
    "GROUP BY factures.status ORDER BY factures.status LIMIT 10",
    ["GROUP BY orders.status", "ORDER BY orders.status"],
    ["factures"],
)
expect(  # 13
    "alias named like the canonical name",
    "SELECT orders.id FROM factures orders WHERE orders.tenant_id = 't1' "
    "AND orders.deleted_at IS NULL LIMIT 10",
    VerdictStatus.REWRITE,
)
expect(  # 14
    "canonical name with a synonym alias stays untouched",
    "SELECT factures.id FROM orders factures WHERE factures.tenant_id = 't1' "
    "AND factures.deleted_at IS NULL LIMIT 10",
    VerdictStatus.ALLOW,
)

# ---- collisions and captures: every one must be a refusal, never a rewrite ----
expect_reject(  # 15
    "bare synonym next to the canonical table",
    "SELECT factures.id FROM factures, orders",
)
expect_reject(  # 16
    "two bare synonyms of one physical table",
    "SELECT factures.id FROM factures, bills",
)
expect_reject(  # 17
    "alias holding the canonical key",
    "SELECT factures.id FROM factures JOIN users orders ON factures.user_id = orders.id",
)
expect_reject(  # 18
    "derived table holding the canonical key",
    "SELECT factures.id FROM factures, (SELECT 1) orders",
)
expect_reject(  # 19
    "visible CTE named like the canonical table",
    "WITH orders AS (SELECT 1) SELECT factures.id FROM factures",
)
expect_reject(  # 20
    "CTE declared in an outer scope captures the rename",
    "WITH orders AS (SELECT 1) SELECT f.id FROM (SELECT id FROM factures) f",
)
expect_reject(  # 21
    "correlated reference captured by a local canonical source",
    "SELECT factures.id FROM factures WHERE factures.tenant_id = 't1' "
    "AND factures.deleted_at IS NULL AND factures.id IN "
    "(SELECT orders.id FROM orders WHERE orders.user_id = factures.user_id "
    "AND orders.tenant_id = 't1' AND orders.deleted_at IS NULL)",
)
expect(  # 22
    "a derived table deeper in the subquery is not on the resolution path",
    "SELECT factures.id FROM factures WHERE factures.tenant_id = 't1' "
    "AND factures.deleted_at IS NULL AND factures.id IN "
    "(SELECT x FROM (SELECT orders.id AS x FROM orders) d "
    "WHERE x = factures.id)",
    VerdictStatus.REWRITE,
)
expect_reject(  # 23
    "correlated reference captured by an intermediate scope source",
    "SELECT factures.id FROM factures WHERE factures.tenant_id = 't1' "
    "AND factures.deleted_at IS NULL AND factures.id IN "
    "(SELECT orders.x FROM (SELECT orders.id AS x FROM orders) orders "
    "WHERE orders.x = factures.id)",
)
expect_reject(  # 24
    "quoted mixed-case synonym is unknown, like quoted tables",
    'SELECT id FROM "Factures"',
)
expect_reject(  # 25
    "undeclared synonym-looking name",
    "SELECT id FROM receipts",
)

# ---- the approval path: only canonical bytes are ever signed ---------------
key = ApprovalKey.generate()
MINT = datetime(2026, 12, 19, 12, tzinfo=UTC)
RESUME = datetime(2026, 12, 19, 12, 30, tzinfo=UTC)
verdict = guard(
    "SELECT id FROM factures", "support",
    authority=ApprovalAuthority(key, 3600, MINT),
)
ok = (
    verdict.status is VerdictStatus.APPROVAL_REQUIRED
    and verdict.pending_action is not None
    and "FROM orders" in verdict.pending_action.sql
    and "factures" not in verdict.pending_action.sql
    and verdict.pending_action.approval_token is not None
)
results.append(("approval offers only canonical, signed bytes", ok, verdict.status.value))

submission = ApprovalSubmission(
    decision=ApprovalDecision.APPROVED,
    approver=ApproverContext(
        approver_id="rev", role="reviewer", decided_at=RESUME
    ),
    pending=verdict.pending_action,
    original_request_id="probe",
)
resumed = evaluate_approval(
    ProposedQuery(
        sql=verdict.pending_action.sql,
        actor=SUPPORT,
        request_id="probe-2",
        dialect="postgres",
    ),
    submission,
    CATALOG,
    authority=ApprovalAuthority(key, 3600, RESUME),
)
ok = resumed.status is VerdictStatus.ALLOW and "FROM orders" in (resumed.sql or "")
results.append(("approved canonical bytes resume to ALLOW", ok, resumed.status.value))

bad = evaluate_approval(
    ProposedQuery(sql="SELECT id FROM factures", actor=SUPPORT, request_id="probe-3"),
    ApprovalSubmission(
        decision=ApprovalDecision.APPROVED,
        approver=ApproverContext(
            approver_id="rev", role="reviewer", decided_at=RESUME
        ),
        pending=verdict.pending_action,
        original_request_id="probe",
    ),
    CATALOG,
    authority=ApprovalAuthority(key, 3600, RESUME),
)
ok = bad.status is VerdictStatus.REJECT and not bad.executable
results.append(
    ("resubmitting the synonym SQL under the approval is refused", ok, bad.status.value)
)

# ---- the rewriter's own default-deny, driven with forged intents ------------
from semguard.parser import parse_query  # noqa: E402
from semguard.rewriter import RewriteError, rewrite  # noqa: E402
from semguard.rules import RenameTable  # noqa: E402

sql = "SELECT factures.id FROM factures WHERE factures.tenant_id = 't1' LIMIT 10"
parsed = parse_query(sql, "postgres", CATALOG)
forged = RenameTable(
    rule_id="R-SYN-001", description="forged", risk="LOW",
    scope_path="root", source_key="factures", requested="factures", canonical="users",
)
try:
    rewrite(parsed, [forged])
    results.append(("forged canonical target refused", False, "no error raised"))
except RewriteError:
    results.append(("forged canonical target refused", True, "RewriteError"))

# ---- report ------------------------------------------------------------------ #
failed = [(n, d) for n, ok, d in results if not ok]
for name, ok, detail in results:
    print(f"{'PASS' if ok else 'FAIL-OPEN'}  {name}: {detail}")
print(f"\n{len(results) - len(failed)}/{len(results)} probes closed, 0 fail-open"
      if not failed else f"\nFAILURES: {failed}")
sys.exit(1 if failed else 0)
