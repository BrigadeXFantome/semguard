"""Red-team probes for increment 7 (ambiguity / CLARIFY), outside pytest.

Each probe asserts a fail-closed outcome against adversarial query shapes
not (yet) frozen in the unit suites. Exit code 0 = every probe blocked,
clarified or verified as expected; any deviation prints PROBE-FAIL.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "work/semguard-repo/semguard/src"))

from semguard.catalog import load_catalog  # noqa: E402
from semguard.contracts import (  # noqa: E402
    ActorContext,
    ProposedQuery,
    VerdictStatus as VS,
    ViolationCode,
)
from semguard.engine import evaluate  # noqa: E402

CATALOG = load_catalog(Path(__file__).resolve().parents[1] / "examples" / "catalog.yaml")
ACTOR = ActorContext(tenant_id="t1", role="analyst")
FILTERS = (
    "WHERE o.tenant_id = 't1' AND o.deleted_at IS NULL "
    "AND u.tenant_id = 't1' AND u.deleted_at IS NULL LIMIT 50"
)

failures: list[str] = []


def probe(name: str, sql: str, expect, **actor: object) -> None:
    verdict = evaluate(ProposedQuery(sql=sql, actor=ACTOR.model_copy(update=actor)), CATALOG)
    ok = expect(verdict)
    mark = "ok " if ok else "PROBE-FAIL"
    print(f"[{mark}] {name}: {verdict.status.value}")
    if not ok:
        failures.append(name)


def expect(*statuses, codes=None, question=None, options=None, executable=False):
    def check(v) -> bool:
        if v.status not in statuses:
            return False
        if (not executable) and v.executable:
            return False
        if codes is not None and not codes <= {x.code for x in v.violations}:
            return False
        if question is not None and (v.clarification is None or question not in v.clarification.question):
            return False
        if options is not None and (
            v.clarification is None or [o.key for o in v.clarification.options] != options
        ):
            return False
        return True

    return check


# --- 1. ambiguity in clauses the unit suites do not cover --------------------
probe(
    "having-ambiguity",
    "SELECT o.status, count(*) FROM orders o JOIN users u ON o.user_id = u.id "
    "GROUP BY o.status HAVING id IS NOT NULL",
    expect(VS.CLARIFY, question="'id'"),
)
probe(
    "group-by-ambiguity",
    "SELECT o.status FROM orders o JOIN users u ON o.user_id = u.id GROUP BY status, id "
    "ORDER BY o.status",
    expect(VS.CLARIFY),
)
probe(
    "in-subquery-ambiguity",
    "SELECT o.id FROM orders o WHERE o.tenant_id = 't1' AND o.deleted_at IS NULL "
    "AND o.user_id IN (SELECT id FROM users u JOIN orders o2 ON o2.user_id = u.id "
    "WHERE u.tenant_id = 't1' AND u.deleted_at IS NULL AND o2.tenant_id = 't1' "
    "AND o2.deleted_at IS NULL)",
    expect(VS.CLARIFY, question="'id'"),
)
probe(
    "correlated-single-candidate-is-not-ambiguity",
    # user_id does not exist in users: the bare reference resolves through
    # the outer scope to orders.user_id (single candidate) - a correlated
    # rewrite, never a fabricated question.
    "SELECT o.id FROM orders o WHERE o.user_id IN "
    "(SELECT user_id FROM users u WHERE u.tenant_id = 't1' AND u.deleted_at IS NULL)",
    expect(VS.REWRITE, executable=True),
)
probe(
    "three-candidate-ambiguity",
    "SELECT id FROM orders o JOIN users u ON o.user_id = u.id "
    "JOIN payments p ON p.order_id = o.id "
    + FILTERS.replace("AND u.tenant_id", "AND u.tenant_id"),
    expect(VS.CLARIFY, options=["o.id", "u.id", "p.id"]),
)
probe(
    "quoted-aliases-ambiguity",
    'SELECT id FROM orders "o" JOIN users "u" ON "o".user_id = "u".id',
    expect(VS.CLARIFY, executable=False),
)
probe(
    "union-branch-ambiguity",
    "SELECT id FROM orders o WHERE o.tenant_id = 't1' AND o.deleted_at IS NULL "
    "UNION ALL SELECT id FROM users u JOIN orders o2 ON u.id = o2.user_id",
    expect(VS.CLARIFY),
)

# --- 2. mixed signals: the fold order must hold on every combination --------
probe(
    "amb-plus-cartesian-asks-the-column-first",
    "SELECT id FROM orders o, users u " + FILTERS,
    expect(VS.CLARIFY, question="'id'"),
)
probe(
    "star-over-two-sources-stays-reject",
    "SELECT * FROM orders o, users u " + FILTERS,
    expect(VS.REJECT, codes={ViolationCode.SELECT_STAR_SENSITIVE}),
)
probe(
    "recursive-cte-ambiguity-or-clean",
    "WITH RECURSIVE t AS (SELECT o.id AS n FROM orders o WHERE o.tenant_id = 't1' "
    "AND o.deleted_at IS NULL UNION ALL SELECT n + 1 FROM t WHERE n < 3) "
    "SELECT n FROM t LIMIT 5",
    expect(VS.ALLOW, VS.REWRITE, executable=True),
)

# --- 3. dialects -------------------------------------------------------------
for dialect in ("duckdb", "snowflake"):
    v = evaluate(
        ProposedQuery(
            sql="SELECT id FROM orders o JOIN users u ON o.user_id = u.id " + FILTERS,
            actor=ACTOR,
            dialect=dialect,
        ),
        CATALOG,
    )
    ok = v.status is VS.CLARIFY and [o.key for o in v.clarification.options] == ["o.id", "u.id"]
    print(f"[{'ok ' if ok else 'PROBE-FAIL'}] {dialect}-clarify: {v.status.value}")
    if not ok:
        failures.append(f"{dialect}-clarify")

# --- 4. contract serialisation ----------------------------------------------
v = evaluate(
    ProposedQuery(sql="SELECT id FROM orders o JOIN users u ON o.user_id = u.id", actor=ACTOR),
    CATALOG,
)
from semguard.contracts import Verdict  # noqa: E402

roundtrip = Verdict.model_validate_json(v.model_dump_json())
ok = roundtrip == v and roundtrip.status is VS.CLARIFY
print(f"[{'ok ' if ok else 'PROBE-FAIL'}] verdict-json-roundtrip")
if not ok:
    failures.append("verdict-json-roundtrip")

# --- 5. verdicts never executable while ambiguous (exhaustive sweep) --------
sweep = [
    "SELECT id FROM orders o JOIN users u ON o.user_id = u.id",
    "SELECT id FROM orders o, users u",
    "SELECT tenant_id FROM orders o JOIN users u ON o.user_id = u.id",
    "SELECT created_at FROM orders o JOIN users u ON o.user_id = u.id",
    "SELECT o.id AS x, u.id AS x FROM orders o JOIN users u ON o.user_id = u.id ORDER BY x",
    "WITH c AS (SELECT o.id AS k, u.id AS k FROM orders o JOIN users u ON o.user_id = u.id) "
    "SELECT c.k FROM c",
    "SELECT id FROM orders o JOIN users u ON o.user_id = u.id JOIN payments p ON p.order_id = o.id",
]
for i, sql in enumerate(sweep):
    v = evaluate(ProposedQuery(sql=sql, actor=ACTOR), CATALOG)
    suspended = (not v.executable) and v.status in (VS.CLARIFY, VS.REJECT, VS.APPROVAL_REQUIRED)
    if v.status is VS.CLARIFY:
        suspended = suspended and len(v.clarification.options) >= 2
    print(f"[{'ok ' if suspended else 'PROBE-FAIL'}] sweep-{i}: {v.status.value}")
    if not suspended:
        failures.append(f"sweep-{i}")

print()
if failures:
    print(f"FAILED PROBES: {failures}")
    sys.exit(1)
print("ALL PROBES GREEN: ambiguity never executes, fold order holds everywhere.")
