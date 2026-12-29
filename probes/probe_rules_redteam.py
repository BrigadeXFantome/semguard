"""Independent red-team probe of the RULE layer (increment 4).

Adversarial inputs deliberately NOT in the pytest suite. Each probe states
its expected outcome; any deviation is a finding to fix or freeze.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from semguard.catalog import load_catalog
from semguard.contracts import ActorContext
from semguard.parser import ParseFailure, parse_query
from semguard.rules import AddTenantFilter, evaluate_rules

catalog = load_catalog(Path(str(Path(__file__).resolve().parents[1] / "examples" / "catalog.yaml")))
actor = ActorContext(tenant_id="t1", role="analyst")

PROBES: list[tuple[str, dict, list[str]]] = [
    # (sql, actor_overrides, expected code/intent snippets, empty = clean)
    (
        # shadow CTE hides the real orders table: no tenant scope read at all
        "WITH orders AS (SELECT 1 AS x) SELECT o.x FROM orders o LIMIT 5",
        {},
        [],
    ),
    (
        # PII via scalar subquery in the select list
        "SELECT (SELECT u.email FROM users u WHERE u.tenant_id = 't1' "
        "AND u.deleted_at IS NULL) AS leak FROM countries LIMIT 5",
        {},
        ["PII_DENIED"],
    ),
    (
        # PII via correlated scalar subquery
        "SELECT o.id, (SELECT u.email FROM users u WHERE u.id = o.user_id "
        "AND u.tenant_id = 't1' AND u.deleted_at IS NULL) FROM orders o "
        "WHERE o.tenant_id = 't1' AND o.deleted_at IS NULL LIMIT 5",
        {},
        ["PII_DENIED"],
    ),
    (
        # correlated literal tenant filter inside EXISTS: valid for u
        "SELECT o.id FROM orders o WHERE o.tenant_id = 't1' "
        "AND o.deleted_at IS NULL AND EXISTS (SELECT 1 FROM users u "
        "WHERE u.id = o.user_id AND u.tenant_id = 't1' "
        "AND u.deleted_at IS NULL) LIMIT 5",
        {},
        [],
    ),
    (
        # bypass_tenant does not bypass the join declaration rule (nor the
        # soft-delete convention: only tenant isolation is bypassed)
        "SELECT o.id FROM orders o JOIN payments p ON o.user_id = p.order_id LIMIT 5",
        {"bypass_tenant": True},
        ["FORBIDDEN_JOIN", "AddSoftDeleteFilter"],
    ),
    (
        # ORDER BY sneak-reading a restricted column
        "SELECT o.id FROM orders o WHERE o.tenant_id = 't1' AND o.deleted_at IS NULL "
        "ORDER BY o.gross_margin LIMIT 5",
        {},
        ["SENSITIVE_COLUMN_DENIED"],
    ),
    (
        # GROUP BY sneak-reading a restricted column
        "SELECT o.id FROM orders o WHERE o.tenant_id = 't1' AND o.deleted_at IS NULL "
        "GROUP BY o.gross_margin LIMIT 5",
        {},
        ["SENSITIVE_COLUMN_DENIED"],
    ),
    (
        # window ORDER sneak-reading a restricted column
        "SELECT o.id, rank() OVER (ORDER BY o.gross_margin) AS r FROM orders o "
        "WHERE o.tenant_id = 't1' AND o.deleted_at IS NULL LIMIT 5",
        {},
        ["SENSITIVE_COLUMN_DENIED"],
    ),
    (
        # clean by the book (with grants)
        "SELECT u.email, o.gross_margin FROM orders o JOIN users u ON o.user_id = u.id "
        "WHERE o.tenant_id = 't1' AND o.deleted_at IS NULL "
        "AND u.tenant_id = 't1' AND u.deleted_at IS NULL LIMIT 50",
        {"pii_allowed": True, "restricted_allowed": True},
        [],
    ),
    (
        # same query without grants: double denial
        "SELECT u.email, o.gross_margin FROM orders o JOIN users u ON o.user_id = u.id "
        "WHERE o.tenant_id = 't1' AND o.deleted_at IS NULL "
        "AND u.tenant_id = 't1' AND u.deleted_at IS NULL LIMIT 50",
        {},
        ["PII_DENIED", "SENSITIVE_COLUMN_DENIED"],
    ),
    (
        # tenant column itself is internal: readable
        "SELECT o.tenant_id FROM orders o WHERE o.tenant_id = 't1' "
        "AND o.deleted_at IS NULL LIMIT 5",
        {},
        [],
    ),
    (
        # deleted_at displayed but not filtered: intent, not tamper
        "SELECT o.id, o.deleted_at FROM orders o WHERE o.tenant_id = 't1' LIMIT 5",
        {},
        ["AddSoftDeleteFilter"],
    ),
    (
        # md5 hashing of a PII column still reads the PII column
        "SELECT md5(u.email) AS h FROM users u WHERE u.tenant_id = 't1' "
        "AND u.deleted_at IS NULL LIMIT 5",
        {},
        ["PII_DENIED"],
    ),
]

failures = 0
for sql, overrides, expected in PROBES:
    kwargs = {"tenant_id": "t1", "role": "analyst"} | overrides
    try:
        parsed = parse_query(sql, "postgres", catalog)
    except ParseFailure as exc:
        print(f"PARSE-REJECT [{exc.code.value}] {sql[:60]!r}")
        continue
    report = evaluate_rules(parsed, ActorContext(**kwargs))
    got = sorted({v.code.value for v in report.violations}) + sorted(
        {type(i).__name__ for i in report.intents}
    )
    missing = [e for e in expected if e not in got]
    extra_violations = [g for g in got if g not in expected]
    ok = not missing and not extra_violations
    failures += 0 if ok else 1
    mark = "OK  " if ok else "FAIL"
    print(f"{mark} {sql[:64]!r}")
    print(f"     got={got}")
    if missing:
        print(f"     MISSING {missing}")
    if extra_violations:
        print(f"     UNEXPECTED {extra_violations}")

print()
print(f"{len(PROBES) - failures}/{len(PROBES)} rule probes behaved as expected")
sys.exit(1 if failures else 0)
