"""Pre-implementation probe: what do rules emit for rewriter edge cases?"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from semguard.catalog import load_catalog  # noqa: E402
from semguard.contracts import ActorContext  # noqa: E402
from semguard.parser import parse_query  # noqa: E402
from semguard.rules import evaluate_rules  # noqa: E402
from semguard.catalog import load_catalog_from_dict  # noqa: E402

CATALOG = load_catalog(str(Path(__file__).resolve().parents[1] / "examples" / "catalog.yaml"))
ACTOR = ActorContext(tenant_id="t1", role="analyst")

CASES = [
    ("simple", "SELECT * FROM users", "postgres"),
    ("join", "SELECT o.id FROM orders o JOIN users u ON o.user_id = u.id", "postgres"),
    ("cte", "WITH r AS (SELECT * FROM orders) SELECT * FROM r", "postgres"),
    ("exists", "SELECT * FROM users u WHERE EXISTS (SELECT 1 FROM orders o WHERE o.user_id = u.id)", "postgres"),
    ("union", "SELECT id FROM users UNION SELECT id FROM orders", "postgres"),
    ("global", "SELECT code FROM countries", "postgres"),
    ("qualified", "SELECT id FROM users WHERE tenant_id = 't1' AND deleted_at IS NULL", "postgres"),
    ("cap", "SELECT id FROM users WHERE tenant_id = 't1' AND deleted_at IS NULL LIMIT 5000", "postgres"),
    ("offset", "SELECT id FROM users WHERE tenant_id = 't1' AND deleted_at IS NULL LIMIT 5000 OFFSET 20", "postgres"),
    ("groupby", "SELECT status, count(*) FROM orders GROUP BY status HAVING count(*) > 5", "postgres"),
    ("wrapper", "(SELECT id FROM users) LIMIT 5000", "postgres"),
    ("inner-limit", "SELECT * FROM (SELECT id FROM orders LIMIT 5) x", "postgres"),
    ("quoted-alias", 'SELECT u.id FROM users AS "Users"', "postgres"),
    ("quoted-table", 'SELECT id FROM "users"', "postgres"),
    ("scalar-sub", "SELECT u.id, (SELECT count(*) FROM orders o WHERE o.user_id = u.id) FROM users u", "postgres"),
    ("recursive", "WITH RECURSIVE r(id) AS (SELECT id FROM users UNION ALL SELECT id + 1 FROM r WHERE id < 100) SELECT id FROM r", "postgres"),
    ("or-where", "SELECT id FROM users WHERE country_code = 'FR' OR country_code = 'DE'", "postgres"),
    ("not-where", "SELECT id FROM users WHERE NOT (country_code = 'FR')", "postgres"),
    ("duckdb", "SELECT * FROM users", "duckdb"),
    ("snowflake", "SELECT * FROM users", "snowflake"),
]

for label, sql, dialect in CASES:
    try:
        parsed = parse_query(sql, dialect, CATALOG)
    except Exception as exc:  # noqa: BLE001
        print(f"{label:15} PARSE-FAIL {type(exc).__name__}: {exc}")
        continue
    report = evaluate_rules(parsed, ACTOR)
    status = "VIOLATIONS " + str([v.code.value for v in report.violations]) if report.violations else "intents"
    print(f"{label:15} {status}:")
    for intent in report.intents:
        print(f"    {type(intent).__name__} {intent.description}")
    if not report.intents and not report.violations:
        print("    (clean - nothing to rewrite)")

# USING probe on pair_catalog
PAIR = load_catalog_from_dict(
    {
        "schema_version": 1,
        "tables": {
            "t1": {"scope": "tenant", "tenant_column": "tenant_id", "columns": {"id": {}, "tenant_id": {}, "k": {}}},
            "t2": {"scope": "tenant", "tenant_column": "tenant_id", "columns": {"id": {}, "tenant_id": {}, "k": {}}},
        },
        "joins": [{"left": "t1.k", "right": "t2.k"}],
    }
)
for label, sql in [
    ("using-tenant", "SELECT * FROM t1 JOIN t2 USING (tenant_id)"),
    ("self-join", "SELECT u1.id FROM users u1 JOIN users u2 ON u1.id = u2.id"),
]:
    try:
        parsed = parse_query(sql, "postgres", CATALOG if label == "self-join" else PAIR)
    except Exception as exc:  # noqa: BLE001
        print(f"{label:15} PARSE-FAIL {type(exc).__name__}: {exc}")
        continue
    report = evaluate_rules(parsed, ACTOR)
    status = "VIOLATIONS " + str([v.code.value for v in report.violations]) if report.violations else "intents"
    print(f"{label:15} {status}:")
    for intent in report.intents:
        print(f"    {type(intent).__name__} {intent.description}")
    if not report.intents and not report.violations:
        print("    (clean - nothing to rewrite)")
