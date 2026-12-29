"""Independent red-team probe for the increment-5 rewriter (outside pytest).

Each probe runs the full verification loop:
  parse -> rules -> rewrite -> re-parse -> rules
and asserts the loop converges (no violations, no intents) and the
rewritten SQL contains the injected guard. Any FAIL = fail-open or
instability. Run: python scripts/probe_rewriter_redteam.py
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from semguard.catalog import load_catalog  # noqa: E402
from semguard.contracts import ActorContext  # noqa: E402
from semguard.parser import parse_query  # noqa: E402
from semguard.rewriter import RewriteError, rewrite  # noqa: E402
from semguard.rules import evaluate_rules  # noqa: E402

CATALOG = load_catalog(str(Path(__file__).resolve().parents[1] / "examples" / "catalog.yaml"))

PROBES: list[tuple[str, str, dict]] = [
    # (label, sql, actor overrides)
    ("basic", "SELECT id FROM users", {}),
    ("or-tree", "SELECT id FROM users WHERE country_code = 'FR' OR country_code = 'DE'", {}),
    ("or-exists",
     "SELECT u.id FROM users u WHERE EXISTS (SELECT 1 FROM orders o WHERE o.user_id = u.id) "
     "OR u.country_code = 'FR'", {}),
    ("in-subquery-in-where", "SELECT o.id FROM orders o WHERE o.user_id IN (SELECT id FROM users)", {}),
    ("not-wrapped-or", "SELECT id FROM users WHERE NOT (country_code = 'FR' OR country_code = 'DE')", {}),
    ("deep-cte-chain",
     "WITH a AS (SELECT id FROM orders), b AS (SELECT id FROM a WHERE id > 1) SELECT * FROM b", {}),
    ("recursive", "WITH RECURSIVE r(id) AS (SELECT id FROM users UNION ALL "
     "SELECT id + 1 FROM r WHERE id < 100) SELECT id FROM r", {}),
    ("union-3-branches",
     "SELECT id FROM users UNION SELECT id FROM orders UNION SELECT id FROM users", {}),
    ("tenant-quote", "SELECT id FROM users", {"tenant_id": "t'1"}),
    ("tenant-drop-table", "SELECT id FROM users", {"tenant_id": "'; DROP TABLE users;--"}),
    ("tenant-unicode", "SELECT id FROM users", {"tenant_id": "café\"x\""}),
    ("tenant-int", "SELECT id FROM users", {"tenant_id": 12345}),
]


def run_probe(catalog, sql: str, dialect: str, overrides: dict) -> str:
    kwargs = {"tenant_id": "t1", "role": "analyst", **overrides}
    actor = ActorContext(**kwargs)
    p1 = parse_query(sql, dialect, catalog)
    r1 = evaluate_rules(p1, actor)
    if r1.violations:
        return "SKIP-RULE-REJECT"
    w1 = rewrite(p1, r1.intents)
    p2 = parse_query(w1.sql, dialect, catalog)
    r2 = evaluate_rules(p2, actor)
    if r2.violations or r2.intents:
        return "FAIL-LOOP-DIRTY"
    w2 = rewrite(p2, r2.intents)
    if w2.sql != w1.sql:
        return "FAIL-NOT-IDEMPOTENT"
    if p2.tables_read() != p1.tables_read():
        return "FAIL-TABLES-CHANGED"
    return "PASS"


def main() -> int:
    failures = 0
    for label, sql, overrides in PROBES:
        for dialect in ("postgres", "duckdb", "snowflake"):
            try:
                status = run_probe(CATALOG, sql, dialect, overrides)
            except RewriteError:
                status = "FAIL-REWRITE-ERROR"
            except Exception as exc:  # noqa: BLE001
                status = f"FAIL-EXC:{type(exc).__name__}: {str(exc)[:60]}"
            mark = "ok " if status == "PASS" else "!! "
            if status != "PASS" and status != "SKIP-RULE-REJECT":
                failures += 1
            print(f"{mark}{label:22} [{dialect:9}] {status}")
    # injection-specific proof: the guard's own re-parse must read back
    # the EXACT original tenant value from the escaped literal (if a value
    # could splice SQL, the re-parse would see different text).
    for value, dialect in [("'; DROP TABLE users;--", "postgres"), ("t'1", "postgres"), ("a\\b", "snowflake"), ('caf\u00e9"x"', "duckdb")]:
        status = run_probe(CATALOG, "SELECT id FROM users", dialect, {"tenant_id": value})
        actor = ActorContext(tenant_id=value, role="analyst")
        p1 = parse_query("SELECT id FROM users", dialect, CATALOG)
        r1 = evaluate_rules(p1, actor)
        w1 = rewrite(p1, r1.intents)
        p2 = parse_query(w1.sql, dialect, CATALOG)
        facts = [f for f in p2.root.predicates if f.column == "tenant_id"]
        if status != "PASS" or not facts or facts[0].rhs_value != value:
            print(f"!! INJECTION-LEAK [{dialect}] value={value!r} read-back={facts[0].rhs_value if facts else None!r} status={status}")
            failures += 1
        else:
            print(f"ok INJECTION-SAFE [{dialect}] value={value!r} round-trips")
    print(f"\n{'ALL PROBES PASS' if failures == 0 else f'{failures} PROBES FAILED'}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
