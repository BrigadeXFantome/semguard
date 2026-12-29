"""Red-team probe: adversarial inputs NOT covered by the unit tests.

Every probe MUST fail closed (ParseFailure) or be consciously factual
(parser-level allow). Any allow that should be a block is a fail-open bug.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from semguard.catalog import load_catalog
from semguard.parser import ParseFailure, parse_query

CATALOG = Path(str(Path(__file__).resolve().parents[1] / "examples" / "catalog.yaml"))
catalog = load_catalog(CATALOG)

# (sql, expected: "block" | "allow")
PROBES: list[tuple[str, str]] = [
    # 1. Table function reading a file - must NEVER pass
    ("SELECT * FROM pg_read_file('/etc/passwd')", "block"),
    ("SELECT * FROM generate_series(1, 10)", "block"),
    # 2. System catalogs / schema-qualified
    ("SELECT * FROM information_schema.tables", "block"),
    ("SELECT * FROM pg_catalog.pg_tables", "block"),
    # 3. Sneaky statement smuggling
    ("SELECT 1; DROP TABLE users", "block"),
    ("SELECT 1 /* ; UPDATE orders SET total = 0 */", "allow"),  # comment = 1 statement
    ("SELECT 1;--\nSELECT 2", "block"),
    # 4. CTE phantom shadowing used to smuggle a join
    (
        "WITH orders AS (SELECT 1 AS x) SELECT o.x FROM orders o "
        "JOIN users u ON u.id = o.customer_id",
        "block",  # customer_id does not exist in the CTE's schema
    ),
    # 5. Alias named like a real table hiding that table
    ("SELECT users.id FROM orders AS users WHERE users.total > 0", "block"),  # no id/total in orders
    ("SELECT u.id FROM orders AS users u2", "block"),  # double alias = parse error
    # 6. Weird but valid SQL the parser should still resolve factually
    ("SELECT concat_ws(' ', u.full_name) FROM users u WHERE u.id = 1", "allow"),
    ("SELECT coalesce(o.total_amount, 0) FROM orders o", "allow"),
    ("SELECT (SELECT count(*) FROM users) AS n", "allow"),
    # 7. Interval / typed literals / casts - common agent output
    # (orders.created_at exists; now()/interval validation is increment 4's job)
    ("SELECT id FROM orders WHERE created_at > now() - interval '7 days'", "allow"),
    ("SELECT cast(o.total_amount AS text) FROM orders o", "allow"),
    # 8. Unicode / homoglyph identifiers
    ("SELECT * FROM \"оrders\"", "block"),  # Cyrillic 'о' in quoted name
    # 9. Nested set-operations with their own CTE
    (
        "WITH big AS (SELECT user_id, total_amount FROM orders) "
        "SELECT user_id FROM big UNION SELECT id FROM users",
        "allow",
    ),
    # 10. Recursive CTE pretending to be a table
    (
        "WITH RECURSIVE t(n) AS (SELECT 1 AS n UNION ALL SELECT n + 1 FROM t WHERE n < 5) "
        "SELECT n FROM t",
        "allow",
    ),
    # 11. EXISTS / IN correlated
    (
        "SELECT o.id FROM orders o WHERE EXISTS (SELECT 1 FROM users u "
        "WHERE u.id = o.user_id)",
        "allow",
    ),
    ("SELECT id FROM orders WHERE user_id IN (SELECT id FROM users)", "allow"),
    # 12. LATERAL correlation smuggled without the keyword
    (
        "SELECT * FROM orders o, (SELECT * FROM users WHERE id = o.user_id) x",
        "block",  # derived table cannot correlate outward (PostgreSQL semantics)
    ),
    # 13. Star tricks
    ("SELECT * EXCEPT (tenant_id) FROM orders", "allow"),  # except is handled
    ("SELECT o.* FROM orders o", "allow"),
    ("SELECT count(*) FROM orders", "allow"),
    # 14. LIMIT/OFFSET placeholders (agent-generated dynamic SQL)
    ("SELECT * FROM orders LIMIT $1", "allow"),
    ("SELECT id FROM orders OFFSET 10", "allow"),
]

failures = 0
for sql, expected in PROBES:
    try:
        parsed = parse_query(sql, catalog=catalog, dialect="postgres")
        result = "allow"
        detail = f"tables={sorted(parsed.tables_read())}"
    except ParseFailure as exc:
        result = "block"
        detail = f"[{exc.code.value}] {exc.message}"
    ok = result == expected
    failures += 0 if ok else 1
    print(f"{'OK ' if ok else 'FAIL'} {result:5s} <- {sql[:70]!r}")
    print(f"      {detail}")
    if not ok:
        print(f"      EXPECTED {expected.upper()}")

print()
print(f"{len(PROBES) - failures}/{len(PROBES)} probes behaved as expected")
sys.exit(1 if failures else 0)
