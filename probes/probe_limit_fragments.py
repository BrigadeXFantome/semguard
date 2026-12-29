"""Probe: how sqlglot prints standalone Limit nodes (before/after fragments)."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from sqlglot import exp, parse_one  # noqa: E402

# 1) plain number limit
node = exp.Limit(expression=exp.Literal.number(100))
print("plain:", repr(node.sql(dialect="postgres")))

# 2) limit with offset (how the parser represents OFFSET)
parsed = parse_one("SELECT id FROM users LIMIT 5000 OFFSET 10", read="postgres")
lim = parsed.args.get("limit")
print("type:", type(lim).__name__)
print("args keys:", list(lim.args.keys()) if lim else None)
print("with offset BEFORE:", repr(lim.sql(dialect="postgres")) if lim else None)
lim.set("expression", exp.Literal.number(1000))
print("with offset AFTER:", repr(lim.sql(dialect="postgres")) if lim else None)

# 3) the same for all three dialects
for d in ("postgres", "duckdb", "snowflake"):
    p = parse_one("SELECT id FROM users LIMIT 5000 OFFSET 10", read=d)
    l = p.args.get("limit")
    print(d, "->", repr(l.sql(dialect=d)) if l else "no limit arg")

# 4) printed predicate fragments
from semguard.catalog import load_catalog  # noqa: E402
from semguard.parser import parse_query  # noqa: E402

catalog = load_catalog(str(Path(__file__).resolve().parents[1] / "examples" / "catalog.yaml"))
q = parse_query("SELECT u.id FROM users u WHERE u.country_code = 'FR' OR u.id = 3", "postgres", catalog)
scope = q.scope("root")
where = scope.node.args.get("where")
print("where sql:", where.sql(dialect="postgres"))
