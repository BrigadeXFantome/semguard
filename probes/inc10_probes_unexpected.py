"""Sondage inc10-5 : analyse des deux verdicts inattendus."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from sqlglot import exp, parse_one

from semguard.catalog import load_catalog
from semguard.contracts import ActorContext, ProposedQuery
from semguard.engine import evaluate

CAT = load_catalog(str(Path(__file__).resolve().parents[1] / "examples" / "catalog.yaml"))
ACTOR = ActorContext(tenant_id="t1", role="analyst")

# --- 1. OFFSET 7 ROWS : que modélise sqlglot ? --------------------------------
for sql in [
    "SELECT id FROM orders LIMIT 100 OFFSET 7 ROWS",
    "SELECT id FROM orders OFFSET 7 ROWS",
]:
    node = parse_one(sql, dialect="postgres")
    print(f"SQL: {sql!r}")
    print(f"    type={type(node).__name__}")
    off = node.args.get("offset")
    print(f"    offset node={type(off).__name__ if off else None} sql={off.sql() if off else None}")
    if off:
        val = off.args.get("expression")
        print(f"    expression={type(val).__name__} -> {val.sql()!r}")
    print(f"    regen={node.sql(dialect='postgres')!r}")
print()

# verdict complet du cas ROWS
v = evaluate(
    ProposedQuery(sql="SELECT id FROM orders LIMIT 100 OFFSET 7 ROWS", actor=ACTOR, request_id="p"),
    CAT,
)
print("OFFSET 7 ROWS ->", v.status.value)
print("  sql =", v.sql)
for c in v.changes:
    print("  change:", c.kind.value, "after=", c.after)
for x in v.violations:
    print("  refused:", x.code.value, "-", x.message)
print()

# --- 2. TABLE users OFFSET 5 : pourquoi REJECT ? -------------------------------
v2 = evaluate(
    ProposedQuery(sql="TABLE users OFFSET 5", actor=ACTOR, request_id="p"), CAT
)
print("TABLE users OFFSET 5 ->", v2.status.value)
for x in v2.violations:
    print("  refused:", x.code.value, "-", x.message)
    print("  hint:", x.hint)
node2 = parse_one("TABLE users OFFSET 5", dialect="postgres")
print("sqlglot raw regen:", node2.sql(dialect="postgres"))
