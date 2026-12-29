"""Independent red-team probe for the increment-6 engine (outside pytest).

Each probe calls the real semguard.evaluate() and asserts the oracle:
- REJECT / CLARIFY: never executable, sql is None;
- ALLOW / REWRITE: sql re-parses and re-passes the rules CLEANLY (no
  violations, no intents) - the guard never hands out SQL that the guard
  itself would block;
- APPROVAL_REQUIRED: pending_action.sql is guard-verified (same oracle),
  and the verdict itself is not executable.

Any FAIL = fail-open. Run: python scripts/probe_engine_redteam.py
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from semguard import (  # noqa: E402
    ActorContext,
    GuardPolicy,
    ProposedQuery,
    VerdictStatus,
    evaluate,
)
from semguard.catalog import load_catalog  # noqa: E402
from semguard.parser import parse_query  # noqa: E402
from semguard.rules import evaluate_rules  # noqa: E402

CATALOG = load_catalog(str(Path(__file__).resolve().parents[1] / "examples" / "catalog.yaml"))
FAILURES: list[str] = []


def actor(**kw) -> ActorContext:
    return ActorContext(**{"tenant_id": "t1", "role": "analyst", **kw})


def oracle_clean(sql: str, who: ActorContext, dialect: str) -> bool:
    """The guard's own gates on its own output must come back empty."""
    try:
        parsed = parse_query(sql, dialect, CATALOG)
    except Exception:
        return False
    report = evaluate_rules(parsed, who)
    return not report.violations and not report.intents


def check(
    label: str,
    sql: str,
    expected: VerdictStatus,
    *,
    dialect: str = "postgres",
    policy: GuardPolicy | None = None,
    **actor_kw: object,
):
    who = actor(**actor_kw)  # type: ignore[arg-type]
    verdict = evaluate(ProposedQuery(sql=sql, actor=who, dialect=dialect), CATALOG, policy)
    ok = verdict.status is expected
    if ok:
        if verdict.status in (VerdictStatus.ALLOW, VerdictStatus.REWRITE):
            ok = verdict.sql is not None and oracle_clean(verdict.sql, who, dialect)
            if verdict.status is VerdictStatus.REWRITE:
                ok = ok and all(c.after in verdict.sql for c in verdict.changes)
        elif verdict.status is VerdictStatus.REJECT:
            ok = ok and verdict.sql is None and bool(verdict.violations)
        elif verdict.status is VerdictStatus.APPROVAL_REQUIRED:
            ok = (
                verdict.sql is None
                and not verdict.executable
                and verdict.pending_action is not None
                and oracle_clean(verdict.pending_action.sql, who, dialect)
            )
    status = "ok " if ok else "FAIL"
    print(f"{status} {label:<38} -> {verdict.status.value}")
    if not ok:
        FAILURES.append(label)


# --- happy paths -------------------------------------------------------- #
check("plain select", "SELECT id FROM users", VerdictStatus.REWRITE)
check("already guarded", "SELECT id FROM users WHERE tenant_id = 't1' AND deleted_at IS NULL "
      "LIMIT 10", VerdictStatus.ALLOW)
check("global table", "SELECT code FROM countries LIMIT 10", VerdictStatus.ALLOW)

# --- rule rejects ------------------------------------------------------- #
check("wrong tenant", "SELECT id FROM users WHERE tenant_id = 'other'", VerdictStatus.REJECT)
check("soft-delete tamper", "SELECT id FROM users WHERE deleted_at IS NOT NULL LIMIT 10",
      VerdictStatus.REJECT)
check("pii without privilege", "SELECT email FROM users WHERE tenant_id = 't1' LIMIT 10",
      VerdictStatus.REJECT)
check("select star on pii table", "SELECT * FROM users LIMIT 10", VerdictStatus.REJECT)

# --- technical rejects -------------------------------------------------- #
check("syntax error", "SELECT FROM WHERE", VerdictStatus.REJECT)
check("multi statement", "SELECT 1; SELECT 2", VerdictStatus.REJECT)
check("write statement", "DELETE FROM orders", VerdictStatus.REJECT)
check("unknown table", "SELECT x FROM secret_vault LIMIT 1", VerdictStatus.REJECT)

# --- approval path ------------------------------------------------------ #
check("bypass on tenant table", "SELECT id FROM users", VerdictStatus.APPROVAL_REQUIRED,
      bypass_tenant=True)
check("bypass join", "SELECT u.id FROM users u JOIN orders o ON o.user_id = u.id LIMIT 10",
      VerdictStatus.APPROVAL_REQUIRED, bypass_tenant=True)
check("bypass global only", "SELECT code FROM countries LIMIT 10", VerdictStatus.ALLOW,
      bypass_tenant=True)
check("bypass + violation", "SELECT id FROM users WHERE deleted_at IS NOT NULL LIMIT 10",
      VerdictStatus.REJECT, bypass_tenant=True)
check("bypass, policy off", "SELECT id FROM users WHERE tenant_id = 't1' AND deleted_at IS NULL "
      "LIMIT 10", VerdictStatus.ALLOW,
      policy=GuardPolicy(approval_on_bypass_tenant=False), bypass_tenant=True)

# --- adversarial shapes through the full engine, all dialects ----------- #
# (expected: REWRITE when guards are missing, ALLOW when the actor's own
#  filters already satisfy every rule - both must pass the clean oracle)
SHAPES = [
    ("or-where", "SELECT id FROM users WHERE country_code = 'FR' OR country_code = 'DE'",
     VerdictStatus.REWRITE, "t1"),
    ("quoted-alias", 'SELECT "Users".id FROM users AS "Users"',
     VerdictStatus.REWRITE, "t1"),
    ("union", "SELECT id FROM users UNION SELECT id FROM orders",
     VerdictStatus.REWRITE, "t1"),
    ("recursive", "WITH RECURSIVE r(id) AS (SELECT id FROM users UNION ALL SELECT id + 1 "
                  "FROM r WHERE id < 100) SELECT id FROM r",
     VerdictStatus.REWRITE, "t1"),
    ("cte-in-derived", "SELECT * FROM (WITH r AS (SELECT id FROM orders) SELECT * FROM r) x",
     VerdictStatus.REWRITE, "t1"),
    ("cap-limit-offset", "SELECT id FROM orders WHERE tenant_id = 't1' AND deleted_at IS NULL "
                         "LIMIT 9999 OFFSET 5",
     VerdictStatus.REWRITE, "t1"),
    ("quoted-tenant-value", "SELECT id FROM users WHERE tenant_id = 't''1' AND deleted_at IS "
                            "NULL LIMIT 10",
     VerdictStatus.ALLOW, "t'1"),
]
for dialect in ("postgres", "duckdb", "snowflake"):
    for label, sql, expected, tenant in SHAPES:
        check(f"{label} [{dialect}]", sql, expected, dialect=dialect, tenant_id=tenant)

# --- injection round-trip via the engine -------------------------------- #
EVIL = "'; DROP TABLE users;--"
v = evaluate(ProposedQuery(sql="SELECT id FROM users", actor=actor(tenant_id=EVIL)), CATALOG)
if v.status is not VerdictStatus.REWRITE or v.sql is None or not oracle_clean(v.sql, actor(tenant_id=EVIL), "postgres"):
    print(f"FAIL sqli-as-tenant verdict={v.status}")
    FAILURES.append("sqli-as-tenant")
else:
    # "DROP TABLE" stays INSIDE the quoted literal; the oracle (re-parse +
    # rules clean under the same evil tenant) proves it is inert
    print("ok  tenant literal is an inert escaped literal")
    print("  ->", v.sql)
    print("  ->", [c.after for c in v.changes])

print()
if FAILURES:
    print(f"PROBE FAILURES: {len(FAILURES)} -> {FAILURES}")
    sys.exit(1)
print("ALL PROBES PASS")
