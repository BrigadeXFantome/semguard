# semguard — Pre-Flight Semantic Guard

Deterministic validation layer between AI agents and their executors (SQL first).
Verdicts: `ALLOW`, `REWRITE`, `CLARIFY`, `APPROVAL_REQUIRED`, `REJECT` (fail-closed).

## Status: V0.1 in progress

| Increment | Content | State |
|---|---|---|
| 1 | Repo skeleton + typed contracts (`contracts.py`) | done |
| 2 | Semantic catalog schema + strict YAML loader (`catalog/`) | done |
| 3 | AST parser (scopes, CTE, aliases, joins) | next |
| 4 | Rules (tenant, PII/sensitivity, joins, functions) | |
| 5 | AST rewriter (tenant, soft-delete, LIMIT; idempotent) | |
| 6 | Engine (REJECT > REWRITE > ALLOW) + audit trace | |
| 7 | Red-Team suite + latency benchmark | |

Foundation verified (Python 3.12, pydantic 2.12, PyYAML 6.0.3, sqlglot 30,
pytest 9): 112 tests green, `ruff check .` clean, `mypy src` (strict) clean.

## Dev setup

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pytest
```

## Decisions log (V0.1)

- **Dialects**: `postgres` default; `duckdb`, `snowflake` accepted; any other value is a validation error.
- **Tenant filter**: absent -> REWRITE; other literal value -> REJECT (`TENANT_MISMATCH`);
  non-literal / parameter / subquery / function -> REJECT (`TENANT_UNVERIFIABLE`).
- **`SELECT *` on a table with sensitive columns** (PII or restricted the actor may not read) -> REJECT
  (`SELECT_STAR_SENSITIVE`). May be relaxed to REWRITE once per-scope column resolution is proven.
- **`role` grants nothing**: privileges are the explicit flags `pii_allowed`, `restricted_allowed`,
  `bypass_tenant` (the latter is HIGH risk in the trace).
- **Sensitivity** is `public | internal | pii | restricted`; default for a declared column is `internal`.
- **Catalog is fail-closed**: undeclared table/column = unknown; `scope` (`tenant|global`) is mandatory
  per table; duplicate YAML keys and case-only collisions are errors.
- **Invariant**: `Verdict.sql` is set iff status is ALLOW or REWRITE.
- **YAML merge keys (`<<`) are allowed but toothless**: an explicit key always wins over a merged
  one (no shadowing), and merged values are validated exactly like explicit declarations — a merge
  cannot smuggle an unknown field, a `tenant_column` into a global table, or a duplicate key
  hidden inside an anchor.
- **Red-team regressions are frozen in `tests/test_redteam.py`**: quoted/case-variant duplicate keys,
  anchor duplicates, merge tricks, multi-document YAML, non-string keys, unicode identifiers,
  sexagesimal scalars, hostile paths, join redeclaration via case — every bypass attempt probed
  during the increment 1-2 review stays blocked in future increments.
