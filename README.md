# semguard — Pre-Flight Semantic Guard

Deterministic validation layer between AI agents and their executors (SQL first).
Verdicts: `ALLOW`, `REWRITE`, `CLARIFY`, `APPROVAL_REQUIRED`, `REJECT` (fail-closed).

## Status: V0.1 in progress

| Increment | Content | State |
|---|---|---|
| 1 | Repo skeleton + typed contracts (`contracts.py`) | done |
| 2 | Semantic catalog schema + strict YAML loader (`catalog/`) | done |
| 3 | AST parser (scopes, CTE, aliases, joins) | done |
| 4 | Rules (tenant, soft-delete, PII/sensitivity, joins, functions, limits) | done |
| 5 | AST rewriter (tenant, soft-delete, LIMIT; idempotent) | next |
| 6 | Engine (REJECT > REWRITE > ALLOW) + audit trace | |
| 7 | Red-Team suite + latency benchmark | |

Foundation verified (Python 3.12, pydantic 2.12, PyYAML 6.0.3, sqlglot 30,
pytest 9): 335 tests green, `ruff check .` clean, `mypy src` (strict) clean.
Rule red-team: 13/13 independent probes blocked or rewritable, 0 fail-open;
parser red-team regression: 26/26 still fail-closed.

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

## Decisions log (V0.1, increment 3 — parser)

- **Facts, never verdicts**: `parse_query(sql, dialect, catalog)` returns a fully resolved IR
  (scopes, sources, lineage, join predicates) or raises a typed `ParseFailure`; verdicts are the
  engine's job (increment 6).
- **Statement perimeter**: one statement only; SELECT / UNION / EXCEPT / INTERSECT trees only.
  `SELECT ... INTO` and `FOR UPDATE/SHARE` are UNSUPPORTED (not read-only); DML/DDL/DCL too.
  Unused CTEs are still validated against the catalog (stricter than PostgreSQL, on purpose).
- **Identifiers are quoted-exact**: unquoted names match case-insensitively (catalog is
  lowercase), quoted names match exactly — so `"Users"` / `"Email"` can never resolve (fail-closed).
- **Schema-qualified tables** (`public.users`, `db.public.users`) are UNKNOWN_TABLE: the catalog
  declares bare names only.
- **CTE shadowing**: a CTE shadows a same-named catalog table, and lineage follows the table
  actually scanned. A CTE cannot reference itself without `WITH RECURSIVE`, nor a CTE defined
  later in the same WITH. Recursive self-references resolve against the anchor branch (the
  sqlglot synthetic working-table scope is bound to it). The anchor branch never sees the
  working table: a reference to the CTE's own name inside the anchor binds to the real
  catalog table of that name (PostgreSQL semantics), or fails with UNKNOWN_TABLE.
- **Ambiguity is fatal**: an unqualified column matching two sources is `AMBIGUOUS_COLUMN`
  (new code, with `DUPLICATE_CTE`, `DUPLICATE_ALIAS`). `USING` columns are the sole exception:
  their lineage records both sides (safe over-approximation).
- **Correlation**: only SUBQUERY scopes are transparent; derived tables and CTE bodies cannot
  correlate outward (PostgreSQL semantics without LATERAL). Nested correlated references climb
  through subquery levels only.
- **Lineage**: every column resolves to ultimate catalog columns through CTE/derived chains.
  Literals, opaque subquery outputs and recursive terms have empty lineage. `WHERE` never sees
  select aliases (fail-closed); `ORDER BY` prefers outputs; `GROUP BY`/`HAVING`/`QUALIFY`/
  `WINDOW` fall back to outputs (over-attribution is the safe direction).
- **Stars**: `SELECT *` / `o.*` expand to catalog/CTE/derived outputs (in declaration order),
  `* EXCEPT (...)` subtracts (and its names must exist, else UNKNOWN_COLUMN — PostgreSQL is at
  least as strict); a USING column is merged: an unqualified `*` exposes it once, at the
  position of the first source providing it, with a lineage unioning every provider (INNER/LEFT
  joins read both sides, so the read is never under-approximated). `COUNT(*)` is a row count,
  not an expansion (and `COUNT(u.*)` is recorded once), but its table still
  counts as read (`tables_read()` includes every FROM source). `* REPLACE`, NATURAL JOIN,
  VALUES/UNNEST/PIVOT/LATERAL/TABLESAMPLE sources, `UNION BY NAME`, multi-part columns and
  column aliases on a catalog table are UNSUPPORTED.
- **Known limits**: ROLLUP/CUBE/GROUPING SETS are allowed (grouping does not change exposure);
  a wrapper limit (`(SELECT ...) LIMIT n`) is adopted when the inner query has none; through
  nested WITH lists only the innermost CTE applies the self/forward-reference rules;
  single-branch recursive self-references that sqlglot leaves unresolved fall back to the
  same-named catalog table (exposure-accurate) or fail with UNKNOWN_TABLE. Star-USING merging
  is a flat fold over the FROM sources: with a comma join mixed into a USING join, the
  exposed column order can differ from the real server's output, but the lineage never
  under-approximates (fail-closed in the safe direction).

## Decisions log (V0.1, increment 4 — rules)

- **Facts -> findings, never verdicts**: `evaluate_rules(parsed, actor)` returns a `RuleReport`
  (violations + rewrite intents + trace notes), fully deterministic in order. The engine
  (increment 6) folds it into a verdict; the rewriter (increment 5) applies intents.
- **New parser facts (additive)**: `PredicateFact` (comparisons / IN / IS NULL from WHERE and
  JOIN ON only, with top-level-conjunct, negation, RHS kind), `FunctionUse` (canonical names:
  typed sqlglot classes via their SQL name, e.g. `date_trunc` -> `timestamp_trunc`; `Anonymous`
  keeps the written name), per-position star lineage, and equi-join sides carrying catalog
  lineage + scope + top-level flag. `CatalogColumn` became a value type (structural equality):
  lineage matching needs `orders.tenant_id == orders.tenant_id`, not identity.
- **R-TENANT-001**: every scope reading a tenant table must enforce a **top-level literal
  equality** on the tenant column equal to the actor's tenant (unquoted literal text, so `'t1'`
  and `t1` both compare as `t1`; `T1` does NOT). WHERE conjuncts always qualify; ON conjuncts
  qualify only where they filter that source (INNER: both sides, LEFT: right side, RIGHT: left
  side, FULL: none). Classification: different literal -> `TENANT_MISMATCH` (CRITICAL);
  OR-nested / negated / param / function / subquery RHS / other operator / IN ->
  `TENANT_UNVERIFIABLE` (HIGH); a valid-position miss (e.g. left side of LEFT JOIN) or nothing
  at all -> `AddTenantFilter` intent. Predicates in HAVING/QUALIFY are invisible to the rule
  (absent -> rewrite). A USING-merged filter covers every provider of the merged column.
  `bypass_tenant` skips the checks and leaves a trace note for the audit.
- **R-SOFTDEL-001**: same positions for `<col> IS NULL` (tenant AND global tables;
  `bypass_tenant` does NOT skip it). `IS NOT NULL`, any other operator, negation or OR-nested
  IS NULL -> `SOFT_DELETE_TAMPER` (new code, MEDIUM); absent or non-filtering ON position ->
  `AddSoftDeleteFilter` intent.
- **R-PII-001 / R-SENS-001 / R-STAR-001**: sensitivity follows the ultimate lineage, so
  laundering through CTE chains, derived tables, UNION branches, CASE, ORDER BY, GROUP BY or
  window frames is caught. Explicit unreadable column -> `PII_DENIED` /
  `SENSITIVE_COLUMN_DENIED` (HIGH); a star expansion exposing one -> `SELECT_STAR_SENSITIVE`
  (per star, its own hint: stop selecting `*`). `COUNT(*)` reads no column values -> never a
  sensitivity violation. `bypass_tenant` grants no sensitivity.
- **R-JOIN-001 / R-CART-001**: every cross-table equality - wherever it sits, however nested -
  must be declared in the catalog (direction-insensitive); self-joins cross no boundary and
  need none; unresolved (opaque) lineage -> `FORBIDDEN_JOIN` (fail-closed). Connectivity: the
  sources of a scope must form one graph through TOP-LEVEL equality predicates (ON/WHERE/USING);
  comma/CROSS joins, theta joins and OR-nested equalities -> `CARTESIAN_JOIN` (MEDIUM).
  Correlated outer sources do not count (they are checked in their own scope).
- **R-FUNC-001**: closed allowlist of read-only functions, default deny (`pg_sleep`, `dblink`,
  `current_setting`, `nextval`, `version()`, user UDFs... all rejected). `AND`/`OR`/`EXISTS`
  are structural in sqlglot and excluded from collection; `||` and `LIKE` are operators, not
  calls; JSON/array operators are functions under the hood and default-deny (documented).
- **R-LIMIT-001**: outermost query only (inner LIMITs bound branches, not the client result).
  No LIMIT -> `AddLimit(default_limit)`; literal > `max_limit` -> `CapLimit(max_limit)`;
  dynamic LIMIT (parameter/expression) -> `LIMIT_UNVERIFIABLE` (new code, fail-closed on the
  resource guard).
- **Known limits (increment 4)**: OFFSET is unguarded (a documentable V0.2 rule); a tenant
  literal filter inside a subquery does NOT isolate the outer table (the filter must live where
  the read happens - by design); the engine may later collapse duplicate intents from
  equivalent scopes.
