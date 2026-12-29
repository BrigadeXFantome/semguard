# semguard — Pre-Flight Semantic Guard

Deterministic validation layer between AI agents and their executors (SQL first).
Verdicts: `ALLOW`, `REWRITE`, `CLARIFY`, `APPROVAL_REQUIRED`, `REJECT` (fail-closed).

## Status: V0.2 closed (version 0.2.0, final seal `semguard-v0.2.0-final.zip`)

| Increment | Content | State |
|---|---|---|
| 1 | Repo skeleton + typed contracts (`contracts.py`) | done |
| 2 | Semantic catalog schema + strict YAML loader (`catalog/`) | done |
| 3 | AST parser (scopes, CTE, aliases, joins) | done |
| 4 | Rules (tenant, soft-delete, PII/sensitivity, joins, functions, limits) | done |
| 5 | AST rewriter (tenant, soft-delete, LIMIT; idempotent) | done |
| 6 | Decision engine (REJECT > APPROVAL_REQUIRED > CLARIFY > REWRITE > ALLOW) + audit trace + `pending_action` | done |
| 7 | Ambiguity rules (CLARIFY): `R-AMB-001` column readings, `R-CART-001` cartesian-with-declared-join, worst-case lineage | done |
| 8 | Approval flow: signed `approval_token` + expiry on the pending action, `evaluate_approval` resume gate, approver identity in the trace | done |
| 9 | V0.1 close-out: end-to-end usage example (tested by the release suite), public API at the package top level, approval red-team hardening (canonical-epoch tokens) + 19 out-of-tree probes, tag v0.1.0 | done |
| 10 | OFFSET guard `R-OFFSET-001` (per-scope deep-window check, `max_offset` policy, additive wrapper shapes fail-closed, wrapper-clause transplant in the rewriter), tag v0.2.0 | done |
| 11 | Table synonyms `R-SYN-001` (catalog-declared, mono-target by construction; parser resolves to the canonical table, `SYNONYM_COLLISION` refusals for taken keys / twins / CTE captures / correlated captures; AST rename of the reference, name-qualifications and qualified stars) | done |
| 12 | CTE-first binding closed out: the increment-11 "aliased CTE binds to the table" debt disproven (32 probe forms, sqlglot 30.40 and 30.41), the contract frozen (C1–C4 suite) and a divergence net wired into the parser (own path-based visibility, cross-checked both ways, recursive-anchor exception) | done |
| 13 | `GuardPolicy` declarative escalation triggers: `approval_roles` (exact, case-sensitive), `approval_cost_over` (frozen additive cost model v1), `approval_on_star_select`; strict standalone YAML policy loader (`semguard.policy`); `recursive_anchor_path` wired in the parser | done |
| 14 | One-time-use approvals: `approval_one_time_use` policy switch, host-owned `ApprovalRegistry` protocol (`claim` = atomic test-and-set on the token fingerprint), `APPROVAL_REPLAY` refusal, claim-last ordering (only executable SQL consumes, denials and refusals never do), shipped `InMemoryApprovalRegistry`, example policy + end-to-end demo section | done |
| 15 | V0.2 close-out: public API surface frozen by the suite (top level + both loader submodules), four cross-feature contracts frozen in-tree (approved ambiguity never executes, armed triggers never relax a rule, refused resumes never burn the token, no per-SQL state), 12-probe cross-feature red-team out of tree (0 fail-open), close-out log, final seal | done |

Foundation verified (Python 3.12, pydantic 2.14, PyYAML 6.0.5, sqlglot 30.41,
pytest 9.2): 836 tests green, `ruff check .` clean, `mypy src` (strict) clean.
Rule red-team: 13/13 independent probes blocked or rewritable, 0 fail-open;
parser red-team regression: 26/26 still fail-closed; rewriter red-team:
36/36 independent probes converge (loop clean, idempotent, injection-safe
round-trips), 0 fail-open; engine red-team: 37/37 independent probes blocked,
rewritten-verified or approval-gated, 0 fail-open; ambiguity red-team
(increment 7): 20/20 probes clarified-or-harder, never executable while
ambiguous, fold order intact on every signal combination, 0 fail-open;
approval red-team (increment 8): 26/26 probes refused - forged or
transplanted tokens, tampered records at every bound seam, actor and
tenant-type confusion, dialect and clock games, catalog/policy/flag drift -
and the only path to ALLOW is the exact approved bytes, the exact actor,
the same key, inside the TTL, under a world the rules still accept.
0 fail-open.
Approval red-team (increment 9, out of tree): 19 independent probe shapes
+ 4 harness invariants, 0 fail-open - pre-rewrite bytes, record splicing,
unsigned-reasons tampering, white-box payload surgery (field count, types,
swapped identity, non-canonical epochs, standard-alphabet base64), sub-second
TTL truncation (expires early, never allows late), cross-tenant and
anonymous-identity splices - plus the by-design freezes: role drift, privilege
grants, fresh executing request ids, world widening, denial amnesia and
re-encoded-but-equivalent payloads all resume, and every refusal audits its
approver with no INTERNAL_ERROR leaking out of the flow.
Offset red-team (increment 10, out of tree): 22 independent probes, 0
fail-open - deep literals at the root, on wrappers, in derived tables, CTEs,
subqueries and UNION branches refused with the policy spelled out; dynamic
shapes (parameter, expression, unary sign, float, string, comma-form duckdb)
refused as unverifiable; additive wrapper depths refused at parse; standard
ROWS spelling and TABLE statements normalise into the same verified facts;
rewritten wrapper-offset SQL is byte-stable on re-evaluation; and the two
documented freezes are frozen in the suite: per-scope multi-hop stacking (each
hop individually verified) and keyset pagination (a WHERE filter, not an
OFFSET - undetectable by a syntactic guard).

Synonym red-team (increment 11, out of tree): 29 independent probes, 0
fail-open - every mapping shape (bare, aliased, second synonym, mixed-case
fold, quoted lowercase, CTE body, UNION branch, aliased self-join of two
synonyms, qualified stars, COUNT-qualified stars, correlated
qualifications, GROUP BY/ORDER BY, alias named like the canonical name)
rewrites to SQL that re-enters the guard as an ALLOW, byte-stable; every
collision and capture shape (canonical key taken by a bare table, an alias
or a derived table; two bare synonyms of one physical table; visible CTE
named like the canonical table, from the root or an outer scope;
correlated references captured by a local source, an intermediate scope
source, and the NEGATIVE probe - a deeper derived table is not on the
resolution path and must NOT be refused; quoted mixed-case and undeclared
names stay unknown) is refused with `SYNONYM_COLLISION` and never
rewritten; the approval path only ever signs canonical bytes, the approved
bytes resume to ALLOW, resubmitting the synonym SQL under the approval is
refused; and a forged canonical target dies in the rewriter's default-deny.
Approval replay red-team (increment 14, out of tree): 9/9 probes, 0
fail-open in the guard - a plain replay inside the TTL, 8 concurrent
resumes of one approval (exactly one ALLOW), adversarial denial/approval
interleavings (each verdict names its true grievance), a
whitespace-spliced token (structure refuses before the claim, the
registry stays intact), identical double mints (the fingerprint is a
pure function of the mint inputs - consuming one kills both,
fail-closed), the example policy armed without a registry (refused
fail-closed), and the two documented freezes: the guard keeps no hidden
state (two fresh registries replay the same token - durability is the
host's deployment choice) and the disarmed default replays exactly as
V0.2 did.

## Dev setup

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pytest
python examples/end_to_end.py   # five-verdict walkthrough on a frozen clock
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
## Decisions log (V0.1, increment 5 - rewriter)

- **The input IR is never mutated**: `ParsedQuery` is the audit evidence of what the actor
  sent. `rewrite(parsed, intents)` re-parses `parsed.sql` (scope paths are deterministic by
  construction) and transforms only its private tree. Zero node-mapping assumptions between
  an original and a copied AST; cost is one extra parse on the REWRITE path only (ALLOW
  executes the actor's SQL untouched). The engine (increment 6) re-parses the output and
  re-runs the rules to verify: the report must come back empty - that loop is also what
  every rewriter test asserts.
- **Fail-closed on every intent**: known class (default-deny for future intent kinds),
  resolvable scope path, matching catalog source, declared convention column
  (`tenant_column` of a tenant-scoped table / `soft_delete_column`), sane limit value,
  no AddLimit+CapLimit conflict, AddLimit refuses to relax an existing LIMIT (rewrites are
  strictly restrictive by construction). Any failure raises `RewriteError` (message, hint,
  location) for the engine to fold into a REJECT - a query whose safety intent cannot be
  applied must not run unrewritten.
- **ScopeNode gained `node`** (the scope's own `exp.Select` / `exp.SetOperation`): intents
  carry scope paths, the rewriter resolves them on its private re-parse. Set-op containers
  have no FROM/WHERE, so WHERE intents can only ever target leaf scopes; the LIMIT intents
  attach to the outermost node (`ParsedQuery.statement`).
- **Tenant literal is always a QUOTED string**: an int literal against a varchar column
  fails outright on PostgreSQL, while a string literal against an int column coerces on all
  three engines and re-parses back to the same value (the guard's own verification accepts
  it). Escaping is the generator's job: `'; DROP TABLE users;--` as a tenant value becomes
  an inert literal and round-trips exactly (probe-verified).
- **Identifier fidelity**: the qualifier reuses the query's own alias/table identifier node
  (quoting and case preserved: `"Users".tenant_id` for `FROM users AS "Users"`); the column
  part is a catalog name (validated lowercase `[a-z_][a-z0-9_]*`) emitted unquoted - every
  supported dialect folds unquoted identifiers to lowercase, matching the catalog's case.
- **OR must be wrapped, literally**: the sqlglot generator NEVER infers precedence
  parentheses for hand-built trees (the parser represents them as explicit `Paren` nodes).
  Building `And(this=Or(...), ...)` by hand silently produces `a OR b AND tenant_filter` -
  the filter applying to ONE disjunct only. Found by the red-team loop before it could
  ship. The rewriter rebuilds the conjunct chain through sqlglot's `and_` (Connector-class
  operands get explicit `Paren`s; the chain prints flat `a AND b AND c`).
- **`copy=False` is load-bearing**: sqlglot's `and_`/`condition` copy operands by default;
  copying a subquery-bearing predicate (EXISTS / IN(SELECT) / scalar subquery in WHERE)
  duplicates it and silently DETACHES the inner scope's node - later intents targeting that
  scope mutate a node the generator never prints, and their filters are LOST (fail-open).
  Identity over the whole private tree is what makes multi-scope rewriting sound; the
  detachment regression is frozen in the red-team suite.
- **Canonical output**: sqlglot generation normalises keyword casing (`count(*)` ->
  `COUNT(*)`), spacing, `orders o` -> `orders AS o`, and drops redundant parentheses - a
  wrapper `(SELECT ...) LIMIT 5000` is emitted as `SELECT ... LIMIT 1000` (semantics
  preserved: the parens grouped nothing else). Generation is a fixed point:
  parse(gen(parse(sql))) == gen(parse(sql)) (asserted in the loop).
- **Intents are applied in canonical order** regardless of caller input order:
  per scope, per source, tenant before soft-delete (isolation weight reads first), LIMIT
  last; duplicates collapse. Deterministic SQL for the same intents + query.
- **Idempotence proof protocol**: `parse -> rules -> rewrite -> re-parse -> rules` must
  yield zero violations and zero intents, `tables_read()` and every scope's projections
  (name + lineage) are unchanged, and re-rewriting is a no-op. Frozen in
  `tests/conftest.py::rewrite_and_verify` and run by every rewriter test (78 tests),
  plus 36 independent probes across postgres/duckdb/snowflake (script
  `scripts/probe_rewriter_redteam.py`).
- **`ParseFailure` is no longer a frozen dataclass exception**: frozen dataclass exceptions
  forbid the `__traceback__`/`__cause__` writes that Python-level re-raise paths (pytest,
  contextlib) perform - found when a rewriter test made pytest's machinery blow up instead
  of presenting the failure. The fields moved to a frozen payload composed inside the
  exception (public surface unchanged: `.code/.message/.hint/.location`), which stays
  read-only and value-typed.
- **Known limits (increment 5)**: JOIN USING hides the joined columns from the unqualified
  namespace - the rewriter injects side-qualified references (`t1.tenant_id = '...'`),
  which resolve on the three target engines and in the guard's own re-parse (probe-verified
  on the pair catalog); if a fourth dialect treats USING differently, that behaviour needs
  its own probe first. A forged intent reaching an unreachable defensive branch (e.g. a
  set-op container) is stopped by the source-resolution check instead - the message names
  the scope, which is what the agent needs.

## Decisions log (V0.1, increment 6 — decision engine)

- **One precedence, one place**: `REJECT > APPROVAL_REQUIRED > CLARIFY > REWRITE > ALLOW`
  lives only in `engine/fold.py` (a pure function over typed `DecisionSignals`), and the
  full matrix is unit-tested even though the V0.1 pipeline emits four of the five statuses:
  V0.2's ambiguity detectors plug into a folding rule that is already frozen. A violation
  always wins (no rewrite or question repairs a refused query); approval outranks
  clarification (a sign-off is not worth delaying); a clarification outranks a rewrite
  (rewriting an ambiguous query bakes in the wrong reading).
- **`pending_action` pays the increment-4/5 debt**: APPROVAL_REQUIRED carries
  `PendingAction(sql, reasons, risk_level)` - the SQL a human is asked to approve.
  It is deliberately NOT `Verdict.sql`: an approval-pending verdict is never executable,
  so no executor can confuse the pending SQL for an approved one. `changes` ARE allowed on
  APPROVAL_REQUIRED (and carried by the engine): the approver reviews the final SQL plus
  every guard modification. Violations and clarification stay forbidden on it.
- **Approval is derived from typed facts, never note strings**: the engine triggers
  APPROVAL_REQUIRED when `actor.bypass_tenant` is set AND the query actually reads
  tenant-scoped tables (recomputed from the parsed IR, no pattern-matching on rule notes).
  `GuardPolicy.approval_on_bypass_tenant` defaults to True (fail-safe); flipping it off lets
  trusted tooling execute, but the trace still flags every bypass HIGH with the tenant
  rule's note - the documented increment-4 behaviour, now enforced by the engine. Bypass
  reading only global tables needs no approval: nothing was bypassed.
- **The verification loop is productionised**: any rewritten SQL is re-parsed and re-run
  through the rules; a non-empty second report is an INTERNAL_ERROR REJECT at CRITICAL
  risk (a guard bug must be the loudest verdict), and the engine does one pass, no retries -
  a query needing a second rewrite is blocked, not looped. The APPROVAL path is no
  exception: `pending_action.sql` is always guard-verified SQL, so a human only ever
  signs off SQL the guard itself would pass.
- **`evaluate()` never raises**: `ParseFailure` folds into a REJECT carrying the parser's
  own violation code and hint (uniformly HIGH risk: unanalysable means unknown content);
  `RewriteError` into INTERNAL_ERROR/HIGH (a query whose safety intent cannot be applied
  must not run unrewritten - and the error's scope location survives into the audit entry);
  any unexpected exception into INTERNAL_ERROR/CRITICAL with the exception class and text.
  Red-Team: a rewriter that claims success but drops its filter is caught by the
  verification loop and blocked (probe + pytest, CRITICAL).
- **Exact audit fragments, straight from the generator**: the rewriter now returns
  `AppliedChange(intent, before, after)` where the fragments are printed by sqlglot from
  the very nodes it built or mutated - `LIMIT 5000` -> `LIMIT 1000` for a cap (an OFFSET
  lives on the SELECT, not the Limit node, so it survives in the SQL untouched),
  `users.tenant_id = 't1'` for a conjunct (alias quoting and literal escaping identical to
  the output). The engine maps them onto the contract `RewriteChange`; no fragment is
  ever re-synthesised from intent fields, so audit text can never drift from real SQL.
- **`AuditTrace.notes` added**: rule notes (today: the bypass disclosure) ride in the
  trace; `rules_triggered` is the sorted union of violations' rule ids, applied intents'
  rule ids, and the `<RULE_ID>:` prefix of notes (a documented convention - attribution
  is metadata only, never a decision input; an unconventional note rides verbatim).
- **Risk aggregation is deterministic**: REJECT keeps the violations' highest risk;
  parse failures are uniformly HIGH; REWRITE/ALLOW take the highest applied-intent risk
  with an active bypass raising the floor to HIGH; APPROVAL_REQUIRED is HIGH.
- **Known limits (increment 6)**: `GuardPolicy` has a single switch today (more triggers
  - cost, statement shape, actor role - are V0.2/V0.3; the role/cost/star half is CLOSED
  in increment 13 below - the write half of statement shape waits for DML); how the
  host application binds an approval to a later execution (approval tokens, TTLs) is
  out of scope V0.1 - the
  verdict carries `trace.request_id` (caller-supplied or generated) for correlation;
  `fold_decision` consumes contract types, so a future CLARIFY source must emit a
  `Clarification` through the same signal slot.
## Decisions log (V0.1, increment 7 — ambiguity rules, CLARIFY)

- **Ambiguous references are facts, then questions - never silent guesses**: the four
  resolution sites that used to raise `AMBIGUOUS_COLUMN` (several scope sources, several
  outer sources during a correlated climb, duplicate select aliases, a CTE/derived
  source producing the same output twice) now record a typed `AmbiguousColumn` fact in
  the scope and keep analysing. A database engine would refuse the query outright; the
  guard refuses it too (CLARIFY is never executable) but hands back catalog-verified
  options. `ViolationCode.AMBIGUOUS_COLUMN` stays in the contract (reserved, produced by
  no component since increment 7).
- **Worst-case lineage while unresolved**: an ambiguous reference is analysed with the
  UNION of every candidate's lineage - every candidate is checked as if read. If any
  candidate violates a rule (a PII column the actor may not read, an undeclared blend),
  the REJECT outranks the question: the guard refuses what it cannot resolve. The trace
  notes that ambiguities were masked by the harder verdict.
- **Ambiguous equality predicates prove nothing**: an equi-join whose side is unresolved
  is excluded from the connectivity graph and the declaration check (it was already
  skipped for `source_key is None`); the qualified reading goes through the full checks
  on the next submission. An ambiguity can never smuggle an undeclared join or forgive a
  missing tenant filter - `test_ambiguity_cannot_smuggle_an_undeclared_join` freezes the
  whole 2-turn attack.
- **`R-AMB-001` (column readings)**: one finding per fact; options are the candidate
  readings (source key + ultimate catalog columns, or select-item positions for alias
  ambiguities), keys stable for a future "answer" API. `R-CART-001` (cartesian): when
  the first disconnected source is a catalog table with at least one DECLARED join to
  another catalog table of the same scope, the guard asks which join was meant (options
  = declared joins + an explicit "none of these" escape, because writing an undeclared
  join is a real, rejected alternative); any other case (CTE source, self-pair, nothing
  declared) keeps the fail-closed REJECT - a question without verified options only
  offers guesses.
- **Fold order untouched, disclosures everywhere**: REJECT > APPROVAL_REQUIRED > CLARIFY >
  REWRITE > ALLOW as frozen in increment 6. CLARIFY outranks REWRITE on purpose - rewriting
  an ambiguous query would bake the wrong reading into SQL - so a clarified query is
  never rewritten (`changes == ()`, SQL is None). APPROVAL outranks CLARIFY (frozen): when
  both signal, the pending action's reasons disclose the unresolved ambiguity so the
  approver never signs off a question unawares.
- **One question per submission** (turn-based): findings are deterministically sorted
  (`rule_id`, then question text: column readings before join questions - a query whose
  references are unresolved cannot be discussed at the join level yet); the engine folds
  the first and notes the count of the rest. Fix one, resubmit, converge.
- **The rewriter can never introduce an ambiguity**: it injects source-qualified conjuncts
  only; the engine's verification pass treats a GAINED clarification as a CRITICAL
  `INTERNAL_ERROR` (defense in depth, simulated by a rigged-verification test).
- **Deduplicated facts, deterministic questions**: the same reference repeated in one
  clause of one scope is one fact; questions and options are pure functions of the sorted
  facts, so identical submissions produce identical clarifications.
- **Out of scope, on purpose**: table synonyms - in a VALIDATED catalog a duplicate
  synonym is a load error (fail-closed at load time), so multi-target synonym ambiguity
  cannot exist by construction, and a single-target synonym is a deterministic mapping
  (a candidate REWRITE for a later increment, never a question); "aggregate without
  explicit scope" - no AST-detectable business ambiguity exists there, and the guard
  does not invent policy.

## Decisions log (V0.1, increment 8 — approval flow)

- **An approval authorises exact bytes, and the guard proves them**: when
  `evaluate` is called with an `ApprovalAuthority` (key + TTL + explicit
  clock) and the fold lands on APPROVAL_REQUIRED, the pending action is
  minted with a signed `approval_token` and its `expires_at`:
  `v1.<b64(canonical JSON)>.<b64(HMAC-SHA256)>`, binding (sha256 of the
  pending SQL, actor id, type-tagged tenant `i:1` vs `s:1`, effective
  request id, expiry epoch, risk level, dialect). Without an authority the
  V0.1 shape is preserved byte for byte (unsigned pending action) - the
  increment is purely additive. The guard NEVER reads a wall clock: mint,
  expiry and decided_at sanity all run against the caller-supplied `now`
  (naive datetimes are rejected at construction - they are ambiguous).
- **`evaluate_approval` is the only gate from approval to execution**, and
  its outcome is always ALLOW or a typed REJECT - never REWRITE, CLARIFY or
  a new pending action: approved bytes execute as approved or not at all.
  Fixed check order, each failure naming itself: unsigned record
  (APPROVAL_INVALID) -> token signature (APPROVAL_INVALID at CRITICAL: a
  failed signature is forgery or a key mismatch, the loudest thing the
  flow says) -> record coherence at every bound seam (pending SQL vs token
  vs submitted SQL, expiry, risk, request id, dialect, future-dated
  decision) -> DENIED (timeless: honored however late, whoever would have
  executed - nothing a human refused later turns executable) -> EXPIRED
  (boundary inclusive) -> actor identity (id + type-tagged tenant) ->
  full rule re-run.
- **Defense in depth: the approval binds a situation, not just bytes**.
  The resume path re-runs the whole rule layer under the CURRENT catalog,
  actor and policy: a column that became PII since mint re-REJECTs verbatim
  (PII_DENIED), a dropped table re-REJECTs (UNKNOWN_TABLE), revoked bypass
  flags or a flipped policy make the approved situation nonexistent
  (APPROVAL_STALE). The approval reasons are recomputed through the SAME
  function the mint path used (shared derivation is a correctness
  requirement of the drift check, not a refactor) and must recompute
  byte-identically, or the approval is stale.
- **The approver identity rides in every trace**: `AuditTrace.approver`
  and `approved_request_id` are set on every resume verdict - the ALLOW
  that executes, the DENIED, the EXPIRED, the INVALID, the STALE - so an
  auditor never correlates a second log to learn who decided what, when,
  and on which original request. Approval execution notes also name the
  approver and the original request in the notes.
- **Key hygiene is a type-level concern**: `ApprovalKey` rejects short
  (<16 bytes) and non-bytes secrets, is immutable, hashes and compares as a
  value, `repr`s as `ApprovalKey(<redacted>)` (it must survive a stack
  trace without becoming a credential leak), and offers `generate()`
  (256-bit) for hosts without key management. Verification is
  constant-time (`hmac.compare_digest`), and the MAC is checked BEFORE the
  payload is parsed (a probe with a valid MAC over garbage JSON folds into
  a refusal, never a crash).
- **Engine bug fixed (found by the increment's own red team, frozen)**: an
  APPROVAL-required query may carry a DISCLOSED ambiguity (approval
  outranks clarification, increment 7) AND need a rewrite (e.g. the LIMIT
  guard). The verification loop used to flag the surviving ambiguity as
  "introduced by the rewrite" (false INTERNAL_ERROR at CRITICAL). It now
  distinguishes GAINED from CARRIED clarifications by exact signature
  (rule id + question, a pure function of the sorted facts): only a NEW
  ambiguity is a guard bug; a carried one is the approver's disclosed
  risk.
- **Known limits (increment 8)**: the guard is stateless - replaying a
  valid approved record inside its TTL resumes it as many times as the
  host lets it (counting executions, first-use invalidation and approval
  persistence are the host executor's job); whether an approver is ALLOWED
  to approve (self-approval bans, segregation of duties) is host policy -
  semguard has no org chart and records the identity verbatim; the decision
  input (`ApprovalSubmission`) comes from the trusted host workflow - an
  agent cannot forge the token, but a host that lets its agent call
  `evaluate_approval` with `decision=APPROVED` has already lost; and
  `request_id` correlation across mint and resume is the host's
  `trace.request_id` bookkeeping (the token binds it, so a mismatched
  presentation is refused).

## Decisions log (V0.1, increment 9 - close-out, tag v0.1.0)

- **The end-to-end usage example ships, and it is tested**: `examples/end_to_end.py`
  walks the shop catalog through all five verdicts (a PII column refused, a
  guard-injected rewrite, a byte-identical allow, an ambiguous-column
  question with catalog-verified options, a bypass read gated on a human)
  and follows the approval flow to a denial, then to a human-approved
  execution of the exact approved bytes - every step on an explicit frozen
  clock, because the guard never reads a wall clock. The release suite
  executes the script as a subprocess (`tests/test_release.py`) and checks
  it exits 0 with every status printed: a doc that cannot rot. The same
  suite asserts the tag - pyproject `version` == `semguard.__version__` ==
  `0.1.0`.
- **The public API is complete at the package top level**: `import semguard`
  now exposes `evaluate`, `evaluate_approval`, the approval vocabulary
  (`ApprovalAuthority`, `ApprovalKey`, `ApprovalDecision`,
  `ApprovalSubmission`, `ApproverContext`) and every contract type a host
  needs - no deep imports to integration-code against.
- **Red-team hardening found and fixed one rough edge**: a token whose MAC
  verifies but whose expiry field is not a canonical integer (`"1734.9"`,
  `"1_795129201"`, unicode digits, sign, padding) used to raise inside
  `open()` and surface as an INTERNAL_ERROR-shaped guard bug - closed, but
  mislabelled: a malformed payload field is a forged-token problem, not a
  semguard bug. `_decode_payload` now requires the canonical ASCII-integer
  form the mint path writes, so the refusal is a typed APPROVAL_INVALID at
  CRITICAL (frozen in the suite, five shapes; re-probed out of tree).
- **Out-of-tree approval red-team (close-out round)**: 19 probe shapes + 4
  harness invariants against vectors the increment-8 suite does not freeze.
  Fail-closed (13): pre-rewrite bytes at resume, record splicing across two
  legitimate pending actions, tampered reasons under a valid token
  (recomputation catches what the signature never bound), anonymous resume
  of a named approval, same-type cross-tenant splicing, white-box payload
  surgery (7/9 fields, non-string field, swapped identity fields,
  unicode-digit and underscore epochs, standard-alphabet base64), and
  sub-second TTL truncation (the bound epoch floors, so the approval dies
  at the boundary - never allows late). By-design freezes (6): role drift
  resumes (role grants nothing - audit label), a privilege grant between
  mint and resume resumes (a grant is safe by construction), a fresh
  executing request id resumes (the token binds the ORIGINAL one), a
  widened world resumes (adding tables is not drift for an unchanged
  query), a denial is NOT remembered (stateless by design - the host must
  persist denials; frozen so integrators see it), and a semantics-identical
  re-encoded payload resumes (the MAC binds bytes, the checks bind
  semantics). Harness (4): resume outcomes are always ALLOW or REJECT,
  every refusal audits its approver and original request, nothing refused
  is executable, and no INTERNAL_ERROR leaks out of the flow.
- **Known limits (V0.1, deliberate, for V0.2+)**: OFFSET is unguarded (closed
  in increment 10); a single-target table synonym is a REWRITE candidate,
  not a question (closed in increment 11); `GuardPolicy` has one switch
  (role/cost/star triggers closed in increment 13; DML shape triggers wait
  for DML support); the guard stores nothing, so replay
  counting, first-use invalidation and denial persistence are host-executor
  duties.

## Decisions log (V0.2, increment 10 — the OFFSET guard, tag v0.2.0)

- **An OFFSET positions, a LIMIT bounds — so the rule checks every scope.**
  `LIMIT 100 OFFSET 500000` reads a window half a million rows deep, and the
  V0.1 guard saw none of it: `R-LIMIT-001` guards the outermost scope only
  because an inner LIMIT merely bounds a branch. An inner OFFSET does not
  bound anything - `FROM (SELECT ... OFFSET ...) d` positions the client's
  window exactly like an outermost one. `R-OFFSET-001` therefore records and
  checks the OFFSET fact on EVERY scope (root, CTE bodies, derived tables,
  subqueries, UNION branches), literal against the new
  `limits.max_offset` policy (default 10000, `ge=0`, additive - existing
  catalogs load unchanged), dynamic against nothing at all.
- **Too deep is refused, never capped.** Capping would move the window and
  change which rows the actor receives; semguard only ever rewrites
  restrictively, so `OFFSET_TOO_DEEP` is a REJECT with the policy bound in
  the hint, and `OFFSET_UNVERIFIABLE` (parameter, expression, sign, float,
  string) is a REJECT for the same reason as `LIMIT_UNVERIFIABLE`: a bound
  the guard cannot read is no bound. `OFFSET 0` is the identity and always
  passes, even under `max_offset: 0`. Both violations are MEDIUM risk; the
  rule is REJECT-only by design, no rewrite intent exists for it.
- **Additive wrapper depths are refused at parse time.** `(SELECT ... OFFSET
  8) OFFSET 7` places the client window at depth 15, and `((SELECT ...)
  OFFSET 3) OFFSET 7` at depth 10 - the single-root-offset model cannot
  express either, so the parser refuses both shapes (`UNSUPPORTED_STATEMENT`,
  hint: send the OFFSET once, on the outermost query) instead of silently
  modelling less than the input carries. The mirror for LIMIT is NOT needed:
  stacked wrapper LIMITs intersect (the effective one is never deeper than
  the adopted one), so first-wins adoption stays safe - the increment-3
  freeze, now with the reasoning written down.
- **The rewriter transplants wrapper clauses before generating.** Generation
  runs from the UNWRAPPED statement (redundant parentheses are canonicalised
  away), but a parenthesised wrapper carries the outermost clauses itself:
  ``(SELECT ...) LIMIT 500 OFFSET 7`` attaches them to the Subquery. Without
  the new `_normalise_wrapper` step, ANY rewrite - a tenant filter, a
  default LIMIT - silently dropped those clauses from the output. The
  verification loop caught the loss, but as an INTERNAL_ERROR-shaped refusal
  of a legitimate query (a WHERE-only rewrite of ``(SELECT ...) LIMIT 500``
  used to lose its LIMIT). The transplant moves the exact nodes the parser
  adopted (the ones the rules verified) onto the generated node; it is
  window-exact because LIMIT and OFFSET commute on a single SELECT. Multiple
  wrapper OFFSETs cannot reach the rewriter (the parser refuses them), and a
  second one raises RewriteError anyway - fail-closed even as a forged call.
- **Two latent pre-increment-10 bugs closed as a side effect.** First, the
  wrapper OFFSET was entirely invisible: nothing analysed it, so
  ``(SELECT ...) OFFSET 7`` passed unguarded (and its offset would have been
  dropped by any rewrite). Second, wrapper LIMIT adoption only ran for
  SELECT roots: ``(SELECT ... UNION SELECT ...) LIMIT 3`` reported no root
  limit, so the rules fired a default-limit AddLimit of 100 - a widening
  rewrite (3 -> 100) that the verification loop masked as INTERNAL_ERROR.
  Both are now frozen by parser and rewriter regression tests.
- **Fold order untouched.** An OFFSET violation is an ordinary violation:
  it masks a clarification and an approval reason (a deep window is never a
  question or a signature), it never blocks small verified offsets, and
  `OFFSET_TOO_DEEP` in the trace attributes to `R-OFFSET-001` like any other
  rule. The e2e demo gains step 8 (deep pagination refused with the policy
  spelled out) and the release suite freezes it.
- **Known limits (V0.2, deliberate)**: OFFSETs on several scopes compose
  additively, so a query may stack up to one `max_offset`-deep hop per scope
  (each individually verified) - bounding the SUM of hops along a derived
  chain needs path-accounting in the parser and is a V0.2+ candidate, same
  family as window-end policies (`offset + limit <= cap`); keyset pagination
  (`WHERE id > x`) positions windows without any OFFSET and is
  indistinguishable from legitimate filtering by a syntactic guard - volume
  and anomaly detection are host-executor duties, not the guard's.

## Decisions log (V0.2, increment 11 — table synonyms, `R-SYN-001`)

- **A synonym is a mapping, so it is a rewrite, never a question.** In a
  validated catalog a synonym resolves to exactly ONE table: declaring it
  per-table (`synonyms: [factures, bills]` under `orders`) makes a shared
  synonym a load error, a reflexive one too, and so is colliding with any
  declared table name - so multi-target synonym ambiguity cannot exist by
  construction, and CLARIFY (a reading the catalog cannot decide) is
  architecturally out of scope here. The parser resolves the written name
  at binding time (`Source.requested_name` records the gap,
  `Source.name` holds the canonical), so every downstream rule - tenant,
  soft-delete, sensitivity, joins, lineage - analyses the canonical table
  exactly as if the agent had written it; only the SQL text still carries
  the synonym, and only `R-SYN-001` does anything about that: one
  `RenameTable` intent per synonym source.
- **The rename is a substitution the catalog declares equal.** The
  rewriter mutates the `FROM` reference, every name-qualification of that
  source in the renamed scope (including qualified stars and
  `COUNT(f.*)`, whose qualification lives on the `Column` holding the
  `Star`, not on the recorded `Star` node), and every correlated
  qualification that resolves out to that source (located through the
  parsed facts, never by walking inner trees: an inner scope may shadow
  the written name locally). Renames run BEFORE the WHERE injections in
  the canonical order, so injected conjuncts qualify canonically from the
  moment they exist; alias-based references never change. The rewriter's
  default-deny re-validates the exact gap (`requested`/`canonical`
  against the re-parse) and refuses a rename onto itself - a forged or
  stale intent dies as `RewriteError`, and the engine folds that into a
  REJECT.
- **The canonical name must be free to take inside THIS query.** A blind
  textual substitution can rebind the renamed references onto something
  else, so `R-SYN-001` refuses (`SYNONYM_COLLISION`, MEDIUM) when: another
  source of the scope is already referenceable under the canonical name
  (a CTE, a derived table, an aliased source - `FROM factures, orders`
  would print two referenceable `orders`); two unaliased sources resolve
  to one physical table (`FROM factures, bills` - the rewritten FROM
  would duplicate the table name the engine itself rejects); a CTE
  visible from the renamed scope carries the canonical name (a FROM
  reference resolves against visible CTEs first, so
  `WITH orders AS (...) SELECT ... FROM factures` would silently read the
  CTE - refused, aliased occurrence or not); or a correlated
  name-qualification would be captured on its way out (a local or
  intermediate-scope source, or a visible CTE, offering the canonical
  name rebinds `factures.x` after the rename). Visibility is decided from
  the scope paths the parser already produces (`root/cte:NAME` declares
  a CTE of `root`), and a scope BETWEEN the reference and the renamed one
  is on the resolution chain while a derived table INSIDE the subquery is
  not (a child scope, not an ancestor) - the red-team freezes both
  directions. Every refusal names the conflicting construct and the way
  out (alias the occurrence, or rename the CTE); a corrected query
  converges on the next turn.
- **Fold order untouched.** A synonym collision is an ordinary violation:
  it outranks a clarification (masked in the trace notes) and the
  pending question; an ambiguous synonym query is a CLARIFY, never a
  rewrite (rewriting it would bake the wrong reading into SQL); the
  APPROVAL path rewrites first, so `pending_action.sql` is always the
  verified canonical SQL - a human only ever signs canonical bytes, and
  resubmitting the synonym SQL under that approval is refused as a
  different action. The e2e demo gains step 9 (a synonym canonicalised,
  guards intact) and the release suite freezes it.
- **Known limits (V0.2, deliberate)**: renaming cannot see through a
  catalog that redefines a synonym at runtime (the catalog is immutable
  and the MAC-bound approval flow already refuses world drift). The
  parser-binding claim recorded here in increment 11 (an ALIASED FROM
  reference binding to the TABLE instead of the visible CTE) turned out
  to be a misdiagnosis, closed out with evidence by increment 12.
  Everything a rename touches re-enters the guard canonically:
  29 red-team probes, 0 fail-open.

## Decisions log (V0.2, increment 12 — CTE-first binding closed out)

- **The debt was disproven before it was fixed.** The increment-11 note
  recorded a latent V0.1 gap: an ALIASED FROM reference
  (`WITH orders AS (...) SELECT * FROM orders o`) allegedly binding to
  the catalog table instead of the visible CTE. A 32-form probe battery
  (bare, aliased, `AS`, quoted, quoted exact-case, alias-equals-CTE-name,
  stars, JOIN/comma, subqueries, a CTE declared inside a subquery, second
  CTEs, UNION branches, correlated and EXISTS subqueries, the
  parenthesised envelope, WITH RECURSIVE anchors and working tables,
  nested same-named CTEs, a CTE shadowing a declared synonym) ran against
  BOTH sqlglot 30.40 (the V0.1 foundation) and 30.41: every visible CTE
  binds CTE-first, aliased or not, including the query from the note. The
  two V0.1 refusals that read like the gap (a quoted mixed-case alias, an
  anchor reading a column its real table lacks) are PostgreSQL-correct
  fail-closed behaviour. The claim is withdrawn in the increment-11
  entry above.
- **What the investigation did reveal: the binding was borrowed.** The
  parser trusted the SQL front-end's scope map to decide that a FROM
  reference means the visible CTE and not a same-named catalog table or
  synonym - while the dependency pin spans many sqlglot versions
  (`sqlglot>=25`) whose scope-map semantics are not contractual. Two
  fail-open directions existed: a future front-end that stops surfacing
  a visible CTE would silently bind the catalog table or synonym the
  database would never read, and one that surfaces a NOT-visible CTE (a
  sibling subquery's) would analyse the wrong lineage entirely.
- **The net (fail-closed, both ways).** `_make_source` now computes
  semguard's own visibility - `_visible_cte_declarant`, the same
  path-based relation the synonym rule already froze: a CTE is visible
  exactly from its declaring scope and below, innermost declaration
  winning - and cross-checks every FROM source against it. Forward: a
  visible CTE left unbound by the front-end is refused with
  INTERNAL_ERROR rather than falling through to the catalog, unless the
  reference is the anchor of a WITH RECURSIVE (`_anchor_branch_of`:
  the anchor branch of the CTE it names), which PostgreSQL deliberately
  binds to the real table. Reverse: a reference bound to a CTE node that
  semguard's model cannot see from the referencing scope is refused the
  same way, and so is a bound CTE carrying no declared name. Synthetic
  working-table scopes (recursive branch nodes) are excluded by design -
  they are not named CTEs. Divergences are dead on both verified sqlglot
  versions: the net is exercised white-box on the helpers and
  end-to-end through the recursive-anchor path, which really walks it.
- **The contract is frozen, not assumed.**
  `tests/test_parser_cte_binding.py` (39 tests) gels the semantics the
  guard must never regress on, whatever the front-end does next: C1 a
  visible CTE shadows the catalog table (19 reference forms, with exact
  binding, lineage and `tables_read` assertions); C2 a subquery's CTE is
  invisible outside it and the innermost of two same-named declarations
  wins; C3 a WITH RECURSIVE anchor binds the real table (aliased and
  bare) while the recursive branch reads the working table; C4 the
  refusal family stays fail-closed (schema-qualified references,
  self-reference without RECURSIVE, forward references, quoted-case
  aliases) and a CTE shadowing a declared synonym wins without ever
  triggering a rename. The engine red-team freezes the exposure the debt
  was really about: a PII column renamed through a shadowing CTE still
  REJECTs through lineage (`users.email` inside the CTE body), tenant
  filters are injected into the CTE body - never the outer scope - and a
  tenant-filtered CTE needs no outer tenant rewrite.
- **Known limits (deliberate)**: the net refuses rather than repairs - a
  divergence means the front-end's resolution semantics changed, and
  silently repairing them would re-implement a resolver behind the
  guard's back; the refusal is actionable ("this is a semguard bug;
  please report it") and the release suite re-verifies everything on the
  versions the foundation pins. Nested-WITH self/forward-reference rules
  remain innermost-enclosing-CTE only (the V0.1 simplification,
  unchanged by this increment). Everything re-enters the guard
  canonically: 750 tests green, 32 out-of-tree probe forms, 0 fail-open -
  and the sealed archive's full suite was re-run green from its own
  extracted copy on BOTH front-ends (sqlglot 30.40 and 30.41).

## Decisions log (V0.2, increment 13 — GuardPolicy declarative escalation triggers)

- **The debt, closed where it was declared.** Increment 6 froze `GuardPolicy`
  with a single switch and promised "more triggers - cost, statement shape,
  actor role". This increment ships the three trigger families that CAN fire
  on a read-only engine, all default-off, so a default policy behaves exactly
  like V0.1 (the 750 pre-increment tests run unchanged, byte for byte):
  `approval_roles` (host role labels whose every query needs sign-off),
  `approval_cost_over` (a numeric ceiling) and `approval_on_star_select`.
  The write half of statement shape cannot exist yet: DML is REJECTED
  fail-closed before the policy layer ever runs, so a "writes need approval"
  switch would be dead config; it lands with DML support (V0.3+), and the
  read half shipped instead - the star select, a read whose output columns
  are unenumerated.
- **A trigger can only escalate.** Every trigger adds APPROVAL reasons to the
  same typed-facts derivation the bypass gate already used (`_approval_reasons`,
  now `(parsed, actor, policy)`); the fold order, the HIGH risk floor and the
  `pending_action` contract are untouched. A REJECT never becomes an approval
  (violations outrank it), a CLARIFY under an armed trigger discloses the
  unresolved question in the pending reasons (approval outranks clarify,
  frozen order), and an armed trigger that does not fire changes nothing.
- **The cost model is a frozen, versioned formula - `v1`.**
  `estimated_cost = catalog source occurrences + join edges + set-operation
  containers + OFFSET pages + recursive CTEs at weight 10`, every component
  counted from the resolved IR across all scopes, every number carried into
  the approval reason so the approver signs off an auditable breakdown, not a
  black box. Structural fan-out only: no EXPLAIN, no row counts, no database
  round-trip - the guard stays deterministic and offline. Escalation is
  STRICTLY above the ceiling (boundary pinned by test); 0 is a valid ceiling
  that escalates every query reading anything (`SELECT 1` costs 0 and stays
  executable); recursion carries a flat weight 10 so ordinary ceilings cannot
  silently clear a lone WITH RECURSIVE - the one construct whose runtime the
  AST cannot bound.
- **Mint/resume symmetry is the hard constraint, and it shaped the model.**
  Approval reasons are derived at MINT from the ORIGINAL parse, then
  recomputed at RESUME from the guard-verified REWRITTEN SQL and
  byte-compared (increment 8's drift check). Every cost component is therefore
  REWRITE-INVARIANT by construction: the rewriter's WHERE injections, LIMIT
  additions/caps, wrapper-OFFSET transplants and synonym renames cannot
  change a source, join, setop, page, star or recursion count. That is exactly
  why the model has NO "missing LIMIT" surcharge - the rewriter adds the
  LIMIT, so such a term would flip between the two parses and void every
  minted approval. A config change in either direction (tightened OR relaxed)
  makes the approval APPROVAL_STALE, never silently effective; the red-team
  pins both directions plus the unchanged-policy ALLOW round trip.
- **`recursive_anchor_path` is wired - an IR contract completed, not new
  parser behaviour.** The field was declared in the IR ("set only for the
  self-reference of a recursive CTE") but never populated: the cost model
  needs a front-end-independent recursion fact, so the analyzer now marks
  sources bound to a recursive CTE's synthetic working-table scope with the
  anchor branch's path. No rule, lineage or binding decision changes (the
  C1-C4 suite and all 750 prior tests stay green); the anchor branch's own
  same-named reference still binds to the real table (PostgreSQL, increment
  12) and is counted as a plain source, not a recursion.
- **Roles stay audit labels - the policy adds scrutiny, never rights.**
  Matching is exact, case-sensitive string equality ('Admin' and 'admin' are
  two labels); actor labels are stripped by the `ActorContext` contract, so a
  padded policy entry could never match and is a LOAD error instead of a
  silent no-op; duplicates and bare strings are refused too. The trigger maps
  label -> sign-off, the opposite direction of a role-to-rights mapping.
- **Declarative YAML, in its own file.** The policy is engine configuration,
  not data model: `semguard.policy.load_policy` reads a standalone YAML file
  with the same strict loader as the catalog (duplicate keys hard-error),
  located pydantic issues (`PolicyError`), size and UTF-8 guards. `examples/
  policy.yaml` documents every switch and is loaded by a test so it can
  never rot. Nothing moved into the catalog: swapping guard behaviour must
  not touch the business model.
- **Red-team (out of tree, 7/7 PASS, 0 fail-open)**: cost invariance swept
  across every rewriter pass; split-query cost bypass probed (a heavy query
  over the ceiling can be split into cheap halves - per-statement semantics,
  documented: session-level rate limiting is host infrastructure, and the
  probe verifies the ceiling stays exact per request); role case-spoofing
  ('Admin'/'ADMIN'/'aDmIn' never escalate) and whitespace normalisation
  (padded labels DO escalate - stripped by the contract, fail-safe);
  determinism across runs; a full boundary sweep; config drift staling
  minted approvals in both directions; armed triggers never relaxing a
  REJECT.
- **Known limits (deliberate)**: the estimate counts structure, not data -
  a big scan is a cheap query (LIMIT the output, not the cost); the
  aggregate ceiling can be diluted across requests (per-statement guard,
  host does rate limiting); recursion is charged a flat 10, not its real
  iteration count (unknowable from the AST); DML shape triggers wait for
  DML. The next step is the increment-14 debt: replayable HMAC tokens
  inside the TTL (one-time-use registry), the last stateless compromise
  before V0.2 closes.
- Everything re-enters the guard canonically: 801 tests green, 7/7
  red-team probes, `ruff` clean, `mypy --strict` clean, and the sealed
  archive's full suite re-ran green from its own extracted copy.

## Decisions log (V0.2, increment 14 — one-time-use approvals, `APPROVAL_REPLAY`)

- **The last stateless compromise, closed.** Increment 8 documented the hole
  and increment 13 named it "the last stateless compromise before V0.2
  closes": inside its TTL a valid approved record resumed as many times as
  the host let it. This increment arms single execution
  (`approval_one_time_use`, default-off, so a default policy stays
  byte-for-byte V0.2) and closes the hole WITHOUT moving guard state
  in-house: the host owns the state, exactly as it already owns the key and
  the clock.
- **The registry is a typed contract, not a guard-owned store.**
  `ApprovalRegistry` is a structural `Protocol` with ONE method:
  `claim(token_fingerprint, expires_epoch, now_epoch) -> bool` — an
  atomic test-and-set (the first claim returns True and consumes; every
  later one returns False; the HOST guarantees the atomicity - a lock, a
  database row, Redis SETNX). The guard only ever stores the SHA-256
  FINGERPRINT of the token, never the token itself: a registry that leaks
  into a log dump is inert material that can verify nothing and mint
  nothing. `expires_epoch` rides along so a durable registry can size its
  TTL; `now_epoch` enables lazy garbage collection.
  `InMemoryApprovalRegistry` ships for tests, demos and single-process
  hosts (thread-safe; entries purge under the claim's own lock, and a
  purged entry is provably unreachable: the guard's expiry check refuses
  an expired token BEFORE the claim, so nothing ever resurrects). Its
  restart gap is fail-open BY DESIGN and documented — durability is a
  deployment decision, not a detail.
- **The claim runs LAST, and the order is the contract.** The claim is step
  8 of the resume path, after the full rule re-run and the drift check:
  every refusal above runs BEFORE it, so a refused resume never burns an
  approval that did not execute — a STALE resume leaves the token whole,
  and the drift that caused it can even be repaired (policy restored →
  ALLOW). A DENIAL never consumes: it is honored at step 4, timeless and
  idempotent however often it is presented. And once consumed, the fixed
  order keeps telling the truth: a replayed expired token is
  APPROVAL_EXPIRED, a replayed actor drift is actor drift, a replay after
  the world tightened is the rule's own REJECT — the replay verdict fires
  only when every earlier gate was silent, so the operator always reads
  the PRIMARY grievance, never a misleading "already used".
- **Fail-closed on misconfiguration, never a silent pass.** Arming the
  switch without supplying a registry refuses the resume with
  APPROVAL_INVALID and a hint naming both fixes (pass a registry, or
  disarm the switch): the armed switch guarantees single execution or
  refuses, never "best effort". A registry that CRASHES folds into the
  engine's INTERNAL_ERROR REJECT — the query never executes on a
  maybe-consumed state, trusted side or not.
- **Switch flips are an operator decision, pinned in both directions.**
  The one-time-use switch is a MECHANISM of the approval flow (like the
  TTL and the signing key), not an escalation trigger: it deliberately
  does not enter `_approval_reasons`, so flipping it does not stale
  approvals in flight. Armed-only-at-resume consumes immediately
  (fail-safe on the in-flight stock); disarmed-only-at-resume stops
  consuming — an operator relaxation with the same trust boundary as
  handing the host's key to the executor, audited by the config and
  frozen by test. The threat model is the agent; the operator is trusted
  side, exactly like the registry itself.
- **The audit story closes too.** The one ALLOW that consumes carries the
  trace note "single-use approval consumed; a replay of this approval is
  refused even inside its TTL" — an executor knows from the verdict alone
  that the approval is spent. `examples/policy.yaml` documents the switch
  (loaded and pinned by the loader suite) and the end-to-end demo shows
  the mint → approve → consume → replay-refused round trip live
  (section 11, frozen by the release suite).
- **Red-team (out of tree, 9/9 PASS, 0 fail-open in the guard)**: plain
  replay; 8 concurrent resumes through the full engine (exactly one
  ALLOW); adversarial interleavings of denial and approval; a
  whitespace-spliced token (structure refuses before the claim, registry
  intact); identical double mints (the fingerprint is a pure function of
  the mint inputs — consuming one kills both, fail-closed); the armed
  example policy without a registry (refused); and the two documented
  freezes — the guard keeps NO hidden state (two fresh registries replay
  the same token: the state lives in the host), and the disarmed default
  still replays exactly as V0.2 did.
- **Known limits (deliberate)**: the shipped in-memory registry forgets on
  restart (durable hosts implement the protocol against Redis or a
  database); the registry is trusted side (a lying registry voids
  single-use the same way a leaked key voids signatures); one-time-use is
  per-TOKEN, not per-request-semantics (two identical mints share a
  fingerprint — a deliberate, fail-closed consequence of deterministic
  minting); and the switch does not stale in-flight approvals on flip
  (operator trust, pinned). With the replay compromise closed, V0.2 now
  heads to close-out: the full review, the final tag and the sealed
  archive.
- Everything re-enters the guard canonically: 826 tests green, 9/9
  red-team probes, `ruff` clean, `mypy --strict` clean, and the sealed
  archive's full suite re-ran green from its own extracted copy.

## Decisions log (V0.2 close-out — increment 15)

- **V0.2 is closed as shipped: no rewrites, no new rules.** The close-out
  adds NOTHING to the guard's decision surface. It freezes what the five
  increments promised: the API surface, the cross-feature interactions
  and the review trail. The two candidate "debts" found by the full
  review both dissolved on inspection — `load_policy`/`load_catalog`
  staying in their submodules is the V0.1 convention (loading is host
  deployment wiring, not guard vocabulary), not an omission; and the
  release suite already pinned the V0.2 demo end-to-end.
- **The public API is now frozen by the suite, not by prose.** V0.1
  claimed "the public API is complete at the package top level" in
  README English; `tests/test_public_api.py` now pins the exact 25-name
  top-level `__all__`, asserts every name importable, and freezes both
  loader submodule surfaces (`semguard.catalog`, `semguard.policy`).
  Removing a name from the surface is now a failing test in the same
  commit that breaks a host - a silent regression is no longer
  possible.
- **Four cross-feature contracts, frozen in-tree
  (`tests/test_engine_closeout.py`).** Each increment red-teamed its own
  feature; nobody had proven the interactions survive together:
  C1 - a human-approved ambiguity still never executes (the resume
  re-detects the clarification and the approval goes `APPROVAL_STALE`:
  increments 7 x 8 x 13); C2 - an armed trigger never relaxes a rule
  (`SELECT_STAR_SENSITIVE` and `OFFSET_TOO_DEEP` stay REJECT under a
  policy that only knows how to escalate); C3 - a refused resume never
  burns the one-time token (resubmitting synonym SQL under a
  canonical-bytes approval is refused, and the same approval still
  resumes once: increments 11 x 14); C4 - no per-SQL state (a consumed
  approval re-escalates the same query as a new request immediately).
- **Cross-feature red-team (out of tree, 12/12 PASS, 0 fail-open)**: the
  sweep runs the FULL armed world - example catalog, example policy
  (bypass + roles + cost 12 + star + one-time-use) and a host registry -
  the way an operator actually assembles it: REJECT dominating the full
  armament; the fold's two halves on an ambiguous query (APPROVAL above
  CLARIFY armed, bare CLARIFY neutral); the approved-ambiguity staleness
  live; a restricted star refused under its own armed trigger; the
  synonym chain minted on canonical bytes, consumed exactly once,
  replayed and refused; the synonym resubmission and the policy
  tightening both refused WITHOUT burning the token, then resuming
  cleanly; the post-consumption re-escalation; cost invariance through
  the rewriter proven on the approval path (the bypass actor's pending
  SQL carries soft-delete + LIMIT and deliberately NO tenant filter -
  the un-isolated read is exactly what the human signs); and the
  verdict census: all five statuses plus both refusal codes observed in
  one armed pass, determinism byte-for-byte.
- **The close-out found zero fail-opens and two probe-authoring bugs.**
  Both failures the sweep hit were the guard refusing correctly: a
  `SELECT *` on a table with a `restricted` column (R-STAR-001 dominates
  the armed star trigger) and an armed one-time-use policy without a
  registry (`APPROVAL_INVALID`, fail-closed by design). The probes were
  fixed, not the guard - the refusals now live in the frozen contracts.
- **Known limits carried forward (all deliberate, all documented in
  their increment logs)**: the cost model counts structure, not data;
  per-statement guards dilute across requests (rate limiting is host
  infrastructure); keyset pagination is invisible to a syntactic guard;
  the in-memory registry forgets on restart; one-time-use is per-TOKEN
  (identical double mints share a fingerprint); and DML shapes wait for
  the write-path increments.
- **V0.3 outlook**: the first executor beyond SQL (an internal-API
  executor with the same parse -> catalog -> rules -> verdict pipeline),
  pluggable rule packs, and the DML half of the statement-shape
  triggers. The guard's posture is unchanged: deterministic AST facts,
  fail-closed on doubt, every verdict auditable.
- Everything re-enters the guard canonically one last time for 0.2.0:
  836 tests green, 12/12 cross-feature probes, `ruff` clean,
  `mypy --strict` clean, and the final sealed archive's full suite
  re-ran green from its own extracted copy.


## License

Apache-2.0 - see [LICENSE](LICENSE) and [NOTICE](NOTICE).

## Red-team probes

The adversarial probes written alongside each increment are published in
[`probes/`](probes/README.md): methodology transparency over secrecy - the
in-tree suites freeze the contracts, the probes try to break them.
