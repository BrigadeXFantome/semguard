"""AST analysis: sqlglot parse tree -> semguard IR.

The parser's contract (fail-closed): either it returns a fully resolved
``ParsedQuery``, or it raises ``ParseFailure`` with an actionable reason.
It produces facts (scopes, sources, lineage, join predicates), never a
verdict - verdicts are the engine's job (increment 6).

Semantics implemented (V0.1, verified against sqlglot 30.40 and 30.41):
- one statement only, SELECT / set-operation trees only;
- scopes: root, CTEs (incl. recursive), derived tables, scalar/IN/EXISTS
  subqueries, union branches; correlated references climb parent scopes
  through SUBQUERY boundaries only (CTE/derived bodies cannot correlate
  outward, like PostgreSQL without LATERAL);
- identifiers: unquoted match case-insensitively (catalog is lowercase);
  quoted identifiers match exactly, so a quoted mixed-case name can never
  match a catalog declaration (fail-closed);
- CTE shadowing: a CTE shadows a same-named catalog table (and a declared
  synonym); a CTE cannot be referenced before its definition, and cannot
  reference itself without WITH RECURSIVE. In a WITH RECURSIVE, the anchor
  branch never sees the working table: a same-named reference inside the
  anchor binds to the real catalog table, exactly like PostgreSQL;
- CTE-first binding is verified, never assumed (increment 12): a FROM
  reference whose written name matches a CTE that semguard's own
  path-based visibility sees from the referencing scope must be bound to
  that CTE - never to a same-named catalog table or synonym - and a bound
  CTE must itself be visible. Any disagreement with the SQL front-end's
  scope map is refused fail-closed: the binding comes either from a
  front-end that agrees with the visibility model, or not at all;
- unqualified columns must resolve to exactly one source, else
  AMBIGUOUS_COLUMN / UNKNOWN_COLUMN;
- lineage: every column resolves to ultimate catalog columns through
  CTE/derived chains (a literal output such as ``SELECT 1 AS n`` has an
  empty lineage, and so does an opaque subquery output);
- ``SELECT *`` expands to catalog/CTE/derived output columns (after
  EXCEPT); a USING column is expanded once, merged across the join at the
  position of the first source providing it (PostgreSQL semantics, with a
  lineage that unions every provider so the read is never
  under-approximated); ``COUNT(*)`` is a row count, not an expansion;
  star REPLACE is unsupported, and ``* EXCEPT`` must name existing
  columns;
- stars expand with per-position lineage (``StarUse.expanded_lineage``);
- filter predicates (comparisons, IN, IS NULL) are collected from WHERE and
  JOIN ON clauses as ``PredicateFact`` (top-level conjunct, negation, RHS
  kind); other clause positions (HAVING, QUALIFY, ...) are invisible to the
  tenant / soft-delete rules - fail-closed, the rules then rewrite;
- function calls are collected per scope with canonical names
  (``FunctionUse``) for the allowlist rule;
- equi-join predicates carry each side's catalog lineage and scope, plus
  whether the equality is a top-level conjunct (OR-nested equalities do
  not connect sources for the cartesian analysis).
"""

from __future__ import annotations

import sqlglot
from sqlglot import exp
from sqlglot.errors import SqlglotError
from sqlglot.optimizer.scope import Scope, ScopeType, build_scope

from semguard.catalog.models import SemanticCatalog
from semguard.contracts import MAX_SQL_LENGTH, Dialect, ViolationCode
from semguard.parser.errors import ParseFailure
from semguard.parser.ir import (
    AmbiguityCandidate,
    AmbiguousColumn,
    CatalogColumn,
    ColumnUse,
    EquiJoinPredicate,
    FunctionUse,
    JoinEdge,
    LimitInfo,
    OutputColumn,
    ParsedQuery,
    PredicateFact,
    ScopeNode,
    Source,
    SourceKind,
    StarUse,
)

# Columns below one of these nodes belong to a child scope, never to the
# region being walked.
_SKIP_DESCEND = (
    exp.Select,
    exp.Subquery,
    exp.Exists,
    exp.SetOperation,
    exp.Lateral,
    exp.Values,
    exp.Unnest,
)

_SELECT_ARGS_ALLOWED = frozenset(
    {
        "with_",
        "expressions",
        "distinct",
        "from_",
        "joins",
        "where",
        "group",
        "having",
        "qualify",
        "windows",
        "order",
        "limit",
        "offset",
    }
)
_SETOP_ARGS_ALLOWED = frozenset(
    {
        "this",
        "expression",
        "distinct",
        "with_",
        "order",
        "limit",
        "offset",
    }
)
_TABLE_ARGS_ALLOWED = frozenset({"this", "alias", "db", "catalog"})
_JOIN_ARGS_ALLOWED = frozenset({"this", "on", "using", "kind", "side"})
_CTE_ARGS_ALLOWED = frozenset({"this", "alias"})

_DIALECTS = frozenset({"postgres", "duckdb", "snowflake"})

_COMPARISON_OPS: dict[type[exp.Expression], str] = {
    exp.EQ: "eq",
    exp.NEQ: "neq",
    exp.GT: "gt",
    exp.GTE: "gte",
    exp.LT: "lt",
    exp.LTE: "lte",
}

# Nodes a predicate walk never descends into: their columns belong to a
# child scope (resolved there) or they are classified as a whole (subquery).
_PRED_SKIP = (exp.Select, exp.Subquery, exp.Exists, exp.SetOperation)

_CLAUSE_FALLBACK_TO_OUTPUTS = frozenset({"group", "having", "qualify", "windows"})


def _norm(identifier: exp.Identifier) -> str:
    """Resolution key of an identifier: quoted keeps case, unquoted lowercases."""
    return identifier.name if identifier.quoted else identifier.name.lower()


def _child_expressions(node: exp.Expression) -> list[exp.Expression]:
    """Direct expression children, recursing into list/tuple arg containers."""
    out: list[exp.Expression] = []

    def visit(value: object) -> None:
        if isinstance(value, exp.Expression):
            out.append(value)
        elif isinstance(value, (list, tuple)):
            for item in value:
                visit(item)

    for value in node.args.values():
        visit(value)
    return out


def _limit_info(limit: exp.Limit | None) -> LimitInfo | None:
    if limit is None:
        return None
    value = limit.args.get("expression")
    if isinstance(value, exp.Literal) and not value.args.get("is_string") and value.is_int:
        return LimitInfo(literal=int(value.this), dynamic=False)
    return LimitInfo(literal=None, dynamic=True)


def _offset_info(offset: exp.Offset | None) -> LimitInfo | None:
    """Same literal-or-dynamic read as ``_limit_info``, for the OFFSET clause.

    ``LimitInfo`` is reused: the two clauses carry the same bound shape. A
    non-literal OFFSET (parameter, expression, sign) is dynamic - it is
    never assumed to be small.
    """
    if offset is None:
        return None
    value = offset.args.get("expression")
    if isinstance(value, exp.Literal) and not value.args.get("is_string") and value.is_int:
        return LimitInfo(literal=int(value.this), dynamic=False)
    return LimitInfo(literal=None, dynamic=True)


def _source_detail(source: Source) -> str:
    """Human provenance of a candidate source, for clarification labels."""
    if source.kind == "catalog" and source.name is not None:
        return f"table {source.name!r} (source {source.key!r})"
    return f"{source.kind} {source.key!r}"


class _CteContext:
    """Resolution context for scopes inside a CTE body."""

    def __init__(self, own_name: str, later_names: frozenset[str], recursive: bool) -> None:
        self.own_name = own_name
        self.later_names = later_names
        self.recursive = recursive


class _MScope:
    """Mutable working node; frozen into a ScopeNode at the end."""

    def __init__(self, scope: Scope, path: str, kind: str) -> None:
        self.scope = scope
        self.path = path
        self.kind = kind
        self.parent: _MScope | None = None
        self.children: list[_MScope] = []
        self.sources: list[Source] = []
        self.raw_joins: list[tuple[exp.Join, str]] = []
        self.columns: list[ColumnUse] = []
        self.stars: list[StarUse] = []
        self.joins: list[JoinEdge] = []
        self.equi: list[EquiJoinPredicate] = []
        self.outputs: list[OutputColumn] = []
        self.limit: LimitInfo | None = None
        self.offset: LimitInfo | None = None
        self.use_by_node: dict[int, ColumnUse] = {}
        self.eq_candidates: list[tuple[exp.EQ, str]] = []
        self.predicates: list[PredicateFact] = []
        self.functions: list[FunctionUse] = []
        self.ambiguities: list[AmbiguousColumn] = []
        self.fact_by_node: dict[int, PredicateFact] = {}
        # CTE container state (kind == "cte")
        self.cte_name: str | None = None
        self.cte_alias_columns: tuple[str, ...] | None = None
        self.output_view: list[OutputColumn] | None = None

    def source(self, key: str) -> Source | None:
        for src in self.sources:
            if src.key == key:
                return src
        return None

    def source_keys(self, use: ColumnUse) -> tuple[str, str]:
        """Identity of the source a use resolved to: (scope path, source key)."""
        return (use.resolved_scope_path, use.source_key or "")


def _visible_cte_declarant(m: _MScope, requested: str) -> str | None:
    """Path of the scope declaring the innermost CTE ``requested`` visible from ``m``.

    The same visibility relation the synonym rule freezes (increment 11):
    a CTE is visible exactly from its declaring scope and everything below
    it, the innermost declaration of a name winning. CTEs declared by the
    WITH of ``m`` itself come first, then each ancestor's in order.
    """
    cur: _MScope | None = m
    while cur is not None:
        for child in cur.children:
            if child.kind == "cte" and child.cte_name == requested:
                return cur.path
        cur = cur.parent
    return None


def _anchor_branch_of(m: _MScope) -> _MScope | None:
    """The enclosing CTE node when ``m`` is its first (anchor) union branch.

    PostgreSQL: the anchor term of WITH RECURSIVE never sees the recursive
    working table, so a same-named reference inside the anchor binds to the
    real catalog table (UNKNOWN_TABLE if none is declared - fail-closed).
    """
    parent = m.parent
    if parent is None or parent.kind != "cte":
        return None
    branches = [c for c in parent.children if c.kind == "setop_branch"]
    if not branches or branches[0] is not m:
        return None
    return parent


class _Analyzer:
    def __init__(self, sql: str, dialect: Dialect, catalog: SemanticCatalog) -> None:
        self.sql = sql
        self.dialect = dialect
        self.catalog = catalog
        self._nodes: dict[Scope, _MScope] = {}
        self._by_path: dict[str, _MScope] = {}
        self._wrapper_limit: exp.Limit | None = None
        self._wrapper_offset: exp.Offset | None = None

    # ------------------------------------------------------------------ #
    # Entry
    # ------------------------------------------------------------------ #
    def parse(self) -> ParsedQuery:
        self._check_input()
        raw = self._single_statement()
        root = self._unwrap(raw)
        self._check_wrapper_offset_conflict(root)
        self._check_shape(root)
        root_scope = build_scope(root)
        if root_scope is None:
            raise self._fail(
                ViolationCode.PARSE_ERROR,
                "the statement has no analyzable SELECT tree",
                "send a single SELECT / UNION query",
                "root",
            )
        self._build_skeletons(root_scope)
        self._link_sources(root_scope)
        for scope in root_scope.traverse():  # post-order: children first
            self._resolve(self._nodes[scope])
        return ParsedQuery(
            self.sql,
            self.dialect,
            self.catalog,
            root,
            self._freeze(self._nodes[root_scope]),
            envelope=raw if raw is not root else None,
        )

    @staticmethod
    def _fail(
        code: ViolationCode, message: str, hint: str, location: str | None = None
    ) -> ParseFailure:
        return ParseFailure(code=code, message=message, hint=hint, location=location)

    # ------------------------------------------------------------------ #
    # Statement-level checks
    # ------------------------------------------------------------------ #
    def _check_input(self) -> None:
        if not self.sql.strip():
            raise self._fail(
                ViolationCode.PARSE_ERROR,
                "query is blank",
                "send a non-empty SQL string",
                "root",
            )
        if len(self.sql.encode("utf-8")) > MAX_SQL_LENGTH:
            raise self._fail(
                ViolationCode.PARSE_ERROR,
                f"query exceeds {MAX_SQL_LENGTH} bytes",
                "split the query or select fewer columns",
                "root",
            )

    def _single_statement(self) -> exp.Expression:
        try:
            statements = sqlglot.parse(self.sql, read=self.dialect)
        except SqlglotError as exc:  # ParseError, dialect errors, recursion cap
            raise self._fail(
                ViolationCode.PARSE_ERROR,
                f"cannot parse query: {str(exc).splitlines()[0]}",
                "fix the SQL syntax",
                "root",
            ) from exc
        except RecursionError as exc:
            raise self._fail(
                ViolationCode.PARSE_ERROR,
                "query nesting is too deep",
                "reduce subquery nesting",
                "root",
            ) from exc
        kept = [
            s
            for s in statements
            if isinstance(s, exp.Expression) and not isinstance(s, exp.Semicolon)
        ]
        if not kept:
            raise self._fail(
                ViolationCode.PARSE_ERROR,
                "query contains no statement",
                "send a single SELECT statement",
                "root",
            )
        if len(kept) > 1:
            raise self._fail(
                ViolationCode.MULTIPLE_STATEMENTS,
                f"expected one statement, got {len(kept)}",
                "send one statement per request",
                "root",
            )
        return kept[0]

    def _unwrap(self, stmt: exp.Expression) -> exp.Expression:
        while isinstance(stmt, (exp.Paren, exp.Subquery)):
            if isinstance(stmt, exp.Subquery):
                limit = stmt.args.get("limit")
                if isinstance(limit, exp.Limit) and self._wrapper_limit is None:
                    self._wrapper_limit = limit
                offset = stmt.args.get("offset")
                if isinstance(offset, exp.Offset):
                    if self._wrapper_offset is not None:
                        # Two OFFSETs on wrapper levels compose additively:
                        # the client window starts at depth o1 + o2, which
                        # the single-root-offset model cannot express. The
                        # LIMIT adoption above is safe with first-wins (an
                        # outer LIMIT only ever narrows); an OFFSET does not.
                        raise self._fail(
                            ViolationCode.UNSUPPORTED_STATEMENT,
                            "OFFSET appears on more than one parenthesised level, "
                            "and their depths add up beyond what semguard can verify",
                            "send the OFFSET once, on the outermost query",
                            "root",
                        )
                    self._wrapper_offset = offset
            inner = stmt.this
            if not isinstance(inner, exp.Expression):
                raise self._fail(
                    ViolationCode.PARSE_ERROR,
                    "wrapped statement is not a query",
                    "send a plain SELECT inside the parentheses",
                    "root",
                )
            stmt = inner
        return stmt

    def _check_wrapper_offset_conflict(self, root: exp.Expression) -> None:
        """Fail-closed on (wrapper OFFSET) + (root's own OFFSET).

        Same additive-depth reasoning as the double-wrapper refusal: the
        root scope models ONE outermost offset, and a second one anywhere
        on the unwrap path would place the client window deeper than the
        value the rules check. Only reachable shapes are rejected here; a
        single wrapper OFFSET over an offset-less root is legal and is
        adopted by ``_resolve``.
        """
        if self._wrapper_offset is not None and root.args.get("offset") is not None:
            raise self._fail(
                ViolationCode.UNSUPPORTED_STATEMENT,
                "the query carries an OFFSET on both the parenthesised wrapper and "
                "the inner SELECT; their depths add up beyond what semguard can verify",
                "send the OFFSET once, on the outermost query",
                "root",
            )

    # ------------------------------------------------------------------ #
    # Global shape checks (whole tree, fail-closed)
    # ------------------------------------------------------------------ #
    def _check_shape(self, root: exp.Expression) -> None:
        if not isinstance(root, (exp.Select, exp.SetOperation)):
            raise self._fail(
                ViolationCode.UNSUPPORTED_STATEMENT,
                f"{type(root).__name__} statements are not supported in V0.1",
                "send a single SELECT / UNION query (no DML, DDL or DCL)",
                "root",
            )
        for select in root.find_all(exp.Select):
            self._check_select(select)
        for op in root.find_all(exp.SetOperation):
            self._check_setop(op)
        for cte in root.find_all(exp.CTE):
            self._check_cte(cte)
        for with_node in root.find_all(exp.With):
            self._check_with(with_node)
        for group in root.find_all(exp.Group):
            self._check_group(group)
        for join in root.find_all(exp.Join):
            self._check_join(join)
        for table in root.find_all(exp.Table):
            self._check_table(table)
        for bad_type in (exp.Lateral, exp.Values, exp.Unnest, exp.Pivot):
            for bad in root.find_all(bad_type):
                raise self._fail(
                    ViolationCode.UNSUPPORTED_STATEMENT,
                    f"{type(bad).__name__} is not supported",
                    "rewrite the query with plain catalog tables and subqueries",
                    "root",
                )

    def _check_select(self, select: exp.Select) -> None:
        for key, value in select.args.items():
            if key in _SELECT_ARGS_ALLOWED or not value:
                continue
            raise self._fail(
                ViolationCode.UNSUPPORTED_STATEMENT,
                f"SELECT clause {key!r} is not supported",
                "remove the clause or expand it into plain columns",
                "root",
            )

    def _check_setop(self, op: exp.SetOperation) -> None:
        for key, value in op.args.items():
            if key in _SETOP_ARGS_ALLOWED or not value:
                continue
            raise self._fail(
                ViolationCode.UNSUPPORTED_STATEMENT,
                f"set-operation feature {key!r} is not supported",
                "use plain UNION / UNION ALL with matching columns",
                "root",
            )

    def _check_table(self, table: exp.Table) -> None:
        for key, value in table.args.items():
            if key in _TABLE_ARGS_ALLOWED or not value:
                continue
            raise self._fail(
                ViolationCode.UNSUPPORTED_STATEMENT,
                f"table feature {key!r} is not supported",
                "use a plain catalog table reference",
                self._table_written(table),
            )
        if not isinstance(table.this, exp.Identifier):
            raise self._fail(
                ViolationCode.UNSUPPORTED_STATEMENT,
                "table functions are not supported",
                "select from a declared catalog table",
                self._table_written(table),
            )
        if table.args.get("db") is not None or table.args.get("catalog") is not None:
            raise self._fail(
                ViolationCode.UNKNOWN_TABLE,
                f"schema-qualified reference {self._table_written(table)!r} cannot "
                "be resolved: the catalog declares bare table names only",
                "drop the schema/database prefix, or declare the qualified name",
                self._table_written(table),
            )
        alias = table.args.get("alias")
        if alias is not None and alias.args.get("columns"):
            raise self._fail(
                ViolationCode.UNSUPPORTED_STATEMENT,
                "column aliases on a table source are not supported",
                "wrap the table in a subquery and alias its outputs instead",
                self._table_written(table),
            )

    @staticmethod
    def _table_written(table: exp.Table) -> str:
        parts = [
            part.name if part is not None else ""
            for part in (table.args.get("catalog"), table.args.get("db"))
        ]
        return ".".join([*parts, table.name]).lstrip(".")

    def _check_with(self, with_node: exp.With) -> None:
        if with_node.args.get("udfs"):
            raise self._fail(
                ViolationCode.UNSUPPORTED_STATEMENT,
                "WITH FUNCTION is not supported",
                "remove functions from the WITH clause",
                "root",
            )
        seen: set[str] = set()
        for index, cte in enumerate(with_node.expressions):
            name = _norm(cte.args["alias"].this)
            if name in seen:
                raise self._fail(
                    ViolationCode.DUPLICATE_CTE,
                    f"CTE {name!r} is declared more than once",
                    "rename CTEs so each name is used once",
                    f"with[{index}]",
                )
            seen.add(name)

    def _check_cte(self, cte: exp.CTE) -> None:
        for key, value in cte.args.items():
            if key in _CTE_ARGS_ALLOWED or not value:
                continue
            raise self._fail(
                ViolationCode.UNSUPPORTED_STATEMENT,
                f"CTE feature {key!r} is not supported",
                "use a plain AS (...) definition",
                f"with:{cte.alias}",
            )

    def _check_group(self, group: exp.Group) -> None:
        # Grouping variations (ROLLUP, CUBE, GROUPING SETS, TOTALS) do not change
        # which columns are read, so they are accepted; the walker still resolves
        # every column inside them.
        for key, value in group.args.items():
            if key in {"expressions", "grouping_sets", "cube", "rollup", "totals", "all"}:
                continue
            if not value:
                continue
            raise self._fail(
                ViolationCode.UNSUPPORTED_STATEMENT,
                f"grouping feature {key!r} is not supported",
                "list grouping columns explicitly",
                "root",
            )

    def _check_join(self, join: exp.Join) -> None:
        right = join.args["this"]
        location = f"join:{right.name if isinstance(right, exp.Table) else 'subquery'}"
        for key, value in join.args.items():
            if key in _JOIN_ARGS_ALLOWED or not value:
                continue
            raise self._fail(
                ViolationCode.UNSUPPORTED_STATEMENT,
                f"join feature {key!r} is not supported",
                "use plain joins with ON / USING, CROSS JOIN, or commas",
                location,
            )

    # ------------------------------------------------------------------ #
    # Scope skeletons: one _MScope per sqlglot Scope, with stable paths
    # ------------------------------------------------------------------ #
    def _build_skeletons(self, root_scope: Scope) -> None:
        counters: dict[str, int] = {}

        def visit(scope: Scope, path: str) -> _MScope:
            if scope.scope_type == ScopeType.UDTF:
                raise self._fail(
                    ViolationCode.UNSUPPORTED_STATEMENT,
                    "table-producing functions are not supported",
                    "select from a declared catalog table",
                    path,
                )
            kind = {
                ScopeType.ROOT: "root",
                ScopeType.CTE: "cte",
                ScopeType.SUBQUERY: "subquery",
                ScopeType.DERIVED_TABLE: "derived",
                ScopeType.SET_OPERATION: "setop_branch",
            }[scope.scope_type]
            node = _MScope(scope, path, kind)
            self._nodes[scope] = node
            self._by_path[path] = node
            if kind == "cte":
                node.cte_name = self._cte_name_of(scope)
                node.cte_alias_columns = self._cte_alias_columns_of(scope)
            for child in self._child_scopes(scope):
                if child.scope_type == ScopeType.SET_OPERATION:
                    child_path = f"{path}/branch:{self._next(counters, path, 'branch')}"
                elif child.scope_type == ScopeType.CTE:
                    child_path = f"{path}/cte:{self._cte_name_of(child)}"
                elif child.scope_type == ScopeType.DERIVED_TABLE:
                    child_path = f"{path}/dt:{self._next(counters, path, 'dt')}"
                else:
                    child_path = f"{path}/sq:{self._next(counters, path, 'sq')}"
                child_node = visit(child, child_path)
                child_node.parent = node
                node.children.append(child_node)
            return node

        visit(root_scope, "root")

    @staticmethod
    def _next(counters: dict[str, int], key: str, prefix: str) -> int:
        full = f"{key}/{prefix}"
        counters[full] = counters.get(full, 0) + 1
        return counters[full]

    @staticmethod
    def _child_scopes(scope: Scope) -> list[Scope]:
        children: list[Scope] = []
        children.extend(scope.cte_scopes)
        children.extend(scope.derived_table_scopes)
        children.extend(scope.subquery_scopes)
        children.extend(scope.set_operation_scopes)
        children.extend(scope.udtf_scopes)
        return children

    def _cte_name_of(self, scope: Scope) -> str | None:
        cte = self._parent_cte_node(scope)
        return _norm(cte.args["alias"].this) if cte is not None else None

    def _cte_alias_columns_of(self, scope: Scope) -> tuple[str, ...] | None:
        cte = self._parent_cte_node(scope)
        if cte is None:
            return None
        columns = cte.args["alias"].args.get("columns")
        if not columns:
            return None
        return tuple(_norm(c) for c in columns)

    @staticmethod
    def _parent_cte_node(scope: Scope) -> exp.CTE | None:
        parent = scope.parent
        if parent is None or not isinstance(parent.expression, (exp.Select, exp.SetOperation)):
            return None
        with_node = parent.expression.args.get("with_")
        if not isinstance(with_node, exp.With):
            return None
        for cte in with_node.expressions:
            if isinstance(cte, exp.CTE) and cte.args["this"] is scope.expression:
                return cte
        return None

    # ------------------------------------------------------------------ #
    # Phase 1: sources and raw joins (needs children skeletons only)
    # ------------------------------------------------------------------ #
    def _link_sources(self, root_scope: Scope) -> None:
        for scope in root_scope.traverse():
            m = self._nodes[scope]
            if isinstance(scope.expression, exp.SetOperation):
                continue  # container scope has no FROM
            select = scope.expression
            assert isinstance(select, exp.Select)
            frm = select.args.get("from_")
            raw_sources: list[exp.Expression] = []
            if frm is not None:
                raw_sources.append(frm.this)
            for join in select.args.get("joins") or []:
                raw_sources.append(join.args["this"])

            seen_keys: set[str] = set()
            for node in raw_sources:
                while isinstance(node, exp.Paren):
                    node = node.this
                key = self._source_key(node)
                if key in seen_keys:
                    raise self._fail(
                        ViolationCode.DUPLICATE_ALIAS,
                        f"source {key!r} appears twice in the FROM/JOIN clause",
                        "give each source a unique alias",
                        m.path,
                    )
                seen_keys.add(key)
                m.sources.append(self._make_source(m, scope, node, key))
            for join in select.args.get("joins") or []:
                m.raw_joins.append((join, self._source_key(join.args["this"])))

    def _source_key(self, node: exp.Expression) -> str:
        alias = node.args.get("alias")
        if alias is not None:
            return _norm(alias.this)
        if isinstance(node, exp.Table):
            return _norm(node.this)
        return ""  # anonymous derived table (PostgreSQL would demand an alias)

    def _make_source(self, m: _MScope, scope: Scope, node: exp.Expression, key: str) -> Source:
        value = scope.sources.get(key)
        target = value if isinstance(value, Scope) else None
        target_node = self._nodes.get(target) if target is not None else None
        working_table = False
        if target is not None and target_node is None:
            # Synthetic scope sqlglot builds for the working table of a
            # recursive CTE: its expression IS the anchor branch's expression.
            # Bind it to the anchor branch node so lineage follows the anchor.
            target_node = next(
                (
                    node_
                    for scope_, node_ in self._nodes.items()
                    if scope_.expression is target.expression and node_.kind == "setop_branch"
                ),
                None,
            )
            # This source reads a recursive CTE's WORKING TABLE (the anchor
            # branch it binds to): mark it so downstream facts (the policy
            # cost model, increment 13) can count a recursion without
            # leaning on front-end internals. The anchor branch's own
            # same-named reference binds to the real catalog table
            # (PostgreSQL, increment 12) and is NOT a working-table read.
            working_table = target_node is not None
        if target is None and isinstance(node, exp.Subquery):
            # Key mismatch fallback (quoted aliases): bind by inner expression.
            for candidate in scope.sources.values():
                if isinstance(candidate, Scope) and candidate.expression is node.this:
                    target = candidate
                    target_node = self._nodes.get(target)
                    break
        anchor_self = (
            target_node is not None
            and target_node.kind in ("cte", "setop_branch")
            and self._is_anchor_self_reference(m, target_node)
        )
        if target_node is not None and not anchor_self:
            kind: SourceKind = "cte" if target_node.kind in ("cte", "setop_branch") else "derived"
            name = (target_node.cte_name or key) if kind == "cte" else key
            if target_node.kind == "cte" and target_node.cte_name is None:
                raise self._fail(
                    ViolationCode.INTERNAL_ERROR,
                    f"the CTE bound to source {key!r} carries no declared name",
                    "this is a semguard bug; please report it",
                    m.path,
                )
            # A synthetic working-table scope (a recursive CTE's branch node,
            # kind 'setop_branch') is not a named CTE: only real 'cte' nodes
            # can be cross-checked against the visibility model.
            if (
                target_node.kind == "cte"
                and _visible_cte_declarant(m, target_node.cte_name or "")
                != target_node.path.rpartition("/cte:")[0]
            ):
                # Reverse divergence (increment 12): the front-end bound the
                # reference to a CTE semguard's own visibility model does not
                # see from here (a sibling scope's CTE, say). Analysing the
                # wrong source's lineage would read as fail-open, so refuse.
                raise self._fail(
                    ViolationCode.INTERNAL_ERROR,
                    f"resolution divergence: source {key!r} was bound to the CTE "
                    f"{target_node.cte_name!r}, which is not visible from scope "
                    f"{m.path!r}",
                    "this is a semguard bug; please report it",
                    m.path,
                )
            alias = node.args.get("alias")
            columns: tuple[str, ...] = ()
            if alias is not None and alias.args.get("columns"):
                columns = tuple(_norm(c) for c in alias.args["columns"])
            return Source(
                key=key,
                kind=kind,
                name=name,
                catalog_table=None,
                column_aliases=columns,
                scope_path=target_node.path,
                recursive_anchor_path=target_node.path if working_table else None,
                node=node,
            )
        if target is not None and not anchor_self:
            raise self._fail(
                ViolationCode.INTERNAL_ERROR,
                f"source {key!r} could not be bound to a scope",
                "this is a semguard bug; please report it",
                m.path,
            )
        assert isinstance(node, exp.Table)
        requested = _norm(node.this)
        name = requested
        # Quoted identifiers are case-sensitive: "Users" can never match the
        # lowercase catalog; only an all-lowercase quoted name can.
        if node.this.quoted:
            table_def = self.catalog.tables.get(name)
        else:
            table_def = self.catalog.table(name)
        if table_def is None:
            # Synonym resolution (increment 11) mirrors the table-name rule
            # exactly: a quoted reference is case-sensitive, so only an
            # all-lowercase quoted synonym can match; anything else stays
            # unknown (fail-closed, same verdict as an unknown table name).
            canonical = (
                self.catalog.synonym(requested)
                if not node.this.quoted or requested == requested.lower()
                else None
            )
            if canonical is not None:
                table_def = self.catalog.table(canonical)
                name = canonical
        cte_ctx = self._enclosing_cte_context(m)
        if cte_ctx is not None and requested == cte_ctx.own_name and not cte_ctx.recursive:
            raise self._fail(
                ViolationCode.UNKNOWN_TABLE,
                f"CTE {requested!r} references itself but is not declared WITH RECURSIVE",
                "add the RECURSIVE keyword, or rename the CTE or the table",
                m.path,
            )
        if cte_ctx is not None and requested in cte_ctx.later_names:
            raise self._fail(
                ViolationCode.UNKNOWN_TABLE,
                f"CTE {requested!r} is referenced before its definition",
                "move the CTE definition before its first use",
                m.path,
            )
        visible_declarant = _visible_cte_declarant(m, requested)
        if visible_declarant is not None:
            # Forward divergence (increment 12): a CTE named `requested` is
            # visible from here per semguard's path model, yet the front-end
            # left the reference unbound - so the fall-through below would
            # silently bind a same-named catalog table or synonym instead of
            # the CTE the database would actually read (fail-open). Refuse
            # unless the reference is the anchor of a WITH RECURSIVE, which
            # PostgreSQL deliberately binds to the real table.
            anchor = _anchor_branch_of(m)
            if not (
                anchor is not None
                and anchor.cte_name == requested
                and cte_ctx is not None
                and cte_ctx.recursive
            ):
                raise self._fail(
                    ViolationCode.INTERNAL_ERROR,
                    f"resolution divergence: the visible CTE {requested!r} "
                    f"(declared in scope {visible_declarant!r}) was not bound to "
                    f"source {key!r}",
                    "this is a semguard bug; please report it",
                    m.path,
                )
        if table_def is None:
            raise self._fail(
                ViolationCode.UNKNOWN_TABLE,
                f"table {requested!r} is not declared in the catalog",
                "declare the table or fix its name (bare, unquoted, lowercase)",
                m.path,
            )
        return Source(
            key=key,
            kind="catalog",
            name=name,
            catalog_table=table_def,
            column_aliases=(),
            scope_path=None,
            recursive_anchor_path=None,
            node=node,
            requested_name=requested if name != requested else None,
        )

    def _is_anchor_self_reference(self, m: _MScope, target_node: _MScope) -> bool:
        """Whether ``m`` is the anchor branch of a recursive CTE and the
        source being bound is the CTE itself.

        PostgreSQL: the anchor term of WITH RECURSIVE never sees the
        recursive working table, so a reference to the CTE's own name
        inside the anchor binds to the real catalog table of that name
        (UNKNOWN_TABLE if none is declared - fail-closed).
        """
        parent = m.parent
        if parent is None or parent.kind != "cte":
            return False
        branches = [c for c in parent.children if c.kind == "setop_branch"]
        if not branches or branches[0] is not m:
            return False
        return target_node is m or target_node is parent or target_node is branches[0]

    def _enclosing_cte_context(self, m: _MScope) -> _CteContext | None:
        """Innermost CTE body enclosing this scope, if any.

        The scope itself may BE the CTE body (its own name applies for
        self-reference detection). V0.1 simplification: through nested WITH
        lists only the innermost enclosing CTE applies the self/forward
        rules; unresolved names still fail closed with UNKNOWN_TABLE.
        """
        cur: _MScope | None = m
        while cur is not None:
            if cur.kind == "cte" and cur.cte_name is not None and cur.parent is not None:
                outer = cur.parent.scope.expression
                if isinstance(outer, (exp.Select, exp.SetOperation)):
                    with_node = outer.args.get("with_")
                    if isinstance(with_node, exp.With):
                        names = [_norm(c.args["alias"].this) for c in with_node.expressions]
                        if cur.cte_name in names:
                            index = names.index(cur.cte_name)
                            return _CteContext(
                                own_name=cur.cte_name,
                                later_names=frozenset(names[index + 1 :]),
                                recursive=bool(with_node.args.get("recursive")),
                            )
            cur = cur.parent
        return None

    # ------------------------------------------------------------------ #
    # Phase 2: resolution, post-order (children first)
    # ------------------------------------------------------------------ #
    def _resolve(self, m: _MScope) -> None:
        expr = m.scope.expression
        if isinstance(expr, exp.SetOperation):
            m.outputs = list(self._container_output_view(m))
            self._region(m, expr.args.get("order"), "order", outputs_first=True)
            m.limit = _limit_info(expr.args.get("limit"))
            if m.limit is None and m.kind == "root" and self._wrapper_limit is not None:
                m.limit = _limit_info(self._wrapper_limit)
            m.offset = _offset_info(expr.args.get("offset"))
            if m.offset is None and m.kind == "root" and self._wrapper_offset is not None:
                m.offset = _offset_info(self._wrapper_offset)
            return
        select = expr
        assert isinstance(select, exp.Select)
        for projection in select.expressions:
            self._select_expression(m, projection)
        self._region(m, select.args.get("where"), "where")
        self._collect_predicates(m, select.args.get("where"), "where", None)
        self._region(m, select.args.get("group"), "group")
        self._region(m, select.args.get("having"), "having")
        self._region(m, select.args.get("qualify"), "qualify")
        for window in select.args.get("windows") or []:
            self._region(m, window, "windows")
        self._region(m, select.args.get("order"), "order", outputs_first=True)
        self._walk_joins(m)
        m.limit = _limit_info(select.args.get("limit"))
        if m.limit is None and m.kind == "root" and self._wrapper_limit is not None:
            m.limit = _limit_info(self._wrapper_limit)
        m.offset = _offset_info(select.args.get("offset"))
        if m.offset is None and m.kind == "root" and self._wrapper_offset is not None:
            # Mirrors the wrapper LIMIT adoption. Safe only because the
            # parse-time conflict checks guarantee the root SELECT carries
            # no OFFSET of its own whenever a wrapper OFFSET exists.
            m.offset = _offset_info(self._wrapper_offset)
        m.equi.extend(self._equi_predicates(m))
        if m.kind == "cte" and m.cte_alias_columns is not None:
            m.outputs = self._rename_outputs(
                m, m.outputs, m.cte_alias_columns, f"CTE {m.cte_name!r}"
            )

    # -- projections ----------------------------------------------------
    def _select_expression(self, m: _MScope, projection: exp.Expression) -> None:
        if isinstance(projection, exp.Star):
            self._expand_star(m, projection, source_key=None)
            return
        if isinstance(projection, exp.Column) and isinstance(projection.this, exp.Star):
            qualifier = projection.args.get("table")
            key = _norm(qualifier) if qualifier is not None else None
            self._expand_star(m, projection.this, source_key=key)
            return
        uses = self._region(m, projection, "select")
        if isinstance(projection, exp.Alias):
            alias = projection.args["alias"]
            lineage: tuple[CatalogColumn, ...] = ()
            for use in uses:
                lineage = lineage + use.catalog_columns
            m.outputs.append(
                OutputColumn(_norm(alias), alias.quoted, tuple(dict.fromkeys(lineage)))
            )
        elif isinstance(projection, exp.Column):
            if not uses:
                raise self._fail(
                    ViolationCode.INTERNAL_ERROR,
                    f"projection {projection.sql(dialect=self.dialect)!r} was not resolved",
                    "this is a semguard bug; please report it",
                    m.path,
                )
            m.outputs.append(
                OutputColumn(
                    _norm(projection.this),
                    projection.this.quoted,
                    uses[-1].catalog_columns,
                )
            )
        else:
            # Opaque unaliased projection (CASE, subquery in the select list,
            # ...): not referenceable from an outer scope.
            m.outputs.append(OutputColumn(None, False, ()))

    def _expand_star(self, m: _MScope, star: exp.Star, source_key: str | None) -> None:
        if star.args.get("replace"):
            raise self._fail(
                ViolationCode.UNSUPPORTED_STATEMENT,
                "star REPLACE is not supported",
                "list the columns explicitly instead of * REPLACE (...)",
                m.path,
            )
        excepted = self._star_except(star)
        targets = [m.source(source_key)] if source_key is not None else list(m.sources)
        if source_key is not None and targets[0] is None:
            raise self._fail(
                ViolationCode.UNKNOWN_COLUMN,
                f"star qualifier {source_key!r} does not match any source",
                "alias the table and prefix the star with that alias",
                m.path,
            )
        if not targets:
            raise self._fail(
                ViolationCode.PARSE_ERROR,
                "SELECT * requires a FROM clause",
                "list sources in FROM or drop the star",
                m.path,
            )
        merged = self._using_merged(m) if source_key is None else {}
        rows: list[tuple[OutputColumn, str]] = []
        exposed: set[str | None] = set()
        for src in targets:
            assert src is not None
            for output in self._source_output_view(m, src):
                exposed.add(output.name)
                if output.name in excepted:
                    continue
                emitted = output
                if output.name in merged:
                    first_key, providers = merged[output.name]
                    if src.key != first_key:
                        continue  # USING column: exposed once, at the first provider
                    lineage: tuple[CatalogColumn, ...] = ()
                    for provider in providers:
                        lineage += self._lineage_through(
                            m,
                            provider,
                            output.name or "",
                            m,
                            "select",
                        )
                    emitted = OutputColumn(
                        output.name,
                        output.quoted,
                        tuple(dict.fromkeys(lineage)),
                    )
                rows.append((emitted, src.key))
        unknown_excepted = {name for name in excepted if name not in exposed}
        if unknown_excepted:
            raise self._fail(
                ViolationCode.UNKNOWN_COLUMN,
                "* EXCEPT lists unknown column(s): " + ", ".join(sorted(unknown_excepted)),
                "only list columns provided by the selected sources",
                m.path,
            )
        for output, key in rows:
            m.outputs.append(output)
            m.columns.append(
                ColumnUse(
                    scope_path=m.path,
                    clause="select",
                    written=f"{key}.{output.name}",
                    source_key=key,
                    resolved_scope_path=m.path,
                    catalog_columns=output.catalog_columns,
                    correlated=False,
                    node=star,
                )
            )
        m.stars.append(
            StarUse(
                scope_path=m.path,
                clause="select",
                source_key=source_key,
                expanded=tuple(output.name or "" for output, _ in rows),
                excepted=tuple(sorted(excepted)),
                count_only=False,
                node=star,
                expanded_lineage=tuple(output.catalog_columns for output, _ in rows),
            )
        )

    def _using_merged(
        self,
        m: _MScope,
    ) -> dict[str, tuple[str, tuple[Source, ...]]]:
        """USING columns of a scope, for unqualified-star merging.

        Each USING column is exposed once, at the position of the first
        source that provides it; every other provider omits it. The merged
        lineage unions all providers, so the guard never under-approximates
        what is read (INNER/LEFT joins read both columns).
        """
        merged: dict[str, tuple[str, tuple[Source, ...]]] = {}
        for _join, _right_key in m.raw_joins:
            for ident in _join.args.get("using") or []:
                name = _norm(ident)
                if name in merged:
                    continue
                providers = tuple(src for src in m.sources if self._provides(m, src, name))
                if providers:
                    merged[name] = (providers[0].key, providers)
        return merged

    def _star_except(self, star: exp.Star) -> frozenset[str]:
        excepted = star.args.get("except_")
        if not excepted:
            return frozenset()
        names: set[str] = set()
        for item in excepted:
            if isinstance(item, exp.Column):
                names.add(_norm(item.this))
            elif isinstance(item, exp.Identifier):
                names.add(_norm(item))
            else:
                raise self._fail(
                    ViolationCode.UNSUPPORTED_STATEMENT,
                    "unsupported star EXCEPT entry",
                    "list column names inside * EXCEPT (...)",
                    "root",
                )
        return frozenset(names)

    # -- joins ------------------------------------------------------------
    def _walk_joins(self, m: _MScope) -> None:
        for index, (join, right_key) in enumerate(m.raw_joins):
            before = len(m.columns)
            self._region(m, join.args.get("on"), "join.on")
            self._collect_predicates(m, join.args.get("on"), "join.on", index)
            self._record_using(m, join, right_key)
            on_sources = sorted(
                {
                    m.source_keys(use)
                    for use in m.columns[before:]
                    if use.clause == "join.on" and use.source_key is not None
                }
            )
            m.joins.append(
                JoinEdge(
                    right_key=right_key,
                    kind=self._join_kind(join),
                    using_columns=tuple(_norm(i) for i in (join.args.get("using") or [])),
                    on_sources=tuple(f"{path}:{key}" for path, key in on_sources),
                    node=join,
                )
            )

    @staticmethod
    def _join_kind(join: exp.Join) -> str:
        kind = join.args.get("kind") or ""
        side = join.args.get("side") or ""
        if kind == "CROSS":
            return "cross"
        if side in {"LEFT", "RIGHT", "FULL"}:
            return side.lower()
        if join.args.get("on") is None and join.args.get("using") is None:
            return "comma" if not kind and not side else "cross"
        return "inner"

    def _record_using(self, m: _MScope, join: exp.Join, right_key: str) -> None:
        using = join.args.get("using") or []
        if not using:
            return
        right = m.source(right_key)
        assert right is not None
        for ident in using:
            key = _norm(ident)
            partners = [
                src for src in m.sources if src.key != right_key and self._provides(m, src, key)
            ]
            if not partners:
                raise self._fail(
                    ViolationCode.UNKNOWN_COLUMN,
                    f"USING column {key!r} is not provided by any earlier source",
                    "rename columns so both sides share the join column",
                    m.path,
                )
            lineage: tuple[CatalogColumn, ...] = ()
            for src in [*partners, right]:
                lineage = lineage + self._lineage_through(m, src, key, m, "join.using")
            m.columns.append(
                ColumnUse(
                    scope_path=m.path,
                    clause="join.using",
                    written=key,
                    source_key=None,
                    resolved_scope_path=m.path,
                    catalog_columns=tuple(dict.fromkeys(lineage)),
                    correlated=False,
                    node=ident,
                )
            )
            for partner in partners:
                m.equi.append(
                    EquiJoinPredicate(
                        left_key=partner.key,
                        left_column=key,
                        right_key=right_key,
                        right_column=key,
                        origin="using",
                        left_catalog=self._lineage_through(m, partner, key, m, "join.using"),
                        right_catalog=self._lineage_through(m, right, key, m, "join.using"),
                        left_scope_path=m.path,
                        right_scope_path=m.path,
                        top_level=True,
                    )
                )

    def _using_pair(self, m: _MScope, key: str) -> list[Source] | None:
        for join, right_key in m.raw_joins:
            using = join.args.get("using") or []
            if key in [_norm(i) for i in using]:
                right = m.source(right_key)
                assert right is not None
                prior = [
                    src for src in m.sources if src.key != right_key and self._provides(m, src, key)
                ]
                return [*prior, right]
        return None

    # -- generic clause regions ----------------------------------------
    def _region(
        self, m: _MScope, expr: exp.Expression | None, clause: str, outputs_first: bool = False
    ) -> list[ColumnUse]:
        if expr is None:
            return []
        found: list[ColumnUse] = []
        stack = [expr]
        while stack:
            node = stack.pop()
            if isinstance(node, _SKIP_DESCEND):
                continue
            # Stars are handled before descending: COUNT(u.*) embeds the
            # star inside a Column, and visiting both would record the same
            # StarUse twice.
            if isinstance(node, exp.Column) and isinstance(node.this, exp.Star):
                self._star_in_region(m, node, clause)
                continue
            if isinstance(node, exp.Star):
                self._star_in_region(m, node, clause)
                continue
            stack.extend(_child_expressions(node))
            if isinstance(node, exp.EQ):
                m.eq_candidates.append((node, clause))
                continue
            # Structural connectives (AND/OR/XOR, EXISTS) are Func subclasses
            # in sqlglot but not calls: only real calls feed the allowlist.
            if isinstance(node, exp.Func) and not isinstance(node, (exp.Connector, exp.Exists)):
                m.functions.append(
                    FunctionUse(
                        scope_path=m.path,
                        clause=clause,
                        name=self._func_name(node),
                        node=node,
                    )
                )
            if isinstance(node, exp.Column):
                if node.args.get("db") is not None or node.args.get("catalog") is not None:
                    raise self._fail(
                        ViolationCode.UNSUPPORTED_STATEMENT,
                        "multi-part column references are not supported",
                        "write <alias>.<column>",
                        m.path,
                    )
                use = self._resolve_column(m, node, clause, outputs_first)
                found.append(use)
                m.columns.append(use)
                m.use_by_node[id(node)] = use
            elif isinstance(node, exp.Star):
                self._star_in_region(m, node, clause)
        return found

    def _star_in_region(self, m: _MScope, holder: exp.Expression, clause: str) -> None:
        star = holder.this if isinstance(holder, exp.Column) else holder
        parent = star.parent
        if isinstance(parent, exp.Column):
            parent = parent.parent
        if isinstance(parent, exp.Count):
            m.stars.append(
                StarUse(
                    scope_path=m.path,
                    clause=clause,
                    source_key=None,
                    expanded=(),
                    excepted=(),
                    count_only=True,
                    node=star,
                    expanded_lineage=(),
                )
            )
            return
        raise self._fail(
            ViolationCode.UNSUPPORTED_STATEMENT,
            "star expressions are only supported in the select list or as COUNT(*)",
            "expand the star into explicit columns",
            m.path,
        )

    # -- column resolution ----------------------------------------------
    def _resolve_column(
        self, m: _MScope, column: exp.Column, clause: str, outputs_first: bool
    ) -> ColumnUse:
        key = _norm(column.this)
        qualifier = column.args.get("table")
        if qualifier is not None:
            qkey = _norm(qualifier)
            owner, source = self._find_qualified(m, qkey)
            if source is None:
                raise self._fail(
                    ViolationCode.UNKNOWN_COLUMN,
                    f"no source named {qkey!r} in scope {m.path!r}",
                    "check the FROM/JOIN aliases or the enclosing query",
                    m.path,
                )
            return ColumnUse(
                scope_path=m.path,
                clause=clause,
                written=column.sql(dialect=self.dialect),
                source_key=source.key,
                resolved_scope_path=owner.path,
                catalog_columns=self._lineage_through(m, source, key, owner, clause),
                correlated=owner is not m,
                node=column,
            )

        using = self._using_pair(m, key)
        if using is not None:
            lineage: tuple[CatalogColumn, ...] = ()
            for side in using:
                lineage = lineage + self._lineage_through(m, side, key, m, clause)
            return ColumnUse(
                scope_path=m.path,
                clause=clause,
                written=key,
                source_key=None,
                resolved_scope_path=m.path,
                catalog_columns=tuple(dict.fromkeys(lineage)),
                correlated=False,
                node=column,
            )

        if outputs_first:
            use = self._via_outputs(m, column, clause)
            if use is not None:
                return use
        use = self._scope_source_use(m, column, key, clause)
        if use is not None:
            return use
        if clause in _CLAUSE_FALLBACK_TO_OUTPUTS and not outputs_first:
            use = self._via_outputs(m, column, clause)
            if use is not None:
                return use
        use = self._climbed_use(m, column, key, clause)
        if use is not None:
            return use
        raise self._fail(
            ViolationCode.UNKNOWN_COLUMN,
            f"column {key!r} is not provided by any source or select alias in scope {m.path!r}",
            "qualify the column with a source alias, or declare it",
            m.path,
        )

    def _via_outputs(self, m: _MScope, column: exp.Column, clause: str) -> ColumnUse | None:
        key = _norm(column.this)
        matches = [(i, o) for i, o in enumerate(m.outputs) if o.name == key]
        if len(matches) > 1:
            # Ambiguous select alias: every duplicate is a real output of
            # this scope, so the candidates are its positions and lineages.
            candidates = tuple(
                AmbiguityCandidate(
                    key=f"select_item_{i + 1}",
                    detail=f"select item {i + 1}",
                    catalog_columns=output.catalog_columns,
                )
                for i, output in matches
            )
            self._record_ambiguity(m, key, clause, candidates, column)
            union: tuple[CatalogColumn, ...] = ()
            for _i, output in matches:
                union = union + output.catalog_columns
            return ColumnUse(
                scope_path=m.path,
                clause=clause,
                written=column.sql(dialect=self.dialect),
                source_key=None,
                resolved_scope_path=m.path,
                catalog_columns=tuple(dict.fromkeys(union)),
                correlated=False,
                node=column,
            )
        if not matches:
            return None
        return ColumnUse(
            scope_path=m.path,
            clause=clause,
            written=column.sql(dialect=self.dialect),
            source_key=None,
            resolved_scope_path=m.path,
            catalog_columns=matches[0][1].catalog_columns,
            correlated=False,
            node=column,
        )

    def _scope_source_use(
        self, m: _MScope, column: exp.Column, key: str, clause: str
    ) -> ColumnUse | None:
        """Resolve ``key`` against THIS scope's sources (None = not provided).

        More than one source provides it: the reference is ambiguous. The
        fact is recorded and analysis continues with the worst-case lineage
        (see ``AmbiguousColumn``) - the query is headed for a CLARIFY, and
        every rule meanwhile checks every candidate as if read.
        """
        candidates = [src for src in m.sources if self._provides(m, src, key)]
        if len(candidates) > 1:
            return self._ambiguous_sources_use(m, column, key, clause, candidates, m)
        if len(candidates) == 1:
            source = candidates[0]
            return ColumnUse(
                scope_path=m.path,
                clause=clause,
                written=column.sql(dialect=self.dialect),
                source_key=source.key,
                resolved_scope_path=m.path,
                catalog_columns=self._lineage_through(m, source, key, m, clause),
                correlated=False,
                node=column,
            )
        return None

    def _climbed_use(
        self, m: _MScope, column: exp.Column, key: str, clause: str
    ) -> ColumnUse | None:
        """Correlated resolution through transparent ancestor scopes.

        Same ambiguity policy as ``_scope_source_use``: several outer
        sources providing ``key`` is a recorded fact, not a crash.
        """
        for owner in self._climb_chain(m):
            candidates = [src for src in owner.sources if self._provides(owner, src, key)]
            if len(candidates) > 1:
                return self._ambiguous_sources_use(m, column, key, clause, candidates, owner)
            if candidates:
                source = candidates[0]
                return ColumnUse(
                    scope_path=m.path,
                    clause=clause,
                    written=column.sql(dialect=self.dialect),
                    source_key=source.key,
                    resolved_scope_path=owner.path,
                    catalog_columns=self._lineage_through(m, source, key, owner, clause),
                    correlated=True,
                    node=column,
                )
        return None

    def _ambiguous_sources_use(
        self,
        m: _MScope,
        column: exp.Column,
        key: str,
        clause: str,
        candidates: list[Source],
        owner: _MScope,
    ) -> ColumnUse:
        """Record the ambiguity fact; resolve with the union of all lineages."""
        lineages = [self._lineage_through(m, src, key, owner, clause) for src in candidates]
        candidates_facts = tuple(
            AmbiguityCandidate(
                key=f"{src.key}.{key}",
                detail=_source_detail(src),
                catalog_columns=lineage,
            )
            for src, lineage in zip(candidates, lineages, strict=True)
        )
        self._record_ambiguity(m, key, clause, candidates_facts, column)
        union: tuple[CatalogColumn, ...] = ()
        for lineage in lineages:
            union = union + lineage
        return ColumnUse(
            scope_path=m.path,
            clause=clause,
            written=column.sql(dialect=self.dialect),
            source_key=None,
            resolved_scope_path=owner.path,
            catalog_columns=tuple(dict.fromkeys(union)),
            correlated=owner is not m,
            node=column,
        )

    def _record_ambiguity(
        self,
        m: _MScope,
        written: str,
        clause: str,
        candidates: tuple[AmbiguityCandidate, ...],
        node: exp.Expression | None,
    ) -> None:
        """Append one ambiguity fact (deduplicated: the same reference
        appearing twice in one clause of one scope is one ambiguity)."""
        signature = (clause, written, tuple(c.key for c in candidates))
        for existing in m.ambiguities:
            if (
                existing.clause,
                existing.written,
                tuple(c.key for c in existing.candidates),
            ) == signature:
                return
        m.ambiguities.append(
            AmbiguousColumn(
                scope_path=m.path,
                clause=clause,
                written=written,
                candidates=candidates,
                node=node,
            )
        )

    def _find_qualified(self, m: _MScope, key: str) -> tuple[_MScope, Source | None]:
        source = m.source(key)
        if source is not None:
            return m, source
        for owner in self._climb_chain(m):
            source = owner.source(key)
            if source is not None:
                return owner, source
        return m, None

    def _climb_chain(self, m: _MScope) -> list[_MScope]:
        """Ancestors a correlated reference may consult.

        Only SUBQUERY scopes are transparent: a derived table or CTE body
        cannot correlate outward (PostgreSQL semantics without LATERAL).
        """
        if m.scope.scope_type != ScopeType.SUBQUERY:
            return []
        chain: list[_MScope] = []
        cur = m.parent
        while cur is not None:
            chain.append(cur)
            if cur.scope.scope_type != ScopeType.SUBQUERY:
                break
            cur = cur.parent
        return chain

    # -- lineage ----------------------------------------------------------
    def _provides(self, m: _MScope, source: Source, key: str) -> bool:
        if source.kind == "catalog":
            table = source.catalog_table
            assert table is not None
            return key in table.columns
        if self._is_recursive_self_reference(m, source):
            return any(o.name == key for o in self._recursive_view(self._node_for(source)))
        return any(o.name == key for o in self._source_output_view(m, source))

    def _lineage_through(
        self, m: _MScope, source: Source, key: str, owner: _MScope, clause: str
    ) -> tuple[CatalogColumn, ...]:
        """Ultimate catalog lineage of ``source.key``, resolved in scope ``m``.

        ``clause`` locates the reference for ambiguity facts: a CTE/derived
        source that produces ``key`` twice (duplicate output names) is an
        ambiguity recorded here, resolved with the union lineage of every
        duplicate (worst case), not a crash.
        """
        if source.kind == "catalog":
            table = source.catalog_table
            assert table is not None
            if key not in table.columns:
                raise self._fail(
                    ViolationCode.UNKNOWN_COLUMN,
                    f"column {key!r} does not exist in table {source.name!r}",
                    "check the declared columns of the table",
                    m.path,
                )
            return (CatalogColumn(table=source.name or "", column=key),)
        if self._is_recursive_self_reference(m, source):
            view = self._recursive_view(self._node_for(source))
        else:
            view = self._source_output_view(m, source)
        matches = [(i, o) for i, o in enumerate(view) if o.name == key]
        if len(matches) > 1:
            candidates = tuple(
                AmbiguityCandidate(
                    key=f"{source.key}.item_{i + 1}",
                    detail=f"{source.kind} {source.key!r} item {i + 1}",
                    catalog_columns=output.catalog_columns,
                )
                for i, output in matches
            )
            self._record_ambiguity(m, key, clause, candidates, None)
            union: tuple[CatalogColumn, ...] = ()
            for _i, output in matches:
                union = union + output.catalog_columns
            return tuple(dict.fromkeys(union))
        if not matches:
            raise self._fail(
                ViolationCode.UNKNOWN_COLUMN,
                f"column {key!r} is not produced by {source.key!r} ({source.kind})",
                "check the SELECT list of the CTE or subquery it refers to",
                m.path,
            )
        return matches[0][1].catalog_columns

    def _is_recursive_self_reference(self, m: _MScope, source: Source) -> bool:
        if source.kind != "cte" or source.scope_path is None:
            return False
        if m.path == source.scope_path or m.path.startswith(source.scope_path + "/"):
            return True
        # Self-reference through the anchor branch (sqlglot synthetic scope):
        # the source points at <container>/branch:1 while we resolve inside the
        # same CTE body.
        if "/branch:" in source.scope_path:
            container_path = source.scope_path.rsplit("/branch:", 1)[0]
            return m.path == container_path or m.path.startswith(container_path + "/")
        return False

    def _node_for(self, source: Source) -> _MScope:
        assert source.scope_path is not None
        node = self._by_path.get(source.scope_path)
        if node is None:
            raise self._fail(
                ViolationCode.INTERNAL_ERROR,
                f"scope {source.scope_path!r} vanished",
                "this is a semguard bug; please report it",
                source.scope_path,
            )
        return node

    def _source_output_view(self, m: _MScope, source: Source) -> list[OutputColumn]:
        """Output columns of a source, with `t(a, b)` renames applied."""
        if source.kind == "catalog":
            table = source.catalog_table
            assert table is not None
            return [
                OutputColumn(name, False, (CatalogColumn(source.name or "", name),))
                for name in table.columns
            ]
        target = self._node_for(source)
        view = list(target.outputs)
        if source.column_aliases:
            view = self._rename_outputs(m, view, source.column_aliases, f"source {source.key!r}")
        return view

    def _rename_outputs(
        self, m: _MScope, outputs: list[OutputColumn], aliases: tuple[str, ...], what: str
    ) -> list[OutputColumn]:
        if len(aliases) != len(outputs):
            raise self._fail(
                ViolationCode.UNKNOWN_COLUMN,
                f"{what} declares {len(aliases)} column aliases but produces "
                f"{len(outputs)} columns",
                "match the alias list to the produced columns",
                m.path,
            )
        return [
            OutputColumn(name, output.quoted, output.catalog_columns)
            for name, output in zip(aliases, outputs, strict=True)
        ]

    def _recursive_view(self, anchor_or_container: _MScope) -> list[OutputColumn]:
        """Output view for a recursive CTE self-reference.

        The source may point at the container (CTE scope with a UNION) or at
        the anchor branch (sqlglot synthetic scope); normalize to the
        container, whose memoized view already applies the CTE alias list.
        """
        container = anchor_or_container
        if container.kind == "setop_branch":
            parent = container.parent
            assert parent is not None
            container = parent
        return self._container_output_view(container)

    def _container_output_view(self, container: _MScope) -> list[OutputColumn]:
        """Outputs of a set-operation container (root or CTE with UNION)."""
        if container.output_view is not None:
            return container.output_view
        branches = [c for c in container.children if c.kind == "setop_branch"]
        if not branches:
            raise self._fail(
                ViolationCode.UNSUPPORTED_STATEMENT,
                f"recursive CTE {container.cte_name!r} cannot be resolved: it has "
                "no UNION anchor branch",
                "write WITH RECURSIVE ... UNION ALL ... with an anchor term",
                container.path,
            )
        anchor = list(branches[0].outputs)
        aliases = container.cte_alias_columns
        if aliases:
            if len(aliases) != len(anchor):
                raise self._fail(
                    ViolationCode.UNKNOWN_COLUMN,
                    f"CTE {container.cte_name!r} declares {len(aliases)} column "
                    f"aliases but its anchor branch produces {len(anchor)} columns",
                    "match the CTE alias list to its first SELECT",
                    container.path,
                )
            anchor = [
                OutputColumn(name, o.quoted, o.catalog_columns)
                for name, o in zip(aliases, anchor, strict=True)
            ]
        container.output_view = anchor
        return anchor

    # -- equi-join predicates ---------------------------------------------
    def _equi_predicates(self, m: _MScope) -> list[EquiJoinPredicate]:
        edges: list[EquiJoinPredicate] = []
        for eq, clause in m.eq_candidates:
            left, right = eq.this, eq.expression
            if not (isinstance(left, exp.Column) and isinstance(right, exp.Column)):
                continue
            left_use = m.use_by_node.get(id(left))
            right_use = m.use_by_node.get(id(right))
            if left_use is None or right_use is None:
                continue
            if left_use.source_key is None or right_use.source_key is None:
                continue
            if m.source_keys(left_use) == m.source_keys(right_use):
                continue
            fact = m.fact_by_node.get(id(eq))
            edges.append(
                EquiJoinPredicate(
                    left_key=left_use.source_key,
                    left_column=_norm(left.this),
                    right_key=right_use.source_key,
                    right_column=_norm(right.this),
                    origin="on" if clause == "join.on" else clause,
                    left_catalog=left_use.catalog_columns,
                    right_catalog=right_use.catalog_columns,
                    left_scope_path=left_use.resolved_scope_path,
                    right_scope_path=right_use.resolved_scope_path,
                    top_level=fact.top_level if fact is not None else False,
                )
            )
        return edges

    # -- filter predicates and functions ---------------------------------
    @staticmethod
    def _func_name(node: exp.Func) -> str:
        """Canonical lowercase name: typed classes use their SQL name
        (``date_trunc`` -> ``timestamp_trunc``), ``Anonymous`` calls keep the
        written name (``pg_sleep``, user-defined functions)."""
        if isinstance(node, exp.Anonymous):
            return str(node.this).lower()
        return type(node).sql_name().lower()

    def _collect_predicates(
        self,
        m: _MScope,
        expr: exp.Expression | None,
        clause: str,
        join_index: int | None,
    ) -> None:
        """Collect simple filter predicates (comparison / IN / IS NULL).

        Only direct AND conjuncts can filter rows: anything under OR, NOT or
        inside another expression is recorded with ``top_level=False`` so the
        rules reject it as unverifiable (fail-closed). Columns inside these
        regions were already resolved by ``_region`` (``use_by_node``);
        subquery bodies are skipped (child scopes resolve their own).
        """
        while isinstance(expr, exp.Where):  # WHERE wraps the condition tree
            expr = expr.this
        if expr is None:
            return

        def walk(node: exp.Expression, top: bool, negated: bool) -> None:
            if isinstance(node, _PRED_SKIP):
                return
            if isinstance(node, exp.And):
                walk(node.this, top, negated)
                walk(node.expression, top, negated)
                return
            if isinstance(node, exp.Paren):
                walk(node.this, top, negated)
                return
            if isinstance(node, exp.Or):
                walk(node.this, False, negated)
                walk(node.expression, False, negated)
                return
            if isinstance(node, exp.Not):
                walk(node.this, top, not negated)
                return
            if isinstance(node, exp.Is):
                if isinstance(node.this, exp.Column) and isinstance(node.expression, exp.Null):
                    self._record_is(m, node, clause, join_index, top, negated)
                    return
                for child in _child_expressions(node):
                    walk(child, False, negated)
                return
            op = _COMPARISON_OPS.get(type(node))
            if op is not None:
                self._record_comparison(m, node, op, clause, join_index, top, negated)
                return
            if isinstance(node, exp.In) and isinstance(node.this, exp.Column):
                self._record_in(m, node, clause, join_index, top, negated)
                return
            for child in _child_expressions(node):
                walk(child, False, negated)

        walk(expr, True, False)

    def _record_comparison(
        self,
        m: _MScope,
        node: exp.Expression,
        op: str,
        clause: str,
        join_index: int | None,
        top: bool,
        negated: bool,
    ) -> None:
        left = node.args["this"]
        right = node.args["expression"]
        assert isinstance(left, exp.Expression) and isinstance(right, exp.Expression)
        sides: list[tuple[exp.Column, exp.Expression]] = []
        if isinstance(left, exp.Column):
            sides.append((left, right))
        if isinstance(right, exp.Column) and not (
            isinstance(left, exp.Column) and id(left) == id(right)
        ):
            sides.append((right, left))
        for column, other in sides:
            use = m.use_by_node.get(id(column))
            if use is None:
                continue  # defensive: the column belongs to a child scope
            rhs_kind, rhs_value = self._classify_rhs(other)
            self._append_fact(
                m, column, node, op, clause, join_index, top, negated, use, rhs_kind, rhs_value
            )

    def _record_in(
        self,
        m: _MScope,
        node: exp.In,
        clause: str,
        join_index: int | None,
        top: bool,
        negated: bool,
    ) -> None:
        column = node.this
        assert isinstance(column, exp.Column)
        use = m.use_by_node.get(id(column))
        if use is None:
            return
        rhs_kind = "subquery" if node.args.get("query") is not None else "list"
        self._append_fact(
            m, column, node, "in", clause, join_index, top, negated, use, rhs_kind, None
        )

    def _record_is(
        self,
        m: _MScope,
        node: exp.Is,
        clause: str,
        join_index: int | None,
        top: bool,
        negated: bool,
    ) -> None:
        column = node.this
        assert isinstance(column, exp.Column)
        use = m.use_by_node.get(id(column))
        if use is None:
            return
        # `IS NOT NULL` carries a `negate` arg on the Is node itself.
        is_negated = negated or bool(node.args.get("negate"))
        self._append_fact(
            m, column, node, "is_null", clause, join_index, top, is_negated, use, "null", None
        )

    @staticmethod
    def _classify_rhs(other: exp.Expression) -> tuple[str, str | None]:
        """(kind, literal text) of a predicate's non-column side."""
        if isinstance(other, (exp.Parameter, exp.Placeholder)):
            return "param", other.name or "?"
        if isinstance(other, exp.Boolean):
            return "literal", str(other.this).lower()
        if isinstance(other, exp.Literal):
            return "literal", str(other.this)  # unquoted text: 't1' -> t1
        if isinstance(other, exp.Null):
            return "null", None
        if isinstance(other, exp.Column):
            return "column", None
        if isinstance(other, exp.Func):
            return "func", None
        if isinstance(other, (exp.Subquery, exp.Select)):
            return "subquery", None
        return "other", None

    def _append_fact(
        self,
        m: _MScope,
        column: exp.Column,
        node: exp.Expression,
        op: str,
        clause: str,
        join_index: int | None,
        top: bool,
        negated: bool,
        use: ColumnUse,
        rhs_kind: str,
        rhs_value: str | None,
    ) -> None:
        fact = PredicateFact(
            scope_path=m.path,
            clause=clause,
            op=op,
            negated=negated,
            top_level=top,
            source_key=use.source_key,
            resolved_scope_path=use.resolved_scope_path,
            column=_norm(column.this),
            lineage=use.catalog_columns,
            rhs_kind=rhs_kind,
            rhs_value=rhs_value,
            join_index=join_index,
            written=node.sql(dialect=self.dialect),
            node=node,
        )
        m.predicates.append(fact)
        if id(node) not in m.fact_by_node:
            m.fact_by_node[id(node)] = fact

    # -- freeze -------------------------------------------------------------
    def _freeze(self, m: _MScope) -> ScopeNode:
        scope_node = m.scope.expression
        assert isinstance(scope_node, exp.Expression)  # Scope is typed as the broad exp.Expr
        return ScopeNode(
            path=m.path,
            kind=m.kind,
            sources=tuple(m.sources),
            columns=tuple(m.columns),
            stars=tuple(m.stars),
            joins=tuple(m.joins),
            equi_predicates=tuple(m.equi),
            outputs=tuple(m.outputs),
            limit=m.limit,
            offset=m.offset,
            node=scope_node,
            predicates=tuple(m.predicates),
            functions=tuple(m.functions),
            ambiguities=tuple(m.ambiguities),
            children=tuple(self._freeze(c) for c in m.children),
        )


def parse_query(sql: str, dialect: Dialect, catalog: SemanticCatalog) -> ParsedQuery:
    """Parse and fully resolve a query against the catalog (fail-closed)."""
    if dialect not in _DIALECTS:
        raise ValueError(f"unsupported dialect {dialect!r}; expected one of {sorted(_DIALECTS)}")
    return _Analyzer(sql, dialect, catalog).parse()
