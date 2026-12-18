"""Immutable internal representation of a parsed query.

Design notes (why dataclasses, not pydantic): the IR is internal, never
serialized, and holds live ``sqlglot`` node references for the rewriter
(increment 5). Pydantic would try to validate/own those foreign objects;
frozen dataclasses keep the hot path cheap. Equality is identity
(``eq=False``): structural comparison of AST-backed objects would be both
expensive and misleading.

Consumers MUST treat the IR as read-only: ``ParsedQuery`` is the audit
evidence of what the actor sent. The rewriter never mutates it - it
re-parses the SQL (scope paths are deterministic) and transforms only its
private tree.
"""

from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Literal

from sqlglot import exp

from semguard.catalog.models import SemanticCatalog, TableDef
from semguard.contracts import Dialect

SourceKind = Literal["catalog", "cte", "derived"]

CLAUSE_NAMES = (
    "select",
    "where",
    "join.on",
    "join.using",
    "group",
    "having",
    "qualify",
    "windows",
    "order",
)


@dataclass(frozen=True)
class CatalogColumn:
    """One ultimate ``table.column`` a query reads, whatever the aliases.

    A pure value (two strings): value equality and field hashing, unlike
    the AST-backed IR nodes below (whose equality stays identity). The rule
    layer matches lineage against wanted columns, so equality MUST be
    structural here.
    """

    table: str
    column: str

    def __str__(self) -> str:
        return f"{self.table}.{self.column}"


@dataclass(frozen=True, eq=False)
class Source:
    """One FROM-clause source, resolved to a catalog table, CTE or subquery.

    ``key`` is the referenceable name (alias, or the table/CTE name itself;
    ``""`` for an anonymous derived table). ``node`` is the sqlglot node the
    source came from (exp.Table or exp.Subquery), for inspection only.
    ``recursive_anchor_path`` (increment 13, previously declared but never
    set) marks a read of a recursive CTE's WORKING TABLE: the path of the
    anchor-branch scope the synthetic working-table binding resolves to.
    It is the one deterministic, front-end-independent fact that lets
    downstream consumers (the policy cost model) count a recursion. The
    anchor branch's own same-named reference binds to the real catalog
    table instead (PostgreSQL, increment 12) and stays unmarked; a plain
    (non-recursive) CTE never carries it.
    ``requested_name`` (increment 11) is set when the actor wrote a declared
    SYNONYM instead of the canonical table name: ``name`` then holds the
    canonical name (every rule downstream analyses the canonical table),
    while ``requested_name`` records what the SQL text says - the synonym
    rule turns that gap into a deterministic RenameTable intent, and the
    rewriter substitutes the canonical name everywhere the synonym was
    written (table reference and name-qualifications). ``None`` whenever
    the written name is already canonical (or the source is not a catalog
    table), so a plain query shows no gap at all.
    """

    key: str
    kind: SourceKind
    name: str | None  # catalog table name, or CTE name
    catalog_table: TableDef | None
    column_aliases: tuple[str, ...]  # renames from `t(a, b)`
    scope_path: str | None  # for cte/derived: path of the sub-scope
    recursive_anchor_path: str | None
    node: exp.Expression
    requested_name: str | None = None  # set only when a synonym was written


@dataclass(frozen=True, eq=False)
class ColumnUse:
    """One column reference, resolved with its lineage through CTE chains.

    ``node`` is the sqlglot node the use was derived from (exp.Column, or
    the exp.Star that produced it for star expansions).
    """

    scope_path: str
    clause: str
    written: str  # as written, e.g. "o.user_id"
    source_key: str | None  # None when resolved via a select alias or USING
    resolved_scope_path: str  # where the source lives (outer scope if correlated)
    catalog_columns: tuple[CatalogColumn, ...]  # ultimate lineage (may be empty)
    correlated: bool
    node: exp.Expression


@dataclass(frozen=True, eq=False)
class StarUse:
    """A ``*`` occurrence: either a real expansion or ``COUNT(*)``.

    ``expanded_lineage`` is parallel to ``expanded``: the ultimate catalog
    columns each exposed position reads (empty for COUNT(*), which reads no
    column values). The sensitivity rule relies on it to catch stars that
    would expose columns the actor may not read.
    """

    scope_path: str
    clause: str
    source_key: str | None  # None = all sources of the scope
    expanded: tuple[str, ...]  # expanded column names (after EXCEPT)
    excepted: tuple[str, ...]
    count_only: bool
    node: exp.Expression
    expanded_lineage: tuple[tuple[CatalogColumn, ...], ...] = ()


@dataclass(frozen=True, eq=False)
class AmbiguityCandidate:
    """One verified reading of an ambiguous reference.

    ``key`` is unique among the candidates of its fact and stable (it encodes
    the source alias or the output position), so the rule layer can build
    machine-usable clarification option keys from it. ``catalog_columns``
    is the candidate's ultimate lineage through CTE/derived chains (empty
    for computed outputs that read no catalog column).
    """

    key: str
    detail: str  # human provenance, e.g. "table 'orders' (source 'o')"
    catalog_columns: tuple[CatalogColumn, ...]


@dataclass(frozen=True, eq=False)
class AmbiguousColumn:
    """One reference the parser could not resolve to a single reading.

    Increment 7 contract: instead of failing closed with a bare
    AMBIGUOUS_COLUMN error, the parser records the fact and keeps analysing
    with the UNION of every candidate's lineage (worst-case lineage: each
    candidate is analysed as if read, so no rule is bypassed while the
    reference is unresolved - a candidate that violates a rule folds into
    a REJECT that outranks the CLARIFY). The query is headed for a CLARIFY
    verdict: it never executes until every reference is qualified.

    ``node`` is the reference's own AST node for the resolution sites that
    have one; None for a lineage-level ambiguity (a CTE/derived source that
    produces the same output twice), where the source node is out of reach.
    """

    scope_path: str
    clause: str
    written: str
    candidates: tuple[AmbiguityCandidate, ...]
    node: exp.Expression | None


@dataclass(frozen=True, eq=False)
class JoinEdge:
    """One explicit JOIN as written (comma, CROSS, INNER, LEFT...).

    The guard's connectivity/forbidden-join analysis (increment 4) uses
    ``equi_predicates`` (scope-wide, including WHERE equi-joins) and
    ``on_sources`` (all source keys appearing in the ON condition).
    """

    right_key: str
    kind: str  # "comma" | "cross" | "inner" | "left" | "right" | "full"
    using_columns: tuple[str, ...]
    on_sources: tuple[str, ...]  # source keys referenced in the ON clause
    node: exp.Join


@dataclass(frozen=True, eq=False)
class EquiJoinPredicate:
    """An equality between two different sources (ON, WHERE or USING).

    ``left_catalog`` / ``right_catalog`` carry each side's ultimate lineage
    through CTE/derived chains (a CTE column resolves to the real columns
    it reads), and ``*_scope_path`` locates the source's scope (an outer
    scope when correlated). ``top_level`` is True only when the equality is
    a direct conjunct of its clause's AND tree: OR-nested equalities do not
    guarantee connectivity, so the cartesian rule ignores them.
    """

    left_key: str
    left_column: str
    right_key: str
    right_column: str
    origin: str  # "on" | "where" | "using" | other clause
    left_catalog: tuple[CatalogColumn, ...] = ()
    right_catalog: tuple[CatalogColumn, ...] = ()
    left_scope_path: str = ""
    right_scope_path: str = ""
    top_level: bool = True


@dataclass(frozen=True, eq=False)
class PredicateFact:
    """A simple filter predicate collected from a WHERE or JOIN ON clause.

    Facts are the tenant / soft-delete rules' only input. Only shapes a rule
    can verify are classified; anything else (BETWEEN, LIKE, CASE-wrapped,
    predicates in HAVING/QUALIFY, comparisons inside functions) is simply
    *absent*, which rules treat fail-closed (rewrite intent or reject),
    never as a valid filter.

    ``top_level`` marks a direct conjunct of the clause's AND tree (the only
    position that filters rows); ``negated`` marks NOT wrappers, and
    ``IS NOT NULL`` folds into ``negated`` too. ``rhs_kind`` classifies the
    compared expression; ``rhs_value`` is the unquoted literal text (so
    ``'t1'`` and ``t1`` both compare as ``t1``) when ``rhs_kind == "literal"``.
    ``join_index`` points into ``ScopeNode.joins`` for ``join.on`` facts.
    """

    scope_path: str
    clause: str  # "where" | "join.on"
    op: str  # "eq" | "neq" | "gt" | "gte" | "lt" | "lte" | "in" | "is_null"
    negated: bool
    top_level: bool
    source_key: str | None  # None = USING-merged column
    resolved_scope_path: str  # outer scope when correlated
    column: str
    lineage: tuple[CatalogColumn, ...]
    rhs_kind: str  # literal | null | param | column | func | subquery | list | other
    rhs_value: str | None  # unquoted literal text when rhs_kind == "literal"
    join_index: int | None
    written: str  # SQL text of the whole predicate, for messages
    node: exp.Expression


@dataclass(frozen=True, eq=False)
class FunctionUse:
    """One function call, with its canonical lowercase name.

    Typed sqlglot classes map to their SQL name (``date_trunc`` becomes
    ``timestamp_trunc``); ``Anonymous`` calls keep the written name
    (``pg_sleep``, ``nextval``, user-defined functions). The allowlist rule
    matches on this name — default deny.
    """

    scope_path: str
    clause: str
    name: str
    node: exp.Func


@dataclass(frozen=True, eq=False)
class OutputColumn:
    """One output of a scope. ``name`` is None for non-referenceable expressions."""

    name: str | None
    quoted: bool  # quoted names only match exact-case references
    catalog_columns: tuple[CatalogColumn, ...]


@dataclass(frozen=True, eq=False)
class LimitInfo:
    """LIMIT clause of a scope: presence matters even when the value is dynamic."""

    literal: int | None  # None = present but not a plain integer
    dynamic: bool


@dataclass(frozen=True, eq=False)
class ScopeNode:
    """One analyzed scope (root, CTE, subquery, derived table, union branch).

    ``node`` is the scope's own AST node: the ``exp.Select`` for ordinary
    scopes, the ``exp.SetOperation`` for a set-op container. The rewriter
    uses it (on its private re-parse) to inject WHERE conjuncts at the
    exact location the rules' scope paths point at.
    """

    path: str  # "root", "cte:recent", "root/sq:1", "root/branch:2"
    kind: str  # "root" | "cte" | "subquery" | "derived" | "setop_branch"
    sources: tuple[Source, ...]  # FROM order
    columns: tuple[ColumnUse, ...]
    stars: tuple[StarUse, ...]
    joins: tuple[JoinEdge, ...]
    equi_predicates: tuple[EquiJoinPredicate, ...]
    outputs: tuple[OutputColumn, ...]
    limit: LimitInfo | None
    # The scope's own OFFSET bound (same literal-or-dynamic shape as the
    # LIMIT; the parser folds a parenthesised wrapper's OFFSET into the
    # root scope). Unlike a LIMIT, an inner OFFSET does not bound a
    # branch - it positions the client's window - so rules check every
    # scope's offset, not only the root's (increment 10).
    offset: LimitInfo | None
    node: exp.Expression
    predicates: tuple[PredicateFact, ...] = ()
    functions: tuple[FunctionUse, ...] = ()
    ambiguities: tuple[AmbiguousColumn, ...] = ()
    children: tuple["ScopeNode", ...] = field(default=())


@dataclass(frozen=True, eq=False)
class ParsedQuery:
    """Fully resolved query: the input of rules (increment 4)."""

    sql: str
    dialect: Dialect
    catalog: SemanticCatalog
    statement: exp.Expression  # sqlglot tree, shared with analysis
    root: ScopeNode
    # The raw statement BEFORE the parenthesised-wrapper unwrap, None when
    # there was no wrapper at all. The unwrapped ``statement`` is what
    # scopes, rules and generation see; ``envelope`` exists so the rewriter
    # can find the wrapper-carried OFFSET node before the wrapper is
    # dropped from the generated SQL (it re-attaches that OFFSET to the
    # unwrapped root, preserving the exact result window).
    envelope: exp.Expression | None = None

    # ------------------------------------------------------------------ #
    # Convenience lookups for rules and tests
    # ------------------------------------------------------------------ #
    def iter_scopes(self) -> Iterator[ScopeNode]:
        """All scope nodes, depth-first, parents before children."""
        stack: list[ScopeNode] = [self.root]
        while stack:
            node = stack.pop()
            yield node
            stack.extend(reversed(node.children))

    def scope(self, path: str) -> ScopeNode:
        for node in self.iter_scopes():
            if node.path == path:
                return node
        raise KeyError(path)

    def catalog_columns(self) -> set[CatalogColumn]:
        """Every catalog column the whole statement reads (all scopes, stars included)."""
        read: set[CatalogColumn] = set()
        for node in self.iter_scopes():
            for use in node.columns:
                read.update(use.catalog_columns)
        return read

    def tables_read(self) -> set[str]:
        """Catalog tables the statement accesses: every FROM source, plus
        every column lineage (a COUNT(*) still reads its table)."""
        tables = {c.table for c in self.catalog_columns()}
        for node in self.iter_scopes():
            for source in node.sources:
                if source.kind == "catalog" and source.name:
                    tables.add(source.name)
        return tables
