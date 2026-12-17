"""AST surgery for WHERE-conjunct intents (tenant, soft-delete).

Everything is built from sqlglot expression nodes - no string splicing,
no regex. The injected predicates are strictly restrictive: each one is
appended as a top-level conjunct of the scope's WHERE AND-tree, so the
rewritten query can only return fewer rows than the original.

Identifier strategy (verified against PostgreSQL / DuckDB / Snowflake):
- the qualifier reuses the query's own alias/table identifier node (copy),
  so quoted, mixed-case aliases round-trip exactly as written;
- the column part comes from the catalog (validated lowercase
  ``[a-z_][a-z0-9_]*``), emitted unquoted: every supported dialect folds
  unquoted identifiers to lowercase, matching the catalog's case;
- the tenant literal is emitted as a QUOTED string. An int literal against
  a varchar column fails outright on PostgreSQL, while a string literal
  against an int column coerces on all three engines (and re-parses back
  to the same value, so the guard's own verification loop accepts it).
  Quote escaping is the generator's job, so a tenant value can never
  splice SQL.
"""

from __future__ import annotations

from sqlglot import exp

from semguard.parser import ParsedQuery, ScopeNode, Source
from semguard.rewriter.errors import RewriteError
from semguard.rules.models import AddSoftDeleteFilter, AddTenantFilter

WhereIntent = AddTenantFilter | AddSoftDeleteFilter


def inject_where(parsed: ParsedQuery, intent: WhereIntent) -> str:
    """Append one safety conjunct to the target scope's WHERE (in place) and
    return the exact SQL fragment the generator will print for it.

    ``parsed`` is the rewriter's private re-parse; its tree is mutated,
    never the caller's original IR. The returned fragment comes from the
    predicate node itself (same dialect, same quoting and escaping rules),
    so it is the audit-truth of what entered the query - the engine puts it
    straight into the verdict's ``changes``.
    """
    try:
        scope = parsed.scope(intent.scope_path)
    except KeyError:
        raise RewriteError(
            f"intent targets scope {intent.scope_path!r}, which does not exist in the query",
            "this is a semguard bug; please report it",
            intent.scope_path,
        ) from None

    source = _catalog_source(scope, intent)
    column = _declared_convention_column(source, intent)
    select = scope.node
    if not isinstance(select, exp.Select):
        # Set-op containers hold no FROM, so the rules never target them;
        # reaching here means a forged or stale intent.
        raise RewriteError(
            f"scope {intent.scope_path!r} is a set operation and has no WHERE clause to extend",
            "this intent must target a scope that reads a catalog table",
            intent.scope_path,
        )

    table_node = source.node
    if not isinstance(table_node, exp.Table):  # pragma: no cover - _catalog_source checks
        raise RewriteError(
            f"source {intent.source_key!r} has no table node to qualify the injected column with",
            "this is a semguard bug; please report it",
            intent.scope_path,
        )

    reference = exp.Column(this=_column_identifier(column), table=_qualifier(table_node))
    if isinstance(intent, AddTenantFilter):
        predicate: exp.Expression = exp.EQ(
            this=reference, expression=exp.Literal.string(intent.value)
        )
    else:
        predicate = exp.Is(this=reference, expression=exp.Null())

    # The conjunct joins the scope's WHERE through sqlglot's `and_` chain
    # rebuild: an existing OR tree becomes `(a OR b) AND <conjunct>` and
    # can never short-circuit the new conjunct (see _append_conjunct).
    _append_conjunct(select, predicate)
    # The injected predicate is appended as the LAST top-level conjunct and
    # is never Paren-wrapped (only pre-existing Connector conjuncts are), so
    # its standalone print is exactly how it appears in the output SQL.
    return predicate.sql(dialect=parsed.dialect)


def _append_conjunct(select: exp.Select, predicate: exp.Expression) -> None:
    """AND ``predicate`` to the scope's WHERE, keeping the output flat.

    The chain is rebuilt through sqlglot's ``and_``: it wraps Connector-class
    operands (OR / XOR trees) in explicit ``Paren`` nodes - the generator
    NEVER infers precedence parentheses for hand-built trees, so without
    the wrap an `OR` conjunct would silently weaken the filter - and it
    builds the left-nested AND chain the generator prints flat
    (`a AND b AND c`, not `((a AND b) AND c)`).

    ``copy=False`` is LOAD-BEARING, not a micro-optimisation: scope nodes
    (``ScopeNode.node``) reference INTO this tree. Copying the conjuncts
    would duplicate any subquery-bearing predicate (``EXISTS (...)``,
    ``IN (SELECT ...)``, scalar subqueries in WHERE) and silently detach
    the inner scopes - later intents targeting them would mutate a node
    the generator never prints, and their filters would be LOST
    (fail-open). Identity over the whole tree is what makes multi-scope
    rewriting sound.
    """
    where = select.args.get("where")
    if not isinstance(where, exp.Where) or where.this is None:
        select.set("where", exp.Where(this=predicate))
        return
    conjuncts = _top_level_conjuncts(where.this)
    conjuncts.append(predicate)
    select.set("where", exp.Where(this=exp.and_(*conjuncts, copy=False)))


def _top_level_conjuncts(node: exp.Expression) -> list[exp.Expression]:
    """Split an AND tree into its conjuncts (parser-shaped, left-nested).

    Right-nested or parenthesized sub-chains stay whole: they are kept as
    one conjunct (``and_`` will re-parenthesize them), so semantics can
    never change.
    """
    out: list[exp.Expression] = []
    current: exp.Expression = node
    while isinstance(current, exp.And):
        out.append(current.args["expression"])
        current = current.args["this"]
    out.append(current)
    out.reverse()
    return out


def _catalog_source(scope: ScopeNode, intent: WhereIntent) -> Source:
    """Resolve and validate the intent's source against the re-parsed scope."""
    for source in scope.sources:
        if source.key != intent.source_key:
            continue
        if source.kind != "catalog" or source.catalog_table is None:
            raise RewriteError(
                f"intent targets source {intent.source_key!r} in scope "
                f"{intent.scope_path!r}, which is not a catalog table",
                "point the intent at a catalog source",
                intent.scope_path,
            )
        if not isinstance(source.node, exp.Table):
            raise RewriteError(
                f"source {intent.source_key!r} in scope {intent.scope_path!r} "
                "has no table node to qualify the injected column with",
                "this is a semguard bug; please report it",
                intent.scope_path,
            )
        return source
    raise RewriteError(
        f"intent targets source {intent.source_key!r}, which is not read in "
        f"scope {intent.scope_path!r}",
        "point the intent at a source of that scope",
        intent.scope_path,
    )


def _declared_convention_column(source: Source, intent: WhereIntent) -> str:
    """Fail-closed check that the column is the table's declared convention.

    The rules derive intents from the catalog, so this only guards against
    forged or stale intents; a mismatch means the intent must not run.
    """
    table = source.catalog_table
    assert table is not None  # narrowed by _catalog_source
    if isinstance(intent, AddTenantFilter):
        if table.scope != "tenant":
            raise RewriteError(
                f"tenant intent targets table {source.name!r}, which is not tenant-scoped",
                "point the intent at a tenant-scoped table",
                None,
            )
        expected: str | None = table.tenant_column
        kind = "tenant_column"
    else:
        expected = table.soft_delete_column
        kind = "soft_delete_column"
    if intent.column != expected:
        raise RewriteError(
            f"intent filters {intent.column!r} on table {source.name!r} but its "
            f"declared {kind} is {expected!r}",
            "this intent does not match the catalog convention",
            None,
        )
    return intent.column


def _qualifier(table_node: exp.Table) -> exp.Identifier:
    """The source's identifier as the query itself wrote it (quoting kept)."""
    alias = table_node.args.get("alias")
    identifier = alias.this if isinstance(alias, exp.TableAlias) else table_node.this
    if not isinstance(identifier, exp.Identifier):
        raise RewriteError(
            "the source has no usable identifier to qualify the injected column with",
            "this is a semguard bug; please report it",
            None,
        )
    return identifier.copy()


def _column_identifier(column: str) -> exp.Identifier:
    """Unquoted identifier for a catalog column name (lowercase by contract)."""
    if not column.isidentifier() or column != column.lower():
        raise RewriteError(
            f"column {column!r} is not a safe lowercase identifier",
            "catalog columns are validated lowercase identifiers",
            None,
        )
    return exp.to_identifier(column)
