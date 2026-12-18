"""AST surgery for RenameTable intents (increment 11).

Everything is node-level: the table reference is a node argument, and a
name-qualification lives on the ``exp.Column`` that carries it - no string
splicing, no regex. Three kinds of nodes carry the written synonym:

1. the ``exp.Table`` reference of the source itself;
2. every DIRECT ``exp.Column`` of the renamed scope whose qualifier is the
   written synonym - by name (``factures.amount``) or as a qualified star
   (``factures.*``, ``COUNT(factures.*)``: the qualification lives on the
   ``Column`` holding the ``Star``, which is exactly what the direct walk
   sees). In the renamed scope the qualifier key is unique, so any such
   column belongs to the renamed source - nothing else in that scope can
   answer to that name;
3. every CORRELATED column of a deeper scope that resolves back to the
   renamed source through that name. Those are located from the parsed
   facts (``resolved_scope_path``), never by walking the inner tree: a
   sub-scope may hold its own source under the same written name, and only
   the facts say which references actually resolve outwards.

The rename runs BEFORE any WHERE injection (the rewriter's canonical
order), so the injected conjuncts qualify with the already-canonical table
name from the start. Renames are idempotent by construction: canonical
SQL shows no synonym gap, so a second pass finds nothing to rename.
"""

from __future__ import annotations

from sqlglot import exp

from semguard.parser import ParsedQuery, ScopeNode
from semguard.rewriter.errors import RewriteError
from semguard.rules.models import RenameTable


def apply_rename(private: ParsedQuery, intent: RenameTable) -> tuple[str, str]:
    """Rename one synonym source to its canonical name on the private tree.

    Fail-closed against forged or stale intents: the re-parsed query must
    show the exact synonym gap the intent describes (same source key, same
    written name, same canonical resolution), mirroring how the WHERE
    intents re-check the catalog convention. Returns ``(before, after)``:
    the exact SQL of the table reference, alias included.
    """
    try:
        scope = private.scope(intent.scope_path)
    except KeyError:
        raise RewriteError(
            f"intent targets scope {intent.scope_path!r}, which does not exist "
            "in the query",
            "this is a semguard bug; please report it",
            intent.scope_path,
        ) from None
    source = None
    for candidate in scope.sources:
        if candidate.key == intent.source_key:
            source = candidate
            break
    if source is None or source.kind != "catalog" or source.catalog_table is None:
        raise RewriteError(
            f"intent targets source {intent.source_key!r} in scope "
            f"{intent.scope_path!r}, which is not a catalog table",
            "point the intent at a catalog source",
            intent.scope_path,
        )
    node = source.node
    if not isinstance(node, exp.Table):
        raise RewriteError(
            f"source {intent.source_key!r} has no table node to rename",
            "this is a semguard bug; please report it",
            intent.scope_path,
        )
    if intent.requested == intent.canonical:
        # A rename onto itself is no mapping: the rule never emits one (a
        # canonical name shows no gap), so this is a forged intent.
        raise RewriteError(
            f"intent renames {intent.requested!r} to itself, which renames nothing",
            "only synonym-to-canonical renames are supported",
            intent.scope_path,
        )
    written = source.requested_name if source.requested_name is not None else source.name
    if source.name != intent.canonical or written != intent.requested:
        raise RewriteError(
            f"intent renames {intent.requested!r} to {intent.canonical!r}, but the "
            f"re-parsed query resolves source {intent.source_key!r} as {written!r} "
            f"to {source.name!r}",
            "the intent does not match the query's synonym facts",
            intent.scope_path,
        )

    before = node.sql(dialect=private.dialect)
    node.set("this", exp.to_identifier(intent.canonical))
    _rename_direct_qualifiers(scope, intent.requested, intent.canonical)
    _rename_correlated_qualifiers(private, scope, intent)
    after = node.sql(dialect=private.dialect)
    return before, after


def _rename_direct_qualifiers(scope: ScopeNode, requested: str, canonical: str) -> None:
    """Rewrite the synonym-qualified columns of the renamed scope itself."""
    for column in scope.node.find_all(exp.Column):
        if not _is_direct(scope.node, column):
            continue  # inner sub-scope: correlated facts handle their own
        qualifier = column.args.get("table")
        if _qualifier_key(qualifier) == requested:
            column.set("table", exp.to_identifier(canonical))


def _rename_correlated_qualifiers(
    private: ParsedQuery, scope: ScopeNode, intent: RenameTable
) -> None:
    """Rewrite the correlated columns of deeper scopes pointing at the source."""
    for other in private.iter_scopes():
        if other.path == scope.path:
            continue
        for use in other.columns:
            if use.source_key != intent.source_key or use.resolved_scope_path != scope.path:
                continue
            node = use.node
            if not isinstance(node, exp.Column):
                continue  # star-expansion rows share the star node; holders
                # were handled by the direct walk
            if _qualifier_key(node.args.get("table")) == intent.requested:
                node.set("table", exp.to_identifier(intent.canonical))


def _qualifier_key(qualifier: object) -> str | None:
    """Resolution key of a column qualifier, mirroring the parser's ``_norm``.

    Unquoted identifiers fold to lowercase; quoted ones keep their case -
    the same rule that resolved the synonym in the first place, so a
    ``Factures.x`` written next to an unquoted ``FROM factures`` renames too.
    """
    if isinstance(qualifier, exp.Identifier):
        return qualifier.name if qualifier.quoted else qualifier.name.lower()
    return None


def _is_direct(scope_node: exp.Expression, column: exp.Column) -> bool:
    """Whether ``column`` lives in ``scope_node``'s own expressions.

    A column belongs to the nearest enclosing SELECT / set operation: if
    that is the renamed scope's own node the reference is direct, if it is
    any deeper node the reference belongs to a sub-scope (which may shadow
    the written name with a local source, so only the parsed facts may
    decide whether it resolves outwards).
    """
    current = column.parent
    while current is not None:
        if isinstance(current, (exp.Select, exp.SetOperation)):
            return current is scope_node
        current = current.parent
    return False  # pragma: no cover - every column sits under a SELECT
