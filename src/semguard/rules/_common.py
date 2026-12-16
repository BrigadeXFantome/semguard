"""Shared helpers for the scope-local rules (tenant, soft delete)."""

from collections.abc import Iterator

from semguard.catalog.models import TableDef
from semguard.parser import (
    CatalogColumn,
    JoinEdge,
    ParsedQuery,
    PredicateFact,
    ScopeNode,
    Source,
)


def catalog_sources(parsed: ParsedQuery) -> Iterator[tuple[ScopeNode, Source, TableDef]]:
    """Every catalog-table source of every scope, with its definition."""
    for scope in parsed.iter_scopes():
        for source in scope.sources:
            if source.kind == "catalog" and source.catalog_table is not None:
                yield scope, source, source.catalog_table


def facts_targeting(
    facts: list[PredicateFact],
    scope: ScopeNode,
    source: Source,
    column: str,
) -> list[PredicateFact]:
    """Facts that compare THIS source's ``column`` (in THIS scope) to something.

    A qualified fact matches by source key (and by resolution scope, so a
    correlated predicate is attributed to the outer scope that owns the
    source). A ``USING``-merged fact (``source_key is None``) matches by
    lineage: the merged column carries every provider's lineage, and the
    join forces the providers equal, so filtering it filters them all.
    """
    wanted = CatalogColumn(source.name or "", column)
    matched: list[PredicateFact] = []
    for fact in facts:
        if fact.resolved_scope_path != scope.path:
            continue
        if wanted not in fact.lineage:
            continue
        if fact.source_key is not None and fact.source_key != source.key:
            continue
        matched.append(fact)
    return matched


def on_position_filters(edge: JoinEdge, source_key: str | None) -> bool:
    """Whether an ON-clause conjunct actually filters ``source_key``'s rows.

    WHERE conjuncts filter the final row set, so they are always valid. ON
    conjuncts depend on the join kind: INNER filters both sides; LEFT keeps
    every left row (only the RIGHT side is filtered); RIGHT keeps every
    right row (only the LEFT side is); FULL keeps both sides unfiltered.
    """
    if edge.kind == "inner":
        return True
    if edge.kind == "left":
        return source_key == edge.right_key
    if edge.kind == "right":
        return source_key != edge.right_key
    return False  # full / cross / comma (no ON anyway)
