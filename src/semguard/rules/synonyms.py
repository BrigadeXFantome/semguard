"""R-SYN-001: a declared table synonym is a mapping, so it is rewritten.

In a validated catalog a synonym resolves to exactly ONE table (the loader
rejects shared, reflexive or table-name-colliding synonyms), so writing one
is never ambiguous: the parser resolves it at binding time and every other
rule analyses the canonical table. This rule closes the loop with a
``RenameTable`` intent - the rewriter substitutes the canonical name in the
FROM reference and in every name-qualification of that source, alias
untouched. A deterministic fix, never a question: CLARIFY is for readings
the catalog cannot decide, and this one it decides.

The intent is withheld (REJECT ``SYNONYM_COLLISION``) whenever the
canonical name is not free to take inside this very query, because the
substitution would rebind the renamed references onto something else -
each shape is detected from the parsed facts, never guessed:

- **taken key** (unaliased source): another source of the same scope is
  already referenceable under the canonical name - a CTE
  (``WITH invoices AS (...) SELECT ... FROM invoices, factures``), a
  derived table, or an aliased source (``FROM factures, other invoices``):
  the rewritten FROM would print two referenceable ``invoices``;
- **same physical table** (unaliased source): two unaliased sources
  resolve to one canonical table (``FROM factures, bills``, both mapped to
  ``invoices``): the rewritten FROM would duplicate the table name;
- **visible CTE** (aliased or not): a CTE visible from the renamed scope
  carries the canonical name, so the rewritten FROM reference would read
  the CTE instead of the table - ``WITH invoices AS (...) SELECT ...
  FROM factures f`` is a CTE read in every SQL dialect that resolves
  ``FROM`` names against visible CTEs first;
- **captured correlation** (unaliased source): a correlated reference
  that resolves from an inner scope to the synonym's source would be
  captured on its way out - ``... (SELECT ... FROM invoices WHERE
  invoices.z = factures.x)`` would rebind ``factures.x`` to the inner
  local source once renamed.

An aliased occurrence is only ever exposed to the CTE shape: the alias
anchors every reference, so keys and bare FROM names cannot collide through
it. Every refusal names the conflicting construct and the way out (alias
the source, or rename the CTE); a corrected query converges on the next
turn. Refusals are MEDIUM risk: nothing was misread, the query simply
cannot be fixed deterministically in place.
"""

from semguard.contracts import ActorContext, RiskLevel, ViolationCode
from semguard.parser import ParsedQuery, ScopeNode, Source
from semguard.rules.models import Outcome, RenameTable, violation

RULE_ID = "R-SYN-001"


def check(parsed: ParsedQuery, actor: ActorContext) -> Outcome:
    """One RenameTable intent per synonym source, unless the name is not free."""
    out = Outcome()
    ctes = _cte_declarants(parsed)
    for scope in parsed.iter_scopes():
        for source in scope.sources:
            if source.kind != "catalog" or source.catalog_table is None:
                continue
            requested = source.requested_name
            canonical = source.name
            if requested is None or canonical is None:
                continue
            blocked = _blocked_reason(parsed, scope, source, requested, canonical, ctes)
            if blocked is not None:
                message, hint = blocked
                out.violations.append(
                    violation(
                        ViolationCode.SYNONYM_COLLISION,
                        RULE_ID,
                        message,
                        hint,
                        location=scope.path,
                        risk=RiskLevel.MEDIUM,
                    )
                )
                continue
            out.intents.append(
                RenameTable(
                    rule_id=RULE_ID,
                    description=f"rename table {requested!r} to its canonical "
                    f"name {canonical!r} in scope {scope.path!r} (source "
                    f"{source.key!r})",
                    risk=RiskLevel.LOW,
                    scope_path=scope.path,
                    source_key=source.key,
                    requested=requested,
                    canonical=canonical,
                )
            )
    return out


# --------------------------------------------------------------------- #
# Capture detection (fail-closed: the rename only runs when nothing in
# this very query can rebind the canonicalised references)
# --------------------------------------------------------------------- #
def _blocked_reason(
    parsed: ParsedQuery,
    scope: ScopeNode,
    source: Source,
    requested: str,
    canonical: str,
    ctes: tuple[tuple[str, str], ...],
) -> tuple[str, str] | None:
    """Why the rename must not run, as an actionable (message, hint)."""
    unaliased = source.key == requested
    if unaliased:
        taken = _taken_key(scope, source, canonical)
        if taken is not None:
            return (
                f"renaming {requested!r} to {canonical!r} would collide: another "
                f"source of scope {scope.path!r} is already referenceable as "
                f"{taken!r}",
                "alias each occurrence distinctly, or drop the extra source",
            )
        twin = _unaliased_twin(scope, source, canonical)
        if twin is not None:
            return (
                f"renaming {requested!r} to {canonical!r} would print the same "
                f"table name twice: source {twin!r} resolves to {canonical!r} too",
                "alias at least one of the two occurrences and use that alias",
            )
    cte_at = _visible_cte(ctes, scope.path, canonical)
    if cte_at is not None:
        return (
            f"renaming {requested!r} to {canonical!r} would be captured by the "
            f"CTE {canonical!r} declared in scope {cte_at!r}",
            "rename the CTE, or alias the table and reference it by that alias",
        )
    if unaliased:
        capture = _captured_correlation(parsed, scope, source, requested, canonical, ctes)
        if capture is not None:
            return capture
    return None


def _taken_key(scope: ScopeNode, source: Source, canonical: str) -> str | None:
    """The key of another source of the scope already named ``canonical``."""
    for other in scope.sources:
        if other is not source and other.key == canonical:
            return other.key
    return None


def _unaliased_twin(scope: ScopeNode, source: Source, canonical: str) -> str | None:
    """Another *unaliased* source resolving to the same canonical table.

    Two bare sources printing one physical name duplicate the FROM name the
    engine itself rejects (unusable SQL). An aliased occurrence is fine: the
    alias keeps the reference stable across the rename, so only the caller
    that is itself unaliased cares.
    """
    for other in scope.sources:
        if other is source or other.kind != "catalog" or other.catalog_table is None:
            continue
        if other.key == (other.requested_name or other.name) and other.name == canonical:
            return other.key
    return None


def _cte_declarants(parsed: ParsedQuery) -> tuple[tuple[str, str], ...]:
    """``(cte name, declaring scope path)`` for every CTE of the statement.

    Scope paths encode the declaration point (``root/cte:NAME`` declares a
    CTE of the scope ``root``), so visibility is a pure path relation: a CTE
    is visible exactly from its declaring scope and everything below it.
    """
    out: list[tuple[str, str]] = []
    for scope in parsed.iter_scopes():
        if scope.kind != "cte":
            continue
        head, marker, name = scope.path.rpartition("/cte:")
        if not marker or not name:  # pragma: no cover - parser path invariant
            # A cte scope always carries the '.../cte:NAME' path shape;
            # anything else is a semguard bug. Skipping the entry can only
            # make the rule MORE permissive about captures, and the engine's
            # verification loop re-checks the rewritten SQL end to end.
            continue
        out.append((name, head))
    return tuple(out)


def _visible_cte(
    ctes: tuple[tuple[str, str], ...], from_path: str, name: str
) -> str | None:
    """The declaring scope of the CTE ``name`` visible from ``from_path``."""
    for cte_name, declarant in ctes:
        if cte_name != name:
            continue
        if from_path == declarant or from_path.startswith(declarant + "/"):
            return declarant
    return None


def _captured_correlation(
    parsed: ParsedQuery,
    scope: ScopeNode,
    source: Source,
    requested: str,
    canonical: str,
    ctes: tuple[tuple[str, str], ...],
) -> tuple[str, str] | None:
    """A correlated name-qualification whose rename would rebind on the way out.

    Only references WRITTEN by name (``factures.x``) are rewritten, so only
    they can be captured. Each such reference resolves from its own scope
    back to ``scope``; after the rename it would re-resolve under the
    canonical name, and the first scope of that resolution chain (or any
    CTE visible from the reference's own scope) offering ``canonical``
    would silently take it over.
    """
    for other in parsed.iter_scopes():
        if other.path == scope.path:
            continue
        for use in other.columns:
            if use.source_key != source.key or use.resolved_scope_path != scope.path:
                continue
            if not use.written.startswith(requested + "."):
                continue  # alias-qualified: the rename never touches it
            capture = _capturing_level(parsed, scope, other, canonical, ctes)
            if capture is not None:
                return (
                    f"renaming {requested!r} to {canonical!r} would rebind the "
                    f"correlated reference {use.written!r} (scope {other.path!r}) "
                    f"to the local {canonical!r} of scope {capture!r}",
                    "alias the outer source and reference it by that alias "
                    "instead of its table name",
                )
    return None


def _capturing_level(
    parsed: ParsedQuery,
    renamed: ScopeNode,
    ref_scope: ScopeNode,
    canonical: str,
    ctes: tuple[tuple[str, str], ...],
) -> str | None:
    """First scope of the ``ref_scope -> renamed`` chain offering ``canonical``.

    Every CTE visible from ``ref_scope`` shadows as well: a visible CTE
    binds before a deeper table correlation does. The renamed scope itself
    sits at the end of the chain and was already validated (the taken-key
    check ran first), so the walk stops right before it.
    """
    visible = _visible_cte(ctes, ref_scope.path, canonical)
    if visible is not None:
        return visible
    level_path = ref_scope.path
    while level_path.startswith(renamed.path + "/") and level_path != renamed.path:
        for neighbour in parsed.scope(level_path).sources:
            if neighbour.key == canonical:
                return level_path
        level_path = level_path.rsplit("/", 1)[0]
    return None
