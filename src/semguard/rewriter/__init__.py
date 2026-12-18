"""AST rewriter: applies the rule layer's intents to a private re-parse.

Contract (fail-closed, idempotent by construction):

- the input ``ParsedQuery`` is NEVER mutated: it is the audit evidence of
  what the actor sent. The rewriter re-parses ``parsed.sql`` - scope paths
  are deterministic, so the intents' locations resolve identically - and
  transforms only its private tree;
- every intent is validated against that re-parse before application
  (known class, resolvable scope path, matching catalog source, declared
  convention column, sane limit, matching synonym gap): anything else
  raises ``RewriteError`` and the engine (increment 6) folds it into a
  REJECT - a query whose safety intent cannot be applied must not run
  unrewritten;
- injections are strictly restrictive (top-level AND conjuncts, LIMIT
  narrowed to policy), so the rewritten query can only return fewer rows;
  the one non-filter rewrite, a synonym canonicalisation (increment 11),
  substitutes a name the catalog itself declares equal - and runs BEFORE
  the injections so the injected conjuncts are canonical from the start;
- before any intent is applied, a parenthesised wrapper's LIMIT/OFFSET
  are transplanted onto the unwrapped statement (increment 10): the
  output is generated from that node, and the clauses the rules verified
  must survive the canonicalisation - the transplant is window-exact;
- every applied intent comes back as an ``AppliedChange`` carrying the exact
  SQL fragments the generator produced (``before`` / ``after``) - the audit
  truth of what entered the query, never re-synthesised afterwards;
- output SQL is canonical (sqlglot generation): keyword casing, spacing
  and redundant parentheses may differ from the input text;
- with no intents the call is a no-op returning the input SQL verbatim
  (an ALLOW verdict executes the actor's SQL untouched).

Idempotence is proven by the engine's verification loop: re-parse the
output and re-run the rules - the report must come back with no
violations and no intents. Every rewriter test runs exactly that loop.
"""

from __future__ import annotations

from collections.abc import Sequence

from sqlglot import exp

from semguard.parser import ParsedQuery, parse_query
from semguard.parser.errors import ParseFailure
from semguard.rewriter._inject import inject_where
from semguard.rewriter._limits import apply_limit
from semguard.rewriter._rename import apply_rename
from semguard.rewriter.errors import RewriteError
from semguard.rewriter.models import AppliedChange, RewriteResult
from semguard.rules.models import (
    AddLimit,
    AddSoftDeleteFilter,
    AddTenantFilter,
    CapLimit,
    RenameTable,
    RewriteIntent,
)

__all__ = ["AppliedChange", "RewriteError", "RewriteResult", "rewrite"]

_KNOWN: tuple[type[RewriteIntent], ...] = (
    AddTenantFilter,
    AddSoftDeleteFilter,
    RenameTable,
    AddLimit,
    CapLimit,
)


def rewrite(parsed: ParsedQuery, intents: Sequence[RewriteIntent]) -> RewriteResult:
    """Apply ``intents`` to ``parsed`` and return the rewritten SQL.

    Raises ``RewriteError`` (fail-closed) if any intent cannot be applied
    safely; nothing is executed, the decision belongs to the engine.
    """
    if not intents:
        return RewriteResult(sql=parsed.sql, applied=())
    for intent in intents:
        # Default deny happens before any ordering work: a future intent
        # kind must teach the rewriter explicitly before the engine ever
        # routes it here.
        if not isinstance(intent, _KNOWN):
            raise RewriteError(
                f"unsupported rewrite intent {type(intent).__name__}",
                "this intent kind needs explicit rewriter support",
                None,
            )
    ordered = _canonical_order(intents)
    _check_limit_conflicts(ordered)

    try:
        private = parse_query(parsed.sql, parsed.dialect, parsed.catalog)
    except ParseFailure as exc:
        raise RewriteError(
            f"the rewriter could not re-parse the query: {exc.message}",
            "this is a semguard bug; please report it",
            exc.location,
        ) from exc
    _normalise_wrapper(private)

    applied: list[AppliedChange] = []
    for intent in ordered:
        if isinstance(intent, RenameTable):
            table_before, table_after = apply_rename(private, intent)
            applied.append(AppliedChange(intent, table_before, table_after))
        elif isinstance(intent, (AddTenantFilter, AddSoftDeleteFilter)):
            applied.append(AppliedChange(intent, None, inject_where(private, intent)))
        elif isinstance(intent, (AddLimit, CapLimit)):
            before, after = apply_limit(private.statement, intent, private.dialect)
            applied.append(AppliedChange(intent, before, after))
        else:  # pragma: no cover - rewrite() validated the classes already
            raise RewriteError(
                f"unsupported rewrite intent {type(intent).__name__}",
                "this intent kind needs explicit rewriter support",
                None,
            )

    return RewriteResult(
        sql=private.statement.sql(dialect=private.dialect),
        applied=tuple(applied),
    )


def _normalise_wrapper(private: ParsedQuery) -> None:
    """Hand the wrapper-carried LIMIT/OFFSET to the node that is generated.

    The rewriter generates SQL from the unwrapped statement (redundant
    parentheses are canonicalised away), but a parenthesised wrapper can
    carry the outermost clauses itself - ``(SELECT ...) LIMIT 3 OFFSET 7``
    attaches them to the Subquery, not to the inner SELECT. Without this
    normalisation any rewrite would silently drop those clauses from the
    output: the verification loop would catch the loss, but only as an
    INTERNAL_ERROR-shaped refusal of a legitimate query.

    The transplant is exact: on a single SELECT, LIMIT and OFFSET commute
    (OFFSET skips first, LIMIT bounds the count), so the generated window
    equals the input's. It moves the FIRST clause seen on the wrapper chain
    - the exact value the parser adopted as the root bound, i.e. the one
    the rules verified. A root clause of its own always wins (the wrapper's
    is discarded, mirroring the parser's adoption); deeper wrapper LIMITs
    stay invisible, the increment-3 first-wins freeze. Multiple wrapper
    OFFSETs are refused outright: the parser rejects that shape upstream
    (additive depth), so reaching one here is a forged call, fail-closed.
    """
    envelope = private.envelope
    root = private.statement
    if envelope is None or envelope is root:
        return
    limit: exp.Limit | None = None
    offset: exp.Offset | None = None
    node: exp.Expression = envelope
    while isinstance(node, (exp.Paren, exp.Subquery)):
        if isinstance(node, exp.Subquery):
            candidate_limit = node.args.get("limit")
            candidate_offset = node.args.get("offset")
            if isinstance(candidate_limit, exp.Limit) and limit is None:
                limit = candidate_limit
            if isinstance(candidate_offset, exp.Offset):
                if offset is not None:
                    raise RewriteError(
                        "the parenthesised wrapper carries more than one OFFSET, "
                        "a shape the parser refuses",
                        "this is a semguard bug; please report it",
                        "root",
                    )
                offset = candidate_offset
        inner = node.this
        if not isinstance(inner, exp.Expression):  # pragma: no cover - parser invariant
            raise RewriteError(
                "the wrapper chain ends on a non-expression",
                "this is a semguard bug; please report it",
                "root",
            )
        node = inner
    if limit is not None and root.args.get("limit") is None:
        root.set("limit", limit)
    if offset is not None and root.args.get("offset") is None:
        root.set("offset", offset)


def _canonical_order(intents: Sequence[RewriteIntent]) -> list[RewriteIntent]:
    """Deduplicate, then sort so the output is reproducible regardless of
    the caller's ordering.

    Table renames come first: an injected conjunct must qualify with the
    canonical name from the moment it exists, because the rename walks
    the parsed facts - a conjunct injected before the rename would keep
    the synonym qualifier and produce SQL that no longer parses. WHERE
    conjuncts follow, grouped by scope, then source, with the tenant
    filter before the soft-delete filter of the same source (isolation
    weight reads first). LIMIT intents come last: they attach to the
    outermost node, not to a scope.
    """
    unique: list[RewriteIntent] = []
    seen: set[RewriteIntent] = set()
    for intent in intents:
        if intent not in seen:
            seen.add(intent)
            unique.append(intent)

    def sort_key(intent: RewriteIntent) -> tuple[str, str, int, str, str]:
        if isinstance(intent, (AddLimit, CapLimit)):
            return ("1", "", 0, "", intent.rule_id)
        if isinstance(intent, RenameTable):
            return ("0", intent.scope_path, -1, intent.source_key, intent.rule_id)
        if isinstance(intent, AddTenantFilter):
            return ("0", intent.scope_path, 0, intent.source_key, intent.column)
        if isinstance(intent, AddSoftDeleteFilter):
            return ("0", intent.scope_path, 1, intent.source_key, intent.column)
        raise RewriteError(
            f"unsupported rewrite intent {type(intent).__name__}",
            "this intent kind needs explicit rewriter support",
            None,
        )  # pragma: no cover - rewrite() validated the classes already

    return sorted(unique, key=sort_key)


def _check_limit_conflicts(ordered: Sequence[RewriteIntent]) -> None:
    """Defensive: the limit rule emits at most one intent per query."""
    adds = [i for i in ordered if isinstance(i, AddLimit)]
    caps = [i for i in ordered if isinstance(i, CapLimit)]
    if adds and caps:
        raise RewriteError(
            "conflicting limit intents: both add a default and cap the outermost LIMIT",
            "send at most one limit intent",
            "root",
        )
    if len(adds) > 1:
        raise RewriteError(
            f"multiple add-default limit intents: {sorted({a.value for a in adds})}",
            "send at most one limit intent",
            "root",
        )
    if len(caps) > 1:
        raise RewriteError(
            f"multiple cap limit intents: {sorted({c.value for c in caps})}",
            "send at most one limit intent",
            "root",
        )
