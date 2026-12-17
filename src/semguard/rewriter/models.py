"""Rewriter outputs."""

from __future__ import annotations

from dataclasses import dataclass

from semguard.rules.models import RewriteIntent


@dataclass(frozen=True)
class AppliedChange:
    """One applied intent plus the exact SQL fragments the generator produced.

    ``before`` / ``after`` are printed by sqlglot from the very nodes the
    rewriter built or mutated - never re-synthesised from the intent's
    fields - so they match the output SQL byte for byte. ``before`` is None
    when the clause was added from nothing.
    """

    intent: RewriteIntent
    before: str | None
    after: str


@dataclass(frozen=True)
class RewriteResult:
    """The rewritten SQL, plus the changes applied in canonical order.

    ``sql`` is canonical (sqlglot generation): keyword casing, spacing and
    redundant parentheses may differ from the input text, never the
    semantics - injections are strictly restrictive AND conjuncts and the
    LIMIT policy only ever narrows the result set.
    """

    sql: str
    applied: tuple[AppliedChange, ...]
