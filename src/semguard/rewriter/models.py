"""Rewriter outputs."""

from __future__ import annotations

from dataclasses import dataclass

from semguard.rules.models import RewriteIntent


@dataclass(frozen=True)
class RewriteResult:
    """The rewritten SQL, plus the intents applied in canonical order.

    ``sql`` is canonical (sqlglot generation): keyword casing, spacing and
    redundant parentheses may differ from the input text, never the
    semantics - injections are strictly restrictive AND conjuncts and the
    LIMIT policy only ever narrows the result set.
    """

    sql: str
    applied: tuple[RewriteIntent, ...]
