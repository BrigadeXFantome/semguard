"""Rewriter failures: actionable, and never silently swallowed (fail-closed).

The engine (increment 6) folds a ``RewriteError`` into a REJECT: a query
whose safety intent cannot be applied must not run unrewritten.
"""

from __future__ import annotations


class RewriteError(Exception):
    """A rewrite intent could not be applied safely to the query.

    ``message`` says why it failed, ``hint`` what to do next, and
    ``location`` the scope path (when known) - mirroring ``ParseFailure``
    so the engine can build one actionable audit entry per failure.
    """

    def __init__(self, message: str, hint: str, location: str | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.hint = hint
        self.location = location
