"""Typed failure raised by the parser (converted to a REJECT by the engine).

The parser never returns partial results and never guesses: anything it
cannot resolve deterministically is a ``ParseFailure`` carrying the exact
``ViolationCode``, an actionable message, a hint for the agent's next turn,
and a scope location (e.g. ``"root/branch:2"``).
"""

from dataclasses import dataclass

from semguard.contracts import ViolationCode


@dataclass(frozen=True)
class ParseFailure(Exception):
    """Deterministic reason why a query could not be analysed.

    ``code`` is always a "technical / resolution" code (PARSE_ERROR,
    MULTIPLE_STATEMENTS, UNSUPPORTED_STATEMENT, UNKNOWN_TABLE,
    UNKNOWN_COLUMN, AMBIGUOUS_COLUMN, DUPLICATE_CTE, DUPLICATE_ALIAS);
    business rules (tenant, sensitivity...) are increment 4's job.
    """

    code: ViolationCode
    message: str
    hint: str
    location: str | None = None

    def __str__(self) -> str:
        where = f" at {self.location}" if self.location else ""
        return f"[{self.code.value}] {self.message}{where}. Hint: {self.hint}"
