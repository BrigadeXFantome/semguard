"""Typed failure raised by the parser (converted to a REJECT by the engine).

The parser never returns partial results and never guesses: anything it
cannot resolve deterministically is a ``ParseFailure`` carrying the exact
``ViolationCode``, an actionable message, a hint for the agent's next turn,
and a scope location (e.g. ``"root/branch:2"``).

Why not ``@dataclass(frozen=True)`` on the exception itself: a frozen
dataclass forbids EVERY attribute write, including the exception machinery
state (``__traceback__``, ``__cause__``...) that Python-level re-raises
(pytest, contextlib) perform - found the hard way by the increment-5
rewriter tests. The frozen payload below keeps the fields immutable while
the exception stays a well-behaved exception.
"""

from dataclasses import dataclass

from semguard.contracts import ViolationCode


@dataclass(frozen=True)
class _FailurePayload:
    """Immutable value object behind ``ParseFailure``."""

    code: ViolationCode
    message: str
    hint: str
    location: str | None = None


class ParseFailure(Exception):
    """Deterministic reason why a query could not be analysed.

    ``code`` is always a "technical / resolution" code (PARSE_ERROR,
    MULTIPLE_STATEMENTS, UNSUPPORTED_STATEMENT, UNKNOWN_TABLE,
    UNKNOWN_COLUMN, AMBIGUOUS_COLUMN, DUPLICATE_CTE, DUPLICATE_ALIAS);
    business rules (tenant, sensitivity...) are increment 4's job.
    """

    def __init__(
        self,
        code: ViolationCode,
        message: str,
        hint: str,
        location: str | None = None,
    ) -> None:
        super().__init__(message)
        self._payload = _FailurePayload(code=code, message=message, hint=hint, location=location)

    @property
    def code(self) -> ViolationCode:
        return self._payload.code

    @property
    def message(self) -> str:
        return self._payload.message

    @property
    def hint(self) -> str:
        return self._payload.hint

    @property
    def location(self) -> str | None:
        return self._payload.location

    def __str__(self) -> str:
        where = f" at {self.location}" if self.location else ""
        return f"[{self.code.value}] {self.message}{where}. Hint: {self.hint}"

    def __repr__(self) -> str:
        payload = self._payload
        return (
            f"ParseFailure(code={payload.code!r}, message={payload.message!r}, "
            f"hint={payload.hint!r}, location={payload.location!r})"
        )

    def __eq__(self, other: object) -> bool:
        if isinstance(other, ParseFailure):
            return self._payload == other._payload
        return NotImplemented

    def __hash__(self) -> int:
        return hash(self._payload)
