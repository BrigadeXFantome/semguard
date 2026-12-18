"""Rule outputs: findings for the engine, never verdicts.

A rule emits a ``RuleViolation`` (the engine will fold it into a
REJECT), a ``RewriteIntent`` (a deterministic, safely-located fix the
rewriter may apply, turning the verdict into REWRITE) or a
``ClarifyFinding`` (a catalog-verified question the engine folds into a
CLARIFY verdict). Intents and findings authorize nothing by themselves:
the engine decides, the rewriter executes.
"""

from dataclasses import dataclass, field

from semguard.contracts import RiskLevel, RuleViolation, ViolationCode


@dataclass(frozen=True)
class RewriteIntent:
    """A safe fix the rewriter may apply to a scope of the parsed tree."""

    rule_id: str
    description: str
    risk: RiskLevel


@dataclass(frozen=True)
class AddTenantFilter(RewriteIntent):
    scope_path: str
    source_key: str
    column: str
    value: str  # str(actor.tenant_id); appended as a WHERE conjunct


@dataclass(frozen=True)
class AddSoftDeleteFilter(RewriteIntent):
    scope_path: str
    source_key: str
    column: str  # appended as `IS NULL` WHERE conjunct


@dataclass(frozen=True)
class AddLimit(RewriteIntent):
    value: int


@dataclass(frozen=True)
class CapLimit(RewriteIntent):
    value: int


@dataclass(frozen=True)
class RenameTable(RewriteIntent):
    """Substitute a declared synonym with the canonical table name.

    Emitted by R-SYN-001 for every catalog source the actor addressed
    through a synonym. ``requested`` is the written (synonym) name and
    ``canonical`` the declared table name; the rewriter rewrites the FROM
    reference and every name-qualification of that source, alias untouched.
    Deterministic by construction: the catalog validates that a synonym
    maps to exactly one table, so the rename is a mapping, never a question.
    """

    scope_path: str
    source_key: str
    requested: str  # the synonym as written in the SQL text
    canonical: str  # the declared table name the catalog resolves it to


@dataclass(frozen=True)
class ClarifyOption:
    """One verified answer to a clarification question.

    ``key`` is unique within its finding and stable across submissions, so
    a future "answer" API (increment 8) can reference options by key.
    """

    key: str
    label: str
    description: str


@dataclass(frozen=True)
class ClarifyFinding:
    """A question the actor must answer before the query can proceed.

    Every option is catalog-verified by the emitting rule: it names a real
    source, a real output position or a really declared join. The engine
    folds findings into the single CLARIFY verdict; violations and
    approval reasons still outrank it (fail-closed first).
    """

    rule_id: str
    question: str
    options: tuple[ClarifyOption, ...]  # >= 2, unique keys (contract-validated)
    risk: RiskLevel


@dataclass
class Outcome:
    """Mutable accumulator a rule module fills; merged into a RuleReport."""

    violations: list[RuleViolation] = field(default_factory=list)
    intents: list[RewriteIntent] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    clarifications: list[ClarifyFinding] = field(default_factory=list)


@dataclass(frozen=True)
class RuleReport:
    """Deterministic result of the whole rule layer."""

    violations: tuple[RuleViolation, ...]
    intents: tuple[RewriteIntent, ...]
    notes: tuple[str, ...]
    clarifications: tuple[ClarifyFinding, ...] = ()

    @property
    def rejected(self) -> bool:
        return bool(self.violations)


def violation(
    code: ViolationCode,
    rule_id: str,
    message: str,
    hint: str,
    location: str | None = None,
    risk: RiskLevel = RiskLevel.HIGH,
) -> RuleViolation:
    """Build a ``RuleViolation`` with non-empty, actionable text."""
    return RuleViolation(
        code=code,
        rule_id=rule_id,
        message=message,
        hint=hint,
        location=location,
        risk=risk,
    )
