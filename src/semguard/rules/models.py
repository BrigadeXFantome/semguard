"""Rule outputs: findings for the engine, never verdicts.

A rule emits either a ``RuleViolation`` (the engine will fold it into a
REJECT) or a ``RewriteIntent`` (a deterministic, safely-located fix the
rewriter may apply, turning the verdict into REWRITE). Intents authorize
nothing by themselves: the engine decides, the rewriter executes.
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


@dataclass
class Outcome:
    """Mutable accumulator a rule module fills; merged into a RuleReport."""

    violations: list[RuleViolation] = field(default_factory=list)
    intents: list[RewriteIntent] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class RuleReport:
    """Deterministic result of the whole rule layer."""

    violations: tuple[RuleViolation, ...]
    intents: tuple[RewriteIntent, ...]
    notes: tuple[str, ...]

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
