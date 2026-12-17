"""Typed contracts shared by every semguard component.

Design rules:
- All models are frozen and reject unknown fields (``extra="forbid"``).
- ``VerdictStatus`` already contains the five statuses of the full vision
  (CLARIFY / APPROVAL_REQUIRED are produced only from V0.2 / V0.3), so later
  versions never break the V0.1 contract.
- The one invariant a consumer can rely on: ``Verdict.sql`` is set **if and only
  if** the status is ALLOW or REWRITE. Executing ``verdict.sql`` can therefore
  never run something the guard did not approve. The SQL an APPROVAL_REQUIRED
  verdict is waiting on lives in ``pending_action.sql`` instead - a separate
  field no executor should touch before a human signs off.
"""

from collections.abc import Iterable
from enum import StrEnum
from typing import Annotated, Literal, Self

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    field_validator,
    model_validator,
)

NonEmptyStr = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1)]

# Dialect is a closed set on purpose: an unknown dialect is a validation error
# (fail-closed), never a silent fallback to generic SQL.
Dialect = Literal["postgres", "duckdb", "snowflake"]

MAX_SQL_LENGTH = 100_000


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


# --------------------------------------------------------------------------- #
# Vocabulary
# --------------------------------------------------------------------------- #
class VerdictStatus(StrEnum):
    ALLOW = "ALLOW"
    REWRITE = "REWRITE"
    CLARIFY = "CLARIFY"  # V0.2
    APPROVAL_REQUIRED = "APPROVAL_REQUIRED"  # V0.3
    REJECT = "REJECT"


class Sensitivity(StrEnum):
    """Data classification of a column, from least to most sensitive."""

    PUBLIC = "public"
    INTERNAL = "internal"
    PII = "pii"
    RESTRICTED = "restricted"  # margins, purchase costs, secrets, technical tokens


class RiskLevel(StrEnum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


_RISK_ORDER = (RiskLevel.LOW, RiskLevel.MEDIUM, RiskLevel.HIGH, RiskLevel.CRITICAL)


def max_risk(levels: Iterable[RiskLevel], default: RiskLevel = RiskLevel.LOW) -> RiskLevel:
    """Highest risk of ``levels`` (``default`` when empty)."""
    return max(levels, key=_RISK_ORDER.index, default=default)


class ViolationCode(StrEnum):
    """Distinct, typed reasons for a REJECT.

    Technical failures (PARSE_ERROR, INTERNAL_ERROR) are kept apart from business
    rule violations so observability and agent-facing messages can tell them apart.
    """

    # Technical / fail-closed
    PARSE_ERROR = "PARSE_ERROR"
    UNSUPPORTED_STATEMENT = "UNSUPPORTED_STATEMENT"
    MULTIPLE_STATEMENTS = "MULTIPLE_STATEMENTS"
    INTERNAL_ERROR = "INTERNAL_ERROR"
    # Catalog
    UNKNOWN_TABLE = "UNKNOWN_TABLE"
    UNKNOWN_COLUMN = "UNKNOWN_COLUMN"
    # Scope resolution (parser, V0.1)
    AMBIGUOUS_COLUMN = "AMBIGUOUS_COLUMN"
    DUPLICATE_CTE = "DUPLICATE_CTE"
    DUPLICATE_ALIAS = "DUPLICATE_ALIAS"
    # Tenant isolation
    TENANT_MISMATCH = "TENANT_MISMATCH"
    TENANT_UNVERIFIABLE = "TENANT_UNVERIFIABLE"
    # Soft delete and resource guards
    SOFT_DELETE_TAMPER = "SOFT_DELETE_TAMPER"
    LIMIT_UNVERIFIABLE = "LIMIT_UNVERIFIABLE"
    # Data sensitivity
    PII_DENIED = "PII_DENIED"
    SENSITIVE_COLUMN_DENIED = "SENSITIVE_COLUMN_DENIED"
    SELECT_STAR_SENSITIVE = "SELECT_STAR_SENSITIVE"
    # Joins and functions
    FORBIDDEN_JOIN = "FORBIDDEN_JOIN"
    CARTESIAN_JOIN = "CARTESIAN_JOIN"
    FORBIDDEN_FUNCTION = "FORBIDDEN_FUNCTION"


class RewriteKind(StrEnum):
    ADD_TENANT_FILTER = "ADD_TENANT_FILTER"
    ADD_SOFT_DELETE_FILTER = "ADD_SOFT_DELETE_FILTER"
    ADD_LIMIT = "ADD_LIMIT"
    CAP_LIMIT = "CAP_LIMIT"


# --------------------------------------------------------------------------- #
# Inputs
# --------------------------------------------------------------------------- #
class ActorContext(_Strict):
    """Who is asking, and what they are cleared to see.

    ``role`` is an audit label only: it grants nothing by itself. Privileges are
    the explicit flags below, set by the host application. This keeps the
    permission model auditable (no hidden role -> rights mapping inside semguard).

    ``bypass_tenant`` lets the actor read tenant-scoped tables without a tenant
    filter (e.g. internal support tooling). It is never implied; every use is
    flagged HIGH risk in the audit trace.
    """

    actor_id: NonEmptyStr | None = None
    tenant_id: str | int
    role: NonEmptyStr
    pii_allowed: bool = False
    restricted_allowed: bool = False
    bypass_tenant: bool = False

    @field_validator("tenant_id", mode="before")
    @classmethod
    def _tenant_id_is_usable(cls, value: object) -> object:
        # bool is a subclass of int: True would silently become tenant 1.
        if isinstance(value, bool):
            raise ValueError("tenant_id must be a string or an integer, not a boolean")
        if isinstance(value, str) and not value.strip():
            raise ValueError("tenant_id must not be empty")
        return value

    def may_read(self, sensitivity: Sensitivity) -> bool:
        """Whether this actor is cleared for a column of the given sensitivity."""
        if sensitivity is Sensitivity.PII:
            return self.pii_allowed
        if sensitivity is Sensitivity.RESTRICTED:
            return self.restricted_allowed
        return True  # PUBLIC and INTERNAL


class ProposedQuery(_Strict):
    """What the agent wants to run, plus who is asking."""

    sql: Annotated[str, Field(min_length=1, max_length=MAX_SQL_LENGTH)]
    actor: ActorContext
    dialect: Dialect = "postgres"
    request_id: NonEmptyStr | None = None

    @field_validator("sql")
    @classmethod
    def _sql_not_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("sql must not be blank")
        return value


class GuardPolicy(_Strict):
    """Engine-level switches. Defaults are fail-safe: flipping any of them
    must be a deliberate host-application decision, documented and audited.

    ``approval_on_bypass_tenant``: when the actor runs with ``bypass_tenant``
    and the query actually reads tenant-scoped tables, the engine returns
    APPROVAL_REQUIRED (a human signs off the un-isolated read) instead of
    letting it execute. Flip to False only for trusted internal tooling: the
    audit trace still flags every bypass HIGH either way.
    """

    approval_on_bypass_tenant: bool = True


# --------------------------------------------------------------------------- #
# Outputs
# --------------------------------------------------------------------------- #
class RuleViolation(_Strict):
    """An actionable reason for a REJECT: what failed and how to fix it."""

    code: ViolationCode
    rule_id: NonEmptyStr
    message: NonEmptyStr
    hint: NonEmptyStr  # what the agent should do differently on the next turn
    location: NonEmptyStr | None = None  # e.g. "scope=cte:recent, table=orders"
    risk: RiskLevel = RiskLevel.HIGH


class RewriteChange(_Strict):
    """One deterministic AST modification applied by the rewriter."""

    kind: RewriteKind
    rule_id: NonEmptyStr
    description: NonEmptyStr
    scope: NonEmptyStr  # e.g. "root", "cte:recent_orders"
    before: str | None = None  # SQL fragment before (None if added from nothing)
    after: NonEmptyStr  # SQL fragment after


class ClarificationOption(_Strict):
    key: NonEmptyStr
    label: NonEmptyStr
    description: NonEmptyStr | None = None


class Clarification(_Strict):
    """Structured question the agent submits to the user (produced from V0.2)."""

    question: NonEmptyStr
    options: tuple[ClarificationOption, ...] = Field(min_length=2)

    @model_validator(mode="after")
    def _unique_keys(self) -> Self:
        keys = [o.key for o in self.options]
        if len(set(keys)) != len(keys):
            raise ValueError("clarification option keys must be unique")
        return self


class PendingAction(_Strict):
    """What a human is asked to approve, and why.

    ``sql`` is the exact, guard-verified statement that would execute once
    approved: any pending rewrite is already applied and re-verified, so the
    approver always reviews the final SQL. It is deliberately NOT
    ``Verdict.sql`` - an approval-pending verdict is never executable, and no
    consumer can mistake the pending SQL for an approved one.
    """

    sql: NonEmptyStr
    reasons: tuple[NonEmptyStr, ...] = Field(min_length=1)
    risk_level: RiskLevel


class AuditTrace(_Strict):
    """Structured trace attached to every verdict, including REJECT."""

    request_id: NonEmptyStr
    dialect: Dialect
    original_sql: str
    final_sql: str | None = None
    risk_level: RiskLevel
    rules_triggered: tuple[str, ...] = ()
    latency_ms: float = Field(ge=0)
    catalog_revision: str | None = None
    notes: tuple[str, ...] = ()  # free-form rule notes (e.g. a bypass disclosure)


class Verdict(_Strict):
    """Exclusive decision of the guard. See module docstring for the key invariants."""

    status: VerdictStatus
    sql: str | None = None
    violations: tuple[RuleViolation, ...] = ()
    changes: tuple[RewriteChange, ...] = ()
    clarification: Clarification | None = None
    pending_action: PendingAction | None = None
    trace: AuditTrace

    @property
    def executable(self) -> bool:
        return self.status in (VerdictStatus.ALLOW, VerdictStatus.REWRITE)

    @model_validator(mode="after")
    def _check_invariants(self) -> Self:
        status = self.status

        if self.executable != (self.sql is not None):
            raise ValueError("sql must be set if and only if status is ALLOW or REWRITE")

        if status is VerdictStatus.ALLOW:
            if self.violations or self.changes or self.clarification or self.pending_action:
                raise ValueError(
                    "ALLOW carries no violations, changes, clarification or pending action"
                )
        elif status is VerdictStatus.REWRITE:
            if not self.changes:
                raise ValueError("REWRITE requires at least one change")
            if self.violations or self.clarification or self.pending_action:
                raise ValueError("REWRITE carries no violations, clarification or pending action")
        elif status is VerdictStatus.REJECT:
            if not self.violations:
                raise ValueError("REJECT requires at least one violation")
            if self.changes or self.clarification or self.pending_action:
                raise ValueError("REJECT carries no changes, clarification or pending action")
        elif status is VerdictStatus.CLARIFY:
            if self.clarification is None:
                raise ValueError("CLARIFY requires a clarification")
            if self.violations or self.changes or self.pending_action:
                raise ValueError("CLARIFY carries no violations, changes or pending action")
        elif status is VerdictStatus.APPROVAL_REQUIRED:
            if self.pending_action is None:
                raise ValueError("APPROVAL_REQUIRED requires a pending action")
            if self.violations or self.clarification:
                raise ValueError("APPROVAL_REQUIRED carries no violations or clarification")
            # changes are allowed and expected: they document the rewrites the
            # guard already applied to the pending SQL, so the approver
            # reviews the final SQL plus every guard modification.
        return self
