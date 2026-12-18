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
from datetime import datetime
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
    OFFSET_UNVERIFIABLE = "OFFSET_UNVERIFIABLE"
    OFFSET_TOO_DEEP = "OFFSET_TOO_DEEP"
    # Data sensitivity
    PII_DENIED = "PII_DENIED"
    SENSITIVE_COLUMN_DENIED = "SENSITIVE_COLUMN_DENIED"
    SELECT_STAR_SENSITIVE = "SELECT_STAR_SENSITIVE"
    # Joins and functions
    FORBIDDEN_JOIN = "FORBIDDEN_JOIN"
    CARTESIAN_JOIN = "CARTESIAN_JOIN"
    FORBIDDEN_FUNCTION = "FORBIDDEN_FUNCTION"
    # Table synonyms (increment 11): two unaliased sources would collapse
    # onto one physical table name after canonicalisation.
    SYNONYM_COLLISION = "SYNONYM_COLLISION"
    # Approval flow (increment 8)
    APPROVAL_DENIED = "APPROVAL_DENIED"
    APPROVAL_EXPIRED = "APPROVAL_EXPIRED"
    APPROVAL_INVALID = "APPROVAL_INVALID"
    APPROVAL_STALE = "APPROVAL_STALE"
    # One-time-use approvals (increment 14): the token already resumed once
    APPROVAL_REPLAY = "APPROVAL_REPLAY"


class RewriteKind(StrEnum):
    ADD_TENANT_FILTER = "ADD_TENANT_FILTER"
    ADD_SOFT_DELETE_FILTER = "ADD_SOFT_DELETE_FILTER"
    ADD_LIMIT = "ADD_LIMIT"
    CAP_LIMIT = "CAP_LIMIT"
    RENAME_TABLE = "RENAME_TABLE"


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

    Increment 13 adds three DECLARATIVE ESCALATION TRIGGERS, all
    default-off, so a default ``GuardPolicy()`` behaves exactly like the
    V0.1 single-switch policy. Every trigger can only ESCALATE a verdict to
    APPROVAL_REQUIRED - never relax one - and each reason it raises is
    derived from typed facts through ``_approval_reasons``, recomputed
    byte-identically on the approval-resume path: a config change between
    mint and resume makes the approval stale (fail-closed), never silently
    effective.

    ``approval_roles``: host role labels whose EVERY query needs sign-off.
    Exact, case-sensitive string equality - ``role`` stays an audit label
    (it grants nothing by itself); the policy adds scrutiny to a label, it
    never assigns rights to one.

    ``approval_cost_over``: escalate when the estimated query cost is
    STRICTLY ABOVE this ceiling (0 is a valid ceiling: every query that
    reads anything escalates; ``SELECT 1`` costs 0). The estimate is the
    frozen additive model ``v1`` (see ``semguard.engine.triggers``):
    catalog source occurrences + join edges + set-operation containers +
    OFFSET pages + recursive CTEs at weight 10. It counts structural
    fan-out, never data volume, and is deliberately rewrite-invariant so
    mint-time and resume-time derivations agree byte for byte.

    ``approval_on_star_select``: escalate any query that contains a star
    select (unenumerated output columns) anywhere in the tree - root, CTE
    or subquery. A star that would already REJECT (sensitive columns behind
    it) still rejects: violations outrank approval. The write half of the
    statement-shape trigger family cannot exist on this read-only engine -
    DML is rejected fail-closed long before the policy layer runs; it
    lands with DML support (V0.3+).

    Increment 14 adds ``approval_one_time_use``: when armed, an approved
    action resumes EXACTLY ONCE. ``evaluate_approval`` then requires a
    host-owned ``registry`` (an ``ApprovalRegistry``) and atomically
    claims the token's fingerprint as the LAST step before releasing
    the SQL: a second presentation of the same approval is refused
    (APPROVAL_REPLAY), and arming the switch without supplying a
    registry refuses every resume fail-closed instead of silently
    passing. Refused resumes never consume the token - only the verdict
    that releases executable SQL does. Default off: a valid approval
    resumes as often as presented inside its TTL (the V0.2 behaviour,
    unchanged byte for byte).
    """

    approval_on_bypass_tenant: bool = True
    approval_roles: frozenset[str] = frozenset()
    approval_cost_over: int | None = Field(default=None, ge=0)
    approval_on_star_select: bool = False
    approval_one_time_use: bool = False

    @field_validator("approval_roles", mode="before")
    @classmethod
    def _approval_roles_exact(cls, value: object) -> object:
        """Role labels must be duplicate-free, non-empty, unpadded strings.

        Matching is EXACT and case-sensitive - 'Admin' and 'admin' are
        legitimately two distinct labels. But ``ActorContext.role`` is a
        ``NonEmptyStr``: the ACTOR side strips whitespace on entry, so a
        policy entry with padding (' admin') could never match anything -
        a silent config no-op. Padding on the policy side is therefore a
        load-time error (fail-closed), and a duplicate exact string is a
        config mistake the loader refuses. A bare string is refused too:
        security config is explicit, no single-role shorthand.
        """
        if isinstance(value, str) or not isinstance(value, Iterable):
            raise ValueError("approval_roles must be a list of role labels, not a bare value")
        items = list(value)
        seen: set[str] = set()
        for item in items:
            if not isinstance(item, str) or not item.strip():
                raise ValueError(
                    f"approval_roles entries must be non-empty strings, got {item!r}"
                )
            if item != item.strip():
                raise ValueError(
                    f"approval_roles entry {item!r} carries whitespace padding - "
                    "actor role labels are stripped by the contract, so a padded "
                    "policy entry would never match (silent no-op)"
                )
            if item in seen:
                raise ValueError(f"duplicate approval role {item!r}")
            seen.add(item)
        return frozenset(items)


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


def _is_naive(value: datetime) -> bool:
    """A datetime is naive (ambiguous) when it carries no usable offset."""
    return value.tzinfo is None or value.utcoffset() is None


class PendingAction(_Strict):
    """What a human is asked to approve, and why.

    ``sql`` is the exact, guard-verified statement that would execute once
    approved: any pending rewrite is already applied and re-verified, so the
    approver always reviews the final SQL. It is deliberately NOT
    ``Verdict.sql`` - an approval-pending verdict is never executable, and no
    consumer can mistake the pending SQL for an approved one.

    ``approval_token`` / ``expires_at`` (increment 8) are set when the
    ``evaluate`` call carried an ``ApprovalAuthority``: the token is an
    HMAC-SHA256 binding of (the pending SQL, the actor identity, the
    effective request id, the expiry epoch, the risk level, the dialect).
    Presenting it later - with the same key - is the only way an approved
    action may resume execution (``evaluate_approval``). Both fields are
    None together when no authority was supplied: the V0.1 host binds
    approvals itself.
    """

    sql: NonEmptyStr
    reasons: tuple[NonEmptyStr, ...] = Field(min_length=1)
    risk_level: RiskLevel
    approval_token: NonEmptyStr | None = None
    expires_at: datetime | None = None

    @model_validator(mode="after")
    def _token_and_expiry_together(self) -> Self:
        if (self.approval_token is None) != (self.expires_at is None):
            raise ValueError(
                "approval_token and expires_at must be set together (or both omitted)"
            )
        if self.expires_at is not None and _is_naive(self.expires_at):
            raise ValueError("expires_at must carry a timezone (naive datetimes are ambiguous)")
        return self


class ApprovalDecision(StrEnum):
    """What the human decided about a pending action."""

    APPROVED = "APPROVED"
    DENIED = "DENIED"


class ApproverContext(_Strict):
    """The human who decided on a pending action, and when.

    ``approver_id`` / ``role`` are audit labels supplied by the host's
    approval workflow (trusted infrastructure, not agent input). Whether an
    approver is ALLOWED to approve (segregation of duties, self-approval
    bans...) is host policy: semguard has no org chart and does not invent
    one - the identity is recorded verbatim in the audit trace.
    """

    approver_id: NonEmptyStr
    role: NonEmptyStr | None = None
    decided_at: datetime

    @model_validator(mode="after")
    def _decided_at_is_aware(self) -> Self:
        if _is_naive(self.decided_at):
            raise ValueError("decided_at must carry a timezone (naive datetimes are ambiguous)")
        return self


class ApprovalSubmission(_Strict):
    """The host's decision on a pending action, presented for resumption.

    Everything here comes from the approval workflow (trusted side):
    ``pending`` is the ``PendingAction`` exactly as the APPROVAL_REQUIRED
    verdict carried it (token included), and ``original_request_id`` is the
    ``trace.request_id`` of THAT verdict. ``evaluate_approval`` verifies the
    pending action's signed token against these - an agent cannot forge any
    of it without the key.
    """

    decision: ApprovalDecision
    approver: ApproverContext
    pending: PendingAction
    original_request_id: NonEmptyStr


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
    # Approval flow (increment 8): set on resume verdicts - who decided on
    # the pending action and which request minted it. None on every verdict
    # that never went through ``evaluate_approval``.
    approver: ApproverContext | None = None
    approved_request_id: NonEmptyStr | None = None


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
