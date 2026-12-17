"""Decision engine: parser + rules + rewriter, folded into one ``Verdict``.

Contract (fail-closed end to end):

- every failure mode becomes a typed, actionable REJECT - the guard never
  propagates an exception to the host and never lets a query through that
  it could not fully analyse or fully rewrite:
  - ``ParseFailure``    -> REJECT with the parser's own violation code;
  - rule violations     -> REJECT with the rules' violations verbatim;
  - ``RewriteError``    -> REJECT ``INTERNAL_ERROR`` (the safety intent of
    this very query could not be applied - running it unrewritten is the
    one thing the guard must never do);
  - verification failure (the guard's OWN rewritten output re-fails the
    rules) -> REJECT ``INTERNAL_ERROR`` at CRITICAL risk: that is a guard
    bug, and it must be the loudest verdict the engine can emit;
  - any unexpected exception -> REJECT ``INTERNAL_ERROR`` (same).
- the verification loop is productionised here: any rewritten SQL is
  re-parsed and re-checked, and the second report must be empty. The
  APPROVAL path is no exception - ``pending_action.sql`` is always the
  verified final SQL, so a human only ever approves guard-verified SQL;
- APPROVAL_REQUIRED is derived from TYPED facts (``actor.bypass_tenant``
  plus the tenant-scoped tables the query actually reads), never by
  pattern-matching rule notes;
- risk aggregation is deterministic: REJECT keeps the violations' highest
  risk; parse failures are uniformly HIGH (unanalysable = unknown content);
  REWRITE/APPROVAL take the highest risk of the applied intents; an active
  bypass always flags the trace HIGH, even when policy lets it execute.
"""

from __future__ import annotations

import re
import time
from uuid import uuid4

from semguard.catalog import SemanticCatalog
from semguard.contracts import (
    ActorContext,
    AuditTrace,
    GuardPolicy,
    PendingAction,
    ProposedQuery,
    RewriteChange,
    RewriteKind,
    RiskLevel,
    RuleViolation,
    Verdict,
    VerdictStatus,
    ViolationCode,
    max_risk,
)
from semguard.engine.fold import DecisionSignals, fold_decision
from semguard.parser import parse_query
from semguard.parser.errors import ParseFailure
from semguard.rewriter import RewriteError, rewrite
from semguard.rewriter.models import AppliedChange
from semguard.rules import evaluate_rules
from semguard.rules._common import catalog_sources
from semguard.rules.models import (
    AddLimit,
    AddSoftDeleteFilter,
    AddTenantFilter,
    CapLimit,
    RewriteIntent,
)

__all__ = ["evaluate"]

_ENGINE_RULE = "semguard-engine"
_PARSER_RULE = "semguard-parser"

_KINDS: dict[type[RewriteIntent], RewriteKind] = {
    AddTenantFilter: RewriteKind.ADD_TENANT_FILTER,
    AddSoftDeleteFilter: RewriteKind.ADD_SOFT_DELETE_FILTER,
    AddLimit: RewriteKind.ADD_LIMIT,
    CapLimit: RewriteKind.CAP_LIMIT,
}

# Rule notes follow the "<RULE_ID>: text" convention (see the rule layer's
# models); a note that matches it is attributed in rules_triggered. A note
# outside the convention still rides in the trace, just unattributed - that
# is a metadata nicety, never a decision input.
_NOTE_RULE = re.compile(r"^(R-[A-Z]+-\d+):")


def evaluate(
    proposal: ProposedQuery,
    catalog: SemanticCatalog,
    policy: GuardPolicy | None = None,
) -> Verdict:
    """Analyse ``proposal`` and return the guard's exclusive verdict.

    Never raises: every failure, expected or not, is folded into a typed
    REJECT carrying an actionable message and hint.
    """
    started = time.perf_counter()
    try:
        return _decide(proposal, catalog, policy or GuardPolicy(), started)
    except Exception as exc:  # noqa: BLE001 - the guard must never leak a crash
        return _build(
            proposal=proposal,
            catalog=catalog,
            request_id=proposal.request_id or uuid4().hex,
            started=started,
            status=VerdictStatus.REJECT,
            violations=(
                _internal_violation(
                    f"unexpected {type(exc).__name__}: {exc}",
                    "this is a semguard bug; the query is blocked; please report it",
                    RiskLevel.CRITICAL,
                ),
            ),
            risk=RiskLevel.CRITICAL,
        )


def _decide(
    proposal: ProposedQuery,
    catalog: SemanticCatalog,
    policy: GuardPolicy,
    started: float,
) -> Verdict:
    request_id = proposal.request_id or uuid4().hex
    actor = proposal.actor

    try:
        parsed = parse_query(proposal.sql, proposal.dialect, catalog)
    except ParseFailure as exc:
        return _build(
            proposal=proposal,
            catalog=catalog,
            request_id=request_id,
            started=started,
            status=VerdictStatus.REJECT,
            violations=(
                RuleViolation(
                    code=exc.code,
                    rule_id=_PARSER_RULE,
                    message=exc.message,
                    hint=exc.hint,
                    location=exc.location,
                    risk=RiskLevel.HIGH,
                ),
            ),
            risk=RiskLevel.HIGH,
        )

    report = evaluate_rules(parsed, actor)
    if report.violations:
        return _build(
            proposal=proposal,
            catalog=catalog,
            request_id=request_id,
            started=started,
            status=VerdictStatus.REJECT,
            violations=report.violations,
            notes=report.notes,
            rules_triggered={v.rule_id for v in report.violations},
            risk=max_risk(v.risk for v in report.violations),
        )

    # Approval signal: typed facts only - the actor flag plus the
    # tenant-scoped tables the query actually reads.
    bypass_tables = sorted(
        {
            source.name
            for _scope, source, table in catalog_sources(parsed)
            if table.scope == "tenant" and source.name is not None
        }
    )
    bypass_active = bool(actor.bypass_tenant and bypass_tables)
    approval_reasons: tuple[str, ...] = ()
    if policy.approval_on_bypass_tenant and bypass_active:
        approval_reasons = (
            "bypass_tenant is active: tenant isolation was NOT verified for: "
            + ", ".join(bypass_tables),
        )

    applied: tuple[AppliedChange, ...] = ()
    final_sql = proposal.sql
    if report.intents:
        try:
            rewritten = rewrite(parsed, report.intents)
        except RewriteError as exc:
            return _build(
                proposal=proposal,
                catalog=catalog,
                request_id=request_id,
                started=started,
                status=VerdictStatus.REJECT,
                violations=(
                    _internal_violation(
                        f"the safety rewrite could not be applied: {exc.message}",
                        exc.hint,
                        RiskLevel.HIGH,
                        exc.location,
                    ),
                ),
                notes=report.notes,
                risk=RiskLevel.HIGH,
            )
        verified = _verify(rewritten.sql, proposal, actor, catalog)
        if verified is not None:
            return _build(
                proposal=proposal,
                catalog=catalog,
                request_id=request_id,
                started=started,
                status=VerdictStatus.REJECT,
                violations=(
                    _internal_violation(
                        "the rewritten query failed the guard's own verification: "
                        + "; ".join(verified),
                        "this is a semguard bug; the query is blocked; please report it",
                        RiskLevel.CRITICAL,
                    ),
                ),
                notes=report.notes,
                risk=RiskLevel.CRITICAL,
            )
        applied = rewritten.applied
        final_sql = rewritten.sql

    changes = tuple(_to_change(change) for change in applied)
    status = fold_decision(
        DecisionSignals(
            violations=(),
            approval_reasons=approval_reasons,
            clarification=None,
            changes=changes,
        )
    )

    intent_risks = [change.intent.risk for change in applied]
    if bypass_active:
        intent_risks.append(RiskLevel.HIGH)

    if status is VerdictStatus.APPROVAL_REQUIRED:
        return _build(
            proposal=proposal,
            catalog=catalog,
            request_id=request_id,
            started=started,
            status=VerdictStatus.APPROVAL_REQUIRED,
            pending_action=PendingAction(
                sql=final_sql,
                reasons=approval_reasons,
                risk_level=RiskLevel.HIGH,
            ),
            changes=changes,
            notes=report.notes,
            rules_triggered=_rules_triggered(report.violations, applied, report.notes),
            risk=RiskLevel.HIGH,
        )
    if status is VerdictStatus.REWRITE:
        return _build(
            proposal=proposal,
            catalog=catalog,
            request_id=request_id,
            started=started,
            status=VerdictStatus.REWRITE,
            sql=final_sql,
            changes=changes,
            notes=report.notes,
            rules_triggered=_rules_triggered(report.violations, applied, report.notes),
            risk=max_risk(intent_risks),
        )
    return _build(
        proposal=proposal,
        catalog=catalog,
        request_id=request_id,
        started=started,
        status=VerdictStatus.ALLOW,
        sql=final_sql,
        notes=report.notes,
        rules_triggered=_rules_triggered(report.violations, applied, report.notes),
        risk=max_risk(intent_risks),
    )


def _verify(
    sql: str, proposal: ProposedQuery, actor: ActorContext, catalog: SemanticCatalog
) -> list[str] | None:
    """Re-run the guard's own gates on its rewritten output.

    Returns None when the output is clean (no violations, no intents left,
    nothing more to rewrite), or the reasons why it is not - the caller
    folds them into an INTERNAL_ERROR REJECT. One rewrite pass, no loop:
    a query that would need a second pass is a bug, and it is blocked.
    """
    try:
        reparsed = parse_query(sql, proposal.dialect, catalog)
    except ParseFailure as exc:
        return [f"the rewriter produced SQL the parser refuses: {exc.message}"]
    second = evaluate_rules(reparsed, actor)
    if second.violations or second.intents:
        reasons = [v.message for v in second.violations]
        reasons += [f"still needs a rewrite: {i.description}" for i in second.intents]
        return reasons
    return None


def _to_change(change: AppliedChange) -> RewriteChange:
    """Project a rewriter ``AppliedChange`` onto the public contract."""
    intent = change.intent
    if isinstance(intent, (AddTenantFilter, AddSoftDeleteFilter)):
        scope = intent.scope_path
    else:
        scope = "root"
    return RewriteChange(
        kind=_KINDS[type(intent)],
        rule_id=intent.rule_id,
        description=intent.description,
        scope=scope,
        before=change.before,
        after=change.after,
    )


def _rules_triggered(
    violations: tuple[RuleViolation, ...],
    applied: tuple[AppliedChange, ...],
    notes: tuple[str, ...],
) -> set[str]:
    """Rule ids seen anywhere in the decision: violations, applied intents,
    and notes following the "<RULE_ID>: " convention."""
    found = {v.rule_id for v in violations}
    found |= {change.intent.rule_id for change in applied}
    for note in notes:
        match = _NOTE_RULE.match(note)
        if match:
            found.add(match.group(1))
    return found


def _internal_violation(
    message: str, hint: str, risk: RiskLevel, location: str | None = None
) -> RuleViolation:
    return RuleViolation(
        code=ViolationCode.INTERNAL_ERROR,
        rule_id=_ENGINE_RULE,
        message=message,
        hint=hint,
        location=location,
        risk=risk,
    )


def _build(
    *,
    proposal: ProposedQuery,
    catalog: SemanticCatalog,
    request_id: str,
    started: float,
    status: VerdictStatus,
    risk: RiskLevel,
    violations: tuple[RuleViolation, ...] = (),
    changes: tuple[RewriteChange, ...] = (),
    sql: str | None = None,
    pending_action: PendingAction | None = None,
    notes: tuple[str, ...] = (),
    rules_triggered: set[str] | None = None,
) -> Verdict:
    """Assemble the verdict and its audit trace (latency measured here)."""
    final_sql: str | None = None
    if status in (VerdictStatus.ALLOW, VerdictStatus.REWRITE):
        final_sql = sql
    elif pending_action is not None:
        final_sql = pending_action.sql
    return Verdict(
        status=status,
        sql=sql,
        violations=violations,
        changes=changes,
        pending_action=pending_action,
        trace=AuditTrace(
            request_id=request_id,
            dialect=proposal.dialect,
            original_sql=proposal.sql,
            final_sql=final_sql,
            risk_level=risk,
            rules_triggered=tuple(sorted(rules_triggered or set())),
            latency_ms=(time.perf_counter() - started) * 1000.0,
            catalog_revision=catalog.revision,
            notes=notes,
        ),
    )
