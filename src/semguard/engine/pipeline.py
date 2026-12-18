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
    rules or GAINS an ambiguity) -> REJECT ``INTERNAL_ERROR`` at CRITICAL
    risk: that is a guard bug, and it must be the loudest verdict the
    engine can emit;
  - any unexpected exception -> REJECT ``INTERNAL_ERROR`` (same).
- the verification loop is productionised here: any rewritten SQL is
  re-parsed and re-checked, and the second report must be empty. The
  APPROVAL path is no exception - ``pending_action.sql`` is always the
  verified final SQL, so a human only ever approves guard-verified SQL;
- APPROVAL_REQUIRED is derived from TYPED facts (``actor.bypass_tenant``
  plus the tenant-scoped tables the query actually reads), never by
  pattern-matching rule notes;
- CLARIFY (increment 7): the rule layer's first clarification finding
  (deterministically sorted) becomes the verdict's single question. A
  CLARIFY verdict carries no SQL, no changes and never runs the rewriter:
  rewriting an ambiguous query would bake the wrong reading into SQL
  (that is also why CLARIFY outranks REWRITE). One question per submission
  (turn-based); the count of suppressed ambiguities rides in the trace
  notes. APPROVAL still outranks CLARIFY (frozen fold order): when both
  signal, the pending action discloses the unresolved ambiguity in its
  reasons so the approver never signs off a question unawares;
- risk aggregation is deterministic: REJECT keeps the violations' highest
  risk; parse failures are uniformly HIGH (unanalysable = unknown content);
  REWRITE/APPROVAL take the highest risk of the applied intents; a CLARIFY
  takes the highest risk of the clarification findings; an active bypass
  always flags the trace HIGH, even when policy lets it execute.
"""

from __future__ import annotations

import re
import time
from uuid import uuid4

from semguard.approval import ApprovalAuthority
from semguard.catalog import SemanticCatalog
from semguard.contracts import (
    ActorContext,
    ApproverContext,
    AuditTrace,
    Clarification,
    ClarificationOption,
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
from semguard.engine.triggers import policy_reasons
from semguard.parser import ParsedQuery, parse_query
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
    RenameTable,
    RewriteIntent,
    RuleReport,
)

__all__ = ["evaluate"]

_ENGINE_RULE = "semguard-engine"
_PARSER_RULE = "semguard-parser"

_KINDS: dict[type[RewriteIntent], RewriteKind] = {
    AddTenantFilter: RewriteKind.ADD_TENANT_FILTER,
    AddSoftDeleteFilter: RewriteKind.ADD_SOFT_DELETE_FILTER,
    AddLimit: RewriteKind.ADD_LIMIT,
    CapLimit: RewriteKind.CAP_LIMIT,
    RenameTable: RewriteKind.RENAME_TABLE,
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
    *,
    authority: ApprovalAuthority | None = None,
) -> Verdict:
    """Analyse ``proposal`` and return the guard's exclusive verdict.

    Never raises: every failure, expected or not, is folded into a typed
    REJECT carrying an actionable message and hint.

    When ``authority`` is supplied and the fold lands on APPROVAL_REQUIRED,
    the pending action is minted with a signed ``approval_token`` and its
    ``expires_at``: that record is what a human approves, and the only thing
    ``evaluate_approval`` will later accept. Without an authority the verdict
    is the V0.1 shape (unsigned pending action, host-bound approval).
    """
    started = time.perf_counter()
    try:
        return _decide(proposal, catalog, policy or GuardPolicy(), started, authority)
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
    authority: ApprovalAuthority | None = None,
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
        notes = report.notes
        if report.clarifications:
            # Fail-closed masking (violations outrank questions): the trace
            # still records that ambiguities were present and suppressed.
            notes = (
                *notes,
                f"{report.clarifications[0].rule_id}: {len(report.clarifications)} "
                "unresolved ambiguity(ies) were masked by a harder verdict",
            )
        return _build(
            proposal=proposal,
            catalog=catalog,
            request_id=request_id,
            started=started,
            status=VerdictStatus.REJECT,
            violations=report.violations,
            notes=notes,
            rules_triggered={v.rule_id for v in report.violations},
            risk=max_risk(v.risk for v in report.violations),
        )

    # Approval signal: typed facts only - the bypass flag plus the
    # tenant-scoped tables the query actually reads, plus every armed
    # policy trigger (roles, estimated cost, star selects - increment 13).
    # The SAME derivation runs on the resume path (increment 8), which
    # byte-compares the recomputed reasons to the approved ones to detect
    # drift.
    bypass_tables = _bypass_tables(parsed)
    bypass_active = bool(actor.bypass_tenant and bypass_tables)
    approval_reasons = _approval_reasons(parsed, actor, policy)

    # Clarification signal: the first finding, deterministically sorted by
    # the rule layer. Folded BEFORE any rewriting on purpose - CLARIFY
    # outranks REWRITE, and rewriting an ambiguous query would bake the
    # wrong reading into SQL.
    clarification, clarify_notes = _clarification_of(report)
    if clarification is not None:
        status = fold_decision(
            DecisionSignals(
                violations=(),
                approval_reasons=approval_reasons,
                clarification=clarification,
                changes=(),
            )
        )
        if status is VerdictStatus.CLARIFY:
            return _build(
                proposal=proposal,
                catalog=catalog,
                request_id=request_id,
                started=started,
                status=VerdictStatus.CLARIFY,
                risk=max_risk(finding.risk for finding in report.clarifications),
                clarification=clarification,
                notes=(*report.notes, *clarify_notes),
                rules_triggered=_rules_triggered((), (), (*report.notes, *clarify_notes))
                | {finding.rule_id for finding in report.clarifications}
                | {intent.rule_id for intent in report.intents},
            )
        # APPROVAL_REQUIRED outranks CLARIFY (frozen fold order): the human
        # sign-off proceeds, but the approver sees the unresolved ambiguity
        # disclosed in the pending action's reasons, never a silent one.
        approval_reasons = (
            *approval_reasons,
            "unresolved ambiguity: " + report.clarifications[0].question,
        )

    applied: tuple[AppliedChange, ...] = ()
    final_sql = proposal.sql
    all_notes = (*report.notes, *clarify_notes)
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
        verified = _verify(
            rewritten.sql,
            proposal,
            actor,
            catalog,
            carried=tuple(
                f"{finding.rule_id}:{finding.question}"
                for finding in report.clarifications
            ),
        )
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
        pending = PendingAction(
            sql=final_sql, reasons=approval_reasons, risk_level=RiskLevel.HIGH
        )
        notes = all_notes
        if authority is not None:
            token, expires_at = authority.mint(
                final_sql, actor, request_id, proposal.dialect, RiskLevel.HIGH
            )
            pending = PendingAction(
                sql=final_sql,
                reasons=approval_reasons,
                risk_level=RiskLevel.HIGH,
                approval_token=token,
                expires_at=expires_at,
            )
            notes = (
                *notes,
                "approval token minted for this request; expires at " + expires_at.isoformat(),
            )
        return _build(
            proposal=proposal,
            catalog=catalog,
            request_id=request_id,
            started=started,
            status=VerdictStatus.APPROVAL_REQUIRED,
            pending_action=pending,
            changes=changes,
            notes=notes,
            rules_triggered=_rules_triggered(report.violations, applied, notes),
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
            notes=all_notes,
            rules_triggered=_rules_triggered(report.violations, applied, all_notes),
            risk=max_risk(intent_risks),
        )
    return _build(
        proposal=proposal,
        catalog=catalog,
        request_id=request_id,
        started=started,
        status=VerdictStatus.ALLOW,
        sql=final_sql,
        notes=all_notes,
        rules_triggered=_rules_triggered(report.violations, applied, all_notes),
        risk=max_risk(intent_risks),
    )


def _bypass_tables(parsed: ParsedQuery) -> list[str]:
    """Sorted, unique names of the tenant-scoped tables the query reads."""
    return sorted(
        {
            source.name
            for _scope, source, table in catalog_sources(parsed)
            if table.scope == "tenant" and source.name is not None
        }
    )


def _approval_reasons(
    parsed: ParsedQuery, actor: ActorContext, policy: GuardPolicy
) -> tuple[str, ...]:
    """Approval reasons from typed facts: the bypass flag plus the tenant
    tables actually read, plus every armed policy trigger (increment 13).

    Shared by the mint path (here) and the resume path (increment 8), which
    byte-compares the recomputed reasons to the approved ones - both sides
    MUST derive them through this one function or the drift check compares
    apples to oranges. Deterministic within a semguard version, and
    rewrite-invariant: every fact below survives the rewriter's WHERE
    injections, LIMIT additions/caps, wrapper-OFFSET transplants and
    synonym renames untouched, so mint-time (original parse) and
    resume-time (verified SQL) derivations agree byte for byte. That is
    why the cost model counts structural fan-out only - a "missing
    LIMIT" surcharge, for instance, would flip between the two parses
    (the rewriter adds the LIMIT) and break approved approvals.
    """
    bypass_tables = _bypass_tables(parsed)
    if not (actor.bypass_tenant and bypass_tables and policy.approval_on_bypass_tenant):
        reasons: tuple[str, ...] = ()
    else:
        reasons = (
            "bypass_tenant is active: tenant isolation was NOT verified for: "
            + ", ".join(bypass_tables),
        )
    return (*reasons, *policy_reasons(parsed, actor, policy))


def _verify(
    sql: str,
    proposal: ProposedQuery,
    actor: ActorContext,
    catalog: SemanticCatalog,
    carried: tuple[str, ...] = (),
) -> list[str] | None:
    """Re-run the guard's own gates on its rewritten output.

    Returns None when the output is clean (no violations, no intents left,
    no NEW ambiguity, nothing more to rewrite), or the reasons why it is
    not - the caller folds them into an INTERNAL_ERROR REJECT. One rewrite
    pass, no loop: a query that would need a second pass is a bug, and it
    is blocked. A rewritten query that GAINS an ambiguity is a guard bug
    too: the rewriter only injects source-qualified conjuncts, so it must
    never make a reference ambiguous.

    ``carried`` are the clarification signatures (rule id + question) the
    ORIGINAL report already carried - today that happens only on the
    APPROVAL path, where a disclosed ambiguity rides in the pending
    action's reasons (approval outranks clarification, increment 7). A
    CARRIED ambiguity surviving the rewrite is not a bug; only a NEW one
    is: the signature is a pure function of the sorted facts (increment 7
    docstring), so like-for-like comparison is exact.
    """
    try:
        reparsed = parse_query(sql, proposal.dialect, catalog)
    except ParseFailure as exc:
        return [f"the rewriter produced SQL the parser refuses: {exc.message}"]
    second = evaluate_rules(reparsed, actor)
    gained = [
        finding
        for finding in second.clarifications
        if f"{finding.rule_id}:{finding.question}" not in carried
    ]
    if second.violations or second.intents or gained:
        reasons = [v.message for v in second.violations]
        reasons += [f"still needs a rewrite: {i.description}" for i in second.intents]
        reasons += [
            f"the rewrite introduced an ambiguity: {c.question}" for c in gained
        ]
        return reasons
    return None


def _clarification_of(report: RuleReport) -> tuple[Clarification | None, tuple[str, ...]]:
    """Project the rule layer's first finding onto the public contract.

    One question per submission: the engine folds the first
    (deterministically sorted) finding into the verdict's clarification,
    and notes how many others wait, so the actor fixes them turn by turn.
    """
    if not report.clarifications:
        return None, ()
    first = report.clarifications[0]
    notes: tuple[str, ...] = ()
    if len(report.clarifications) > 1:
        notes = (
            f"{first.rule_id}: {len(report.clarifications) - 1} further ambiguous "
            "construct(s) in this query; the question covers the first one",
        )
    return (
        Clarification(
            question=first.question,
            options=tuple(
                ClarificationOption(
                    key=option.key, label=option.label, description=option.description
                )
                for option in first.options
            ),
        ),
        notes,
    )


def _to_change(change: AppliedChange) -> RewriteChange:
    """Project a rewriter ``AppliedChange`` onto the public contract."""
    intent = change.intent
    if isinstance(intent, (AddTenantFilter, AddSoftDeleteFilter, RenameTable)):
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
    clarification: Clarification | None = None,
    notes: tuple[str, ...] = (),
    rules_triggered: set[str] | None = None,
    approver: ApproverContext | None = None,
    approved_request_id: str | None = None,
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
        clarification=clarification,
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
            approver=approver,
            approved_request_id=approved_request_id,
        ),
    )
