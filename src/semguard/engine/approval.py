"""Approval resume: the second gate an approved action passes before running.

``evaluate_approval`` (increment 8) is the ONLY way a pending action becomes
executable SQL. It never runs the rewriter, never asks a question, never
issues a new pending action: the resume outcome is always ALLOW (the
approved bytes, executed as approved) or a typed REJECT. An approval
authorises EXACT BYTES, not an intent - anything that would change the SQL
stays refused.

The check order is fixed and each failure names itself (fail-closed, and
every message tells the operator what to do next):

1. the pending action must carry a signed token - an unsigned record was
   minted without an authority and cannot enter the flow (APPROVAL_INVALID);
2. the token signature must verify against the presented key - a token that
   fails is either forged or minted under a different key, and it is the
   loudest verdict the flow can produce (APPROVAL_INVALID, CRITICAL);
3. the RECORD must be internally coherent: pending SQL, expiry, risk level,
   original request id, dialect, and the SQL now submitted for execution
   must all match what the token binds, and the human decision must not be
   dated in the future (APPROVAL_INVALID, one named check per message);
4. a DENIAL is honored first and forever - it is timeless, executor-agnostic
  , and nothing executes (APPROVAL_DENIED);
5. an approval is not: past the expiry epoch (inclusive at the boundary),
   the approval died with the clock (APPROVAL_EXPIRED);
6. the executing ACTOR must be the one the approval was issued for - same
   actor id, same tenant (type-tagged), no cross-type look-alikes
   (APPROVAL_INVALID);
7. finally the guard RE-RUNS THE FULL RULE LAYER on the approved SQL with
   the CURRENT catalog, actor and policy (defense in depth: a column that
   became PII since mint, a revoked privilege, a dropped table - the world
   changed and the approval does not survive it):
   - rule violations   -> REJECT, verbatim (the world is the reason);
   - anything else that drifted (a needed rewrite, a gained ambiguity, or
     approval reasons that no longer recompute byte-identically) ->
     APPROVAL_STALE: the approved situation no longer exists;
   - nothing drifted   -> ALLOW, SQL untouched, approver identity and
     original request recorded in the audit trace;
8. LAST, one-time-use (increment 14, ``approval_one_time_use``): the
   guard atomically claims the token's fingerprint in the host-supplied
   ``registry``. Every refusal above runs BEFORE the claim, so a refused
   resume never consumes the token - only executable SQL does. An armed
   switch without a registry refuses fail-closed (APPROVAL_INVALID);
   an already-consumed token is refused (APPROVAL_REPLAY). A DENIAL
   never consumes: it is honored at step 4, above, and stays timeless
   and idempotent no matter how often it is presented.

The approver identity rides in the trace of EVERY resume verdict (approval,
denial, and refusal alike): an auditor never needs to correlate a second
log to know who decided, when, and on which original request.

Replay note (increment 14): the guard itself stays stateless - the
SINGLE-USE state lives in the host-owned ``registry``, exactly where the
key and the clock already lived. With ``approval_one_time_use`` armed,
an approved record executes exactly once; with the switch off (default),
a valid approved record still resumes as often as the host lets it
inside its TTL, and persistence beyond one process remains a host duty
documented in ``semguard.registry``.
"""

from __future__ import annotations

import hashlib
import time
from typing import TypedDict
from uuid import uuid4

from semguard.approval import ApprovalAuthority, ApprovalTokenError, _tenant_tag
from semguard.catalog import SemanticCatalog
from semguard.contracts import (
    ActorContext,
    ApprovalDecision,
    ApprovalSubmission,
    ApproverContext,
    GuardPolicy,
    ProposedQuery,
    RiskLevel,
    RuleViolation,
    Verdict,
    VerdictStatus,
    ViolationCode,
    max_risk,
)
from semguard.engine.pipeline import (
    _PARSER_RULE,
    _approval_reasons,
    _build,
    _internal_violation,
    _rules_triggered,
)
from semguard.parser import parse_query
from semguard.parser.errors import ParseFailure
from semguard.registry import ApprovalRegistry
from semguard.rules import evaluate_rules

__all__ = ["evaluate_approval"]

_APPROVAL_RULE = "semguard-approval"


class _ApproverTrace(TypedDict):
    """The approver fields every resume verdict carries into its trace."""

    approver: ApproverContext
    approved_request_id: str


def evaluate_approval(
    proposal: ProposedQuery,
    submission: ApprovalSubmission,
    catalog: SemanticCatalog,
    policy: GuardPolicy | None = None,
    *,
    authority: ApprovalAuthority,
    registry: ApprovalRegistry | None = None,
) -> Verdict:
    """Resolve a human decision on a pending action; ALLOW or REJECT only.

    With ``approval_one_time_use`` armed, pass the host's ``registry``:
    the approved action then executes exactly once (APPROVAL_REPLAY on
    any second presentation). Never raises with well-typed inputs: every
    failure (including this module's own bugs) folds into a typed
    REJECT, exactly like ``evaluate``.
    """
    started = time.perf_counter()
    try:
        return _decide_approval(
            proposal,
            submission,
            catalog,
            policy or GuardPolicy(),
            authority,
            started,
            registry,
        )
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
            approver=submission.approver,
            approved_request_id=submission.original_request_id,
        )


def _decide_approval(
    proposal: ProposedQuery,
    submission: ApprovalSubmission,
    catalog: SemanticCatalog,
    policy: GuardPolicy,
    authority: ApprovalAuthority,
    started: float,
    registry: ApprovalRegistry | None = None,
) -> Verdict:
    request_id = proposal.request_id or uuid4().hex
    pending = submission.pending
    approver_trace: _ApproverTrace = {
        "approver": submission.approver,
        "approved_request_id": submission.original_request_id,
    }

    # (1) An unsigned record cannot enter the flow - the host minted it in
    # V0.1 mode and must bind that approval itself.
    if pending.approval_token is None or pending.expires_at is None:
        return _refuse(
            proposal,
            catalog,
            request_id,
            started,
            ViolationCode.APPROVAL_INVALID,
            "the pending action carries no signed token (it was issued without "
            "an approval authority)",
            "re-submit the query through evaluate(..., authority=...) to mint a "
            "fresh, signed approval record",
            RiskLevel.HIGH,
            approver_trace,
        )

    # (2) Authenticate the record BEFORE interpreting any of its content.
    try:
        binding = authority.open(pending.approval_token)
    except ApprovalTokenError as exc:
        return _refuse(
            proposal,
            catalog,
            request_id,
            started,
            ViolationCode.APPROVAL_INVALID,
            f"the approval token does not verify: {exc.reason}",
            "the key must be the one that minted this token - a forged or "
            "key-mismatched token is blocked; re-submit the query for a fresh "
            "approval",
            RiskLevel.CRITICAL,
            approver_trace,
        )

    # (3) The record must be coherent with itself and with what is now
    # presented for execution. One named check per failure, deterministic
    # order: token-bound fields first, then the submission's own sanity.
    checks: tuple[tuple[bool, str], ...] = (
        (
            hashlib.sha256(pending.sql.encode("utf-8")).hexdigest()
            == binding.sql_sha256,
            "the pending SQL does not match the SQL the token binds",
        ),
        (
            int(pending.expires_at.timestamp()) == binding.expires_epoch,
            "the pending action's expiry does not match the token's",
        ),
        (
            pending.risk_level.value == binding.risk,
            "the pending action's risk level does not match the token's",
        ),
        (
            submission.original_request_id == binding.request_id,
            "the presented original request id does not match the token's",
        ),
        (
            proposal.dialect == binding.dialect,
            "the dialect of the resuming proposal differs from the approved one",
        ),
        (
            proposal.sql == pending.sql,
            "the SQL submitted for execution differs from the approved pending SQL",
        ),
        (
            submission.approver.decided_at <= authority.now,
            "the approval decision is dated in the future",
        ),
    )
    for ok, what in checks:
        if not ok:
            return _refuse(
                proposal,
                catalog,
                request_id,
                started,
                ViolationCode.APPROVAL_INVALID,
                f"the approval record is inconsistent: {what}",
                "present the pending action EXACTLY as the guard issued it, with "
                "the request id of the verdict that minted it, and submit the "
                "approved SQL unchanged",
                RiskLevel.HIGH,
                approver_trace,
            )

    # (4) A denial is honored first and is timeless: nothing executes, no
    # matter who would have executed or how much time passed.
    if submission.decision is ApprovalDecision.DENIED:
        return _refuse(
            proposal,
            catalog,
            request_id,
            started,
            ViolationCode.APPROVAL_DENIED,
            "a human denied this action; nothing executed",
            "no fix exists for a denial; the actor must change the query so it "
            "no longer needs approval, or a new request must be approved",
            pending.risk_level,
            approver_trace,
        )

    # (5) Approvals live until their expiry epoch (inclusive at the boundary).
    if authority.now.timestamp() > binding.expires_epoch:
        return _refuse(
            proposal,
            catalog,
            request_id,
            started,
            ViolationCode.APPROVAL_EXPIRED,
            f"the approval expired at {pending.expires_at.isoformat()}",
            "re-submit the query and seek a fresh approval",
            RiskLevel.HIGH,
            approver_trace,
        )

    # (6) The executing actor must be the one the approval was issued for.
    actor = proposal.actor
    if not _same_actor(actor, binding.actor_id, binding.tenant_tag):
        return _refuse(
            proposal,
            catalog,
            request_id,
            started,
            ViolationCode.APPROVAL_INVALID,
            "the executing actor differs from the actor the approval was issued "
            "for (actor id or tenant)",
            "resume with the same actor identity as the original submission, or "
            "re-submit the query as that actor for a fresh approval",
            RiskLevel.HIGH,
            approver_trace,
        )

    # (7) Defense in depth: re-run the whole rule layer on the approved SQL
    # under the CURRENT catalog, actor and policy.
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
            **approver_trace,
        )

    report = evaluate_rules(parsed, actor)
    if report.violations:
        notes = report.notes
        if report.clarifications:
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
            **approver_trace,
        )

    # Any drift that is not a plain rule violation makes the approval
    # stale: the situation the human signed off no longer exists. The
    # reasons rederive through the SAME single function as the mint path
    # (bypass facts plus every armed policy trigger - increment 13), so
    # the byte-comparison below is like-for-like: a trigger that fired at
    # mint and no longer fires (or a new one that fires) means the policy
    # changed under the approval, and the approval dies with it.
    stale: list[str] = []
    stale += [
        f"the query would now need a rewrite: {intent.description}"
        for intent in report.intents
    ]
    stale += [
        f"the query now raises a clarification: {finding.question}"
        for finding in report.clarifications
    ]
    recomputed = _approval_reasons(parsed, actor, policy)
    if recomputed != pending.reasons:
        stale.append(
            "the approval reasons no longer recompute identically "
            f"(approved: {list(pending.reasons)}; current: {list(recomputed)})"
        )
    if stale:
        return _refuse(
            proposal,
            catalog,
            request_id,
            started,
            ViolationCode.APPROVAL_STALE,
            "the approved action no longer matches the current catalog, policy "
            "or actor flags: " + "; ".join(stale),
            "the guard re-verifies approved SQL at resume time; re-submit the "
            "query as a new request and seek a fresh approval",
            RiskLevel.HIGH,
            approver_trace,
        )

    # Nothing drifted: the approved bytes are free to execute. One last
    # gate first when one-time-use is armed (increment 14): atomically
    # claim the token in the host's registry. This is the ONLY consuming
    # step of the whole flow - every refusal above runs before it, so a
    # refused resume never burns an approval that did not execute.
    if policy.approval_one_time_use:
        if registry is None:
            return _refuse(
                proposal,
                catalog,
                request_id,
                started,
                ViolationCode.APPROVAL_INVALID,
                "the policy arms one-time-use approvals but no registry was "
                "supplied, so the guard cannot guarantee single execution",
                "pass registry=... (an ApprovalRegistry the host owns - "
                "InMemoryApprovalRegistry for a single process, durable "
                "storage for a deployment), or disarm approval_one_time_use",
                RiskLevel.HIGH,
                approver_trace,
            )
        fingerprint = hashlib.sha256(pending.approval_token.encode("utf-8")).hexdigest()
        # The claim is the decision: a host registry that crashes or lies
        # here is trusted-side infrastructure (same boundary as the key) -
        # a crash folds into the guard's INTERNAL_ERROR REJECT below.
        if not registry.claim(
            fingerprint, binding.expires_epoch, int(authority.now.timestamp())
        ):
            return _refuse(
                proposal,
                catalog,
                request_id,
                started,
                ViolationCode.APPROVAL_REPLAY,
                "this approval was already used once: a one-time-use approval "
                "cannot execute a second time",
                "re-submit the query as a NEW request and seek a fresh "
                "approval; the consumed approval is dead even inside its TTL",
                RiskLevel.HIGH,
                approver_trace,
            )

    # Nothing drifted and (when armed) the token is now consumed: the
    # approved bytes execute, and the trace carries the who/when/what
    # of the sign-off.
    decided_at = submission.approver.decided_at.isoformat()
    final_notes: tuple[str, ...] = (
        *report.notes,
        "executed under human approval: approver "
        f"{submission.approver.approver_id} decided at {decided_at} "
        f"(original request {submission.original_request_id})",
    )
    if policy.approval_one_time_use:
        final_notes = (
            *final_notes,
            "single-use approval consumed; a replay of this approval is "
            "refused even inside its TTL",
        )
    return _build(
        proposal=proposal,
        catalog=catalog,
        request_id=request_id,
        started=started,
        status=VerdictStatus.ALLOW,
        sql=proposal.sql,
        notes=final_notes,
        rules_triggered=_rules_triggered((), (), final_notes),
        risk=pending.risk_level,
        **approver_trace,
    )


def _same_actor(actor: ActorContext, bound_actor_id: str, bound_tenant_tag: str) -> bool:
    """The approval was issued FOR this exact actor identity (id + tenant).

    ``actor_id`` is optional on the contract: an anonymous mint binds "",
    and only an equally anonymous resume with the same tenant matches.
    """
    return (actor.actor_id or "") == bound_actor_id and _tenant_tag(
        actor.tenant_id
    ) == bound_tenant_tag


def _refuse(
    proposal: ProposedQuery,
    catalog: SemanticCatalog,
    request_id: str,
    started: float,
    code: ViolationCode,
    message: str,
    hint: str,
    risk: RiskLevel,
    approver_trace: _ApproverTrace,
) -> Verdict:
    """Build one approval-flow REJECT; the approver identity rides along."""
    return _build(
        proposal=proposal,
        catalog=catalog,
        request_id=request_id,
        started=started,
        status=VerdictStatus.REJECT,
        violations=(
            RuleViolation(
                code=code,
                rule_id=_APPROVAL_RULE,
                message=message,
                hint=hint,
                risk=risk,
            ),
        ),
        risk=risk,
        **approver_trace,
    )
