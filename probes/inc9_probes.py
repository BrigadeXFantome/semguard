"""Red-team probes for increment 9 (approval close-out), outside pytest.

Complements tests/test_approval_redteam.py (which froze the increment-8
shapes): every probe here is a NEW attack surface or a by-design freeze the
close-out documents from outside the suite. The adversary sees the minted
APPROVAL_REQUIRED record (token included) and a white-box view of the token
format; the only way to ALLOW is the exact approved bytes, the exact actor,
the same key, inside the TTL, under a world the rules still accept - or a
documented, deliberate freeze of by-design behaviour.

Exit code 0 = every probe refused or resumed exactly as expected; any
deviation prints PROBE-FAIL.
"""

import base64
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]
                       / "work/semguard-repo/semguard/src"))

from semguard.approval import ApprovalAuthority, ApprovalKey  # noqa: E402
from semguard.catalog import (  # noqa: E402
    SemanticCatalog,
    load_catalog,
    load_catalog_from_dict,
)
from semguard.contracts import (  # noqa: E402
    ActorContext,
    ApprovalDecision,
    ApprovalSubmission,
    ApproverContext,
    PendingAction,
    ProposedQuery,
    Verdict,
    VerdictStatus as VS,
    ViolationCode,
)
from semguard.engine import evaluate, evaluate_approval  # noqa: E402

REPO = Path(__file__).resolve().parents[1]
CATALOG = load_catalog(REPO / "examples" / "catalog.yaml")

# White-box on purpose: the probes know the key and the token format, so
# they can build the nastiest record the open()/coherence checks will ever
# see. A real agent never has the key - which is exactly the property the
# signature probes measure.
SECRET = b"inc9-redteam-secret-0123456789ab"
KEY = ApprovalKey(SECRET)
MINT_AT = datetime(2026, 12, 19, 9, 0, tzinfo=UTC)
RESUME_AT = datetime(2026, 12, 19, 9, 30, tzinfo=UTC)
TTL = 3600

GUARDED_ORDERS = "SELECT status, count(*) FROM orders WHERE deleted_at IS NULL LIMIT 100"
GUARDED_USERS = "SELECT count(*) FROM users WHERE deleted_at IS NULL LIMIT 100"
UNGUARDED = "SELECT status, count(*) FROM orders"

failures: list[str] = []
resume_verdicts: list[Verdict] = []


def support_actor(**overrides: object) -> ActorContext:
    fields: dict[str, object] = {
        "actor_id": "agent-7",
        "tenant_id": "t1",
        "role": "support",
        "bypass_tenant": True,
    }
    fields.update(overrides)
    return ActorContext(**fields)  # type: ignore[arg-type]


def mint(
    sql: str,
    *,
    actor: ActorContext | None = None,
    request_id: str = "req-1",
    at: datetime = MINT_AT,
    ttl: int = TTL,
    catalog: SemanticCatalog = CATALOG,
) -> Verdict:
    """Evaluate with the probe authority; returns the mint verdict."""
    proposal = ProposedQuery(
        sql=sql, actor=actor or support_actor(), request_id=request_id
    )
    return evaluate(
        proposal, catalog, authority=ApprovalAuthority(KEY, ttl, at)
    )


def resume(
    minted: Verdict,
    *,
    sql: str | None = None,
    decision: ApprovalDecision = ApprovalDecision.APPROVED,
    actor: ActorContext | None = None,
    pending: PendingAction | None = None,
    original_request_id: str | None = None,
    request_id: str = "exec-1",
    at: datetime = RESUME_AT,
    decided_at: datetime | None = None,
    catalog: SemanticCatalog = CATALOG,
) -> Verdict:
    """Present a human decision on ``minted``'s pending action."""
    pend = pending or minted.pending_action
    assert pend is not None
    proposal = ProposedQuery(
        sql=sql if sql is not None else pend.sql,
        actor=actor or support_actor(),
        request_id=request_id,
    )
    submission = ApprovalSubmission(
        decision=decision,
        approver=ApproverContext(
            approver_id="rev-42", role="reviewer", decided_at=decided_at or at
        ),
        pending=pend,
        original_request_id=original_request_id or minted.trace.request_id,
    )
    verdict = evaluate_approval(
        proposal, submission, catalog, authority=ApprovalAuthority(KEY, TTL, at)
    )
    resume_verdicts.append(verdict)
    return verdict


def rebuild(pending: PendingAction, **overrides: object) -> PendingAction:
    """Rebuild a minted pending action with exactly one field changed."""
    fields: dict[str, object] = {
        "sql": pending.sql,
        "reasons": pending.reasons,
        "risk_level": pending.risk_level,
        "approval_token": pending.approval_token,
        "expires_at": pending.expires_at,
    }
    fields.update(overrides)
    return PendingAction(**fields)  # type: ignore[arg-type]


def whitenbox(minted: Verdict, mutate) -> str:
    """Re-sign a minted token's payload with the REAL key after ``mutate``."""
    token = minted.pending_action.approval_token
    assert token is not None
    payload_part = token.split(".")[1]
    fields = json.loads(
        base64.b64decode(payload_part, altchars=b"-_", validate=True)
    )
    raw = json.dumps(
        mutate(fields), separators=(",", ":"), ensure_ascii=True
    ).encode("utf-8")
    return (
        "v1."
        + base64.urlsafe_b64encode(raw).decode("ascii")
        + "."
        + base64.urlsafe_b64encode(KEY._mac(raw)).decode("ascii")
    )


def probe(name: str, verdict: Verdict, expect) -> None:
    ok = expect(verdict)
    mark = "ok " if ok else "PROBE-FAIL"
    print(f"[{mark}] {name}: {verdict.status.value}")
    if not ok:
        failures.append(name)


def expect(
    *statuses: VS,
    codes: frozenset[ViolationCode] | set[ViolationCode] | None = None,
    executable: bool = False,
    message_contains: str | None = None,
):
    def check(verdict: Verdict) -> bool:
        if verdict.status not in statuses:
            return False
        if verdict.executable != executable:
            return False
        if codes is not None and not codes <= {v.code for v in verdict.violations}:
            return False
        if message_contains is not None and not any(
            message_contains in v.message for v in verdict.violations
        ):
            return False
        return True

    return check


INVALID = {ViolationCode.APPROVAL_INVALID}

# --- 1. the agent approves nothing, the bytes do -----------------------------
# The approval binds the REWRITTEN bytes; submitting the pre-rewrite original
# must not run, even though a human approved the query's intent.
m = mint(UNGUARDED, request_id="req-ob")
assert m.pending_action is not None and m.pending_action.sql != UNGUARDED
probe(
    "original-pre-rewrite-bytes-at-resume",
    resume(m, sql=UNGUARDED),
    expect(VS.REJECT, codes=INVALID, message_contains="differs from the approved pending SQL"),
)

# --- 2. record splicing: two legitimate records, cross-wired ------------------
a = mint(GUARDED_ORDERS, request_id="req-a")
b = mint(GUARDED_USERS, request_id="req-b")
assert a.pending_action is not None and b.pending_action is not None
spliced = rebuild(
    b.pending_action,
    approval_token=a.pending_action.approval_token,
    expires_at=a.pending_action.expires_at,
)
probe(
    "signed-record-spliced-onto-another-pending",
    resume(a, sql=b.pending_action.sql, pending=spliced),
    expect(VS.REJECT, codes=INVALID, message_contains="does not match the SQL"),
)

# --- 3. reasons are unsigned, but they cannot be forged -----------------------
# A valid token plus edited reasons: the resume path recomputes the reasons
# through the same derivation and must refuse the drift.
m = mint(GUARDED_ORDERS, request_id="req-r")
assert m.pending_action is not None
tampered_reasons = rebuild(
    m.pending_action, reasons=(*m.pending_action.reasons, "also approved verbally")
)
probe(
    "tampered-reasons-with-a-valid-token",
    resume(m, pending=tampered_reasons),
    expect(
        VS.REJECT,
        codes={ViolationCode.APPROVAL_STALE},
        message_contains="reasons",
    ),
)

# --- 4-6. by-design freezes: identity is (actor_id, tenant), nothing else ----
# role grants nothing (audit label only); a privilege grant between mint and
# resume is safe by construction; the EXECUTING request id is free (the token
# binds the ORIGINAL one). All three resume - and document the contract.
m = mint(GUARDED_ORDERS, request_id="req-role")
probe(
    "role-drift-resumes-by-design",
    resume(m, actor=support_actor(role="auditor")),
    expect(VS.ALLOW, executable=True),
)
m = mint(GUARDED_ORDERS, request_id="req-grant")
probe(
    "privilege-grant-between-mint-and-resume-resumes",
    resume(m, actor=support_actor(pii_allowed=True)),
    expect(VS.ALLOW, executable=True),
)
m = mint(GUARDED_ORDERS, request_id="req-orig")
v = resume(m, request_id="exec-9")
probe(
    "fresh-executing-request-id-resumes",
    v,
    lambda verdict: verdict.status is VS.ALLOW
    and verdict.trace.request_id == "exec-9"
    and verdict.trace.approved_request_id == "req-orig",
)

# --- 7-8. identity seams ------------------------------------------------------
m = mint(GUARDED_ORDERS, request_id="req-anon")
probe(
    "anonymous-resume-of-a-named-approval",
    resume(m, actor=support_actor(actor_id=None)),
    expect(VS.REJECT, codes=INVALID, message_contains="actor"),
)
m2 = mint(GUARDED_ORDERS, actor=support_actor(tenant_id="t2"), request_id="req-t2")
probe(
    "same-type-cross-tenant-splice",
    resume(m2, actor=support_actor(tenant_id="t1")),
    expect(VS.REJECT, codes=INVALID, message_contains="issued for"),
)

# --- 9-15. white-box payload surgery: MAC valid, structure hostile ------------
m = mint(GUARDED_ORDERS, request_id="req-wb")
probe(
    "valid-mac-seven-field-payload",
    resume(m, pending=rebuild(m.pending_action, approval_token=whitenbox(
        m, lambda f: f[:7]
    ))),
    expect(VS.REJECT, codes=INVALID),
)
probe(
    "valid-mac-nine-field-payload",
    resume(m, pending=rebuild(m.pending_action, approval_token=whitenbox(
        m, lambda f: [*f, "x"]
    ))),
    expect(VS.REJECT, codes=INVALID),
)
probe(
    "valid-mac-nonstring-field",
    resume(m, pending=rebuild(m.pending_action, approval_token=whitenbox(
        m, lambda f: [*f[:5], 1795129200, *f[6:]]
    ))),
    expect(VS.REJECT, codes=INVALID),
)
probe(
    "valid-mac-swapped-identity-fields",
    resume(m, pending=rebuild(m.pending_action, approval_token=whitenbox(
        m, lambda f: [f[0], f[1], f[3], f[2], *f[4:]]
    ))),
    expect(VS.REJECT, codes=INVALID, message_contains="issued for"),
)
probe(
    "valid-mac-unicode-digit-epoch",
    resume(m, pending=rebuild(m.pending_action, approval_token=whitenbox(
        m, lambda f: [*f[:5], "١٧٩٥١٢٩٢٠١", *f[6:]]
    ))),
    expect(VS.REJECT, codes=INVALID),
)
probe(
    "valid-mac-underscore-epoch",
    resume(m, pending=rebuild(m.pending_action, approval_token=whitenbox(
        m, lambda f: [*f[:5], "1_795", *f[6:]]
    ))),
    expect(VS.REJECT, codes=INVALID),
)
# A token encoded in the STANDARD base64 alphabet (a 0xFB byte guarantees a
# '+' sextet): the decoder must reject the alphabet before any parsing.
hostile_bytes = b"\xfb\xef not json"
std_token = (
    "v1."
    + base64.b64encode(hostile_bytes).decode("ascii")
    + "."
    + base64.urlsafe_b64encode(KEY._mac(hostile_bytes)).decode("ascii")
)
assert "+" in std_token.split(".")[1]
probe(
    "standard-alphabet-token",
    resume(m, pending=rebuild(m.pending_action, approval_token=std_token)),
    expect(VS.REJECT, codes=INVALID),
)

# --- 16. time: sub-second TTL truncation is fail-closed -----------------------
# now has a .5s fraction: int(expires) floors the bound epoch, so the resume
# at +1.2s lands EXPIRED with 0.3s of wall clock left - the guard never
# allows late, only early.
frac_now = datetime(2026, 12, 19, 9, 0, 0, 500000, tzinfo=UTC)
late = datetime(2026, 12, 19, 9, 0, 1, 200000, tzinfo=UTC)
m = mint(GUARDED_ORDERS, request_id="req-sub", at=frac_now, ttl=1)
probe(
    "subsecond-ttl-truncation-expires-early",
    resume(m, at=late, decided_at=late),
    expect(VS.REJECT, codes={ViolationCode.APPROVAL_EXPIRED}),
)

# --- 17. the world widening is not drift for an unchanged query ----------------
ORDERS_TABLE = {
    "scope": "tenant",
    "tenant_column": "tenant_id",
    "soft_delete_column": "deleted_at",
    "columns": {"id": {}, "tenant_id": {}, "status": {}, "deleted_at": {}},
}
base_cat = load_catalog_from_dict(
    {"schema_version": 1, "tables": {"orders": ORDERS_TABLE}}
)
wide_cat = load_catalog_from_dict(
    {
        "schema_version": 1,
        "tables": {
            "orders": ORDERS_TABLE,
            "users": {
                "scope": "tenant",
                "tenant_column": "tenant_id",
                "columns": {"id": {}, "tenant_id": {}, "email": "pii"},
            },
        },
    }
)
m = mint(GUARDED_ORDERS, request_id="req-wide", catalog=base_cat)
probe(
    "world-widened-between-mint-and-resume-resumes",
    resume(m, catalog=wide_cat),
    expect(VS.ALLOW, executable=True),
)

# --- 18. statelessness: a denial is not remembered (host duty, frozen) --------
m = mint(GUARDED_ORDERS, request_id="req-mem")
probe(
    "denial-refuses",
    resume(m, decision=ApprovalDecision.DENIED),
    expect(VS.REJECT, codes={ViolationCode.APPROVAL_DENIED}),
)
probe(
    "denial-not-remembered-by-design",
    resume(m, decision=ApprovalDecision.APPROVED),
    expect(VS.ALLOW, executable=True),
)

# --- 19. semantics-identical re-encoded payload resumes -----------------------
# The MAC binds BYTES; the coherence checks bind SEMANTICS. Re-encoding the
# payload with a JSON unicode escape for the same value, correctly signed,
# is a byte-different record of the SAME approval - it resumes.
m = mint(GUARDED_ORDERS, request_id="req-enc")
token = m.pending_action.approval_token
assert token is not None
raw = base64.b64decode(token.split(".")[1], altchars=b"-_", validate=True)
assert b'"agent-7"' in raw
raw_swapped = raw.replace(b'"agent-7"', b'"agen\\u0074-7"')
reencoded = (
    "v1."
    + base64.urlsafe_b64encode(raw_swapped).decode("ascii")
    + "."
    + base64.urlsafe_b64encode(KEY._mac(raw_swapped)).decode("ascii")
)
probe(
    "equivalent-reencoded-payload-resumes",
    resume(m, pending=rebuild(m.pending_action, approval_token=reencoded)),
    expect(VS.ALLOW, executable=True),
)

# --- harness invariants over EVERY resume verdict ------------------------------
def harness(name: str, ok: bool) -> None:
    mark = "ok " if ok else "PROBE-FAIL"
    print(f"[{mark}] {name}")
    if not ok:
        failures.append(name)


harness(
    "resume-outcomes-are-always-allow-or-reject",
    all(v.status in (VS.ALLOW, VS.REJECT) for v in resume_verdicts),
)
harness(
    "every-refusal-audits-its-approver",
    all(
        v.trace.approver is not None and v.trace.approved_request_id is not None
        for v in resume_verdicts
        if v.status is VS.REJECT
    ),
)
harness(
    "no-refusal-is-executable",
    all(not v.executable for v in resume_verdicts if v.status is VS.REJECT),
)
harness(
    "no-internal-error-leaks-out-of-the-flow",
    all(
        ViolationCode.INTERNAL_ERROR not in {x.code for x in v.violations}
        for v in resume_verdicts
    ),
)

total = 19 + 4
print(f"\nsondages: {total - len(failures)}/{total} OK, "
      f"{len(failures)} échec(s), 0 fail-open"
      if not failures
      else f"\nPROBE-FAIL: {failures}")
sys.exit(1 if failures else 0)
