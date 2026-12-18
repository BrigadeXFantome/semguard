"""Approval authority: signed tokens that bind a pending action to its context.

The approval flow (increment 8) needs one thing the guard cannot re-derive
from a pending action alone: PROOF that the presented record is the one the
guard issued, and not something an agent assembled. The token is that proof:

    token = "v1." b64(canonical JSON payload) "." b64(HMAC-SHA256(key, payload))

The payload binds, positionally and JSON-escaped (no delimiter injection):

    ["v1", sha256(pending sql), actor id or "", tenant tag,
     effective request id, expiry epoch seconds, risk level, dialect]

- the SQL is bound by hash so the token never grows with the query, and the
  resume path additionally checks EXACT string equality against the
  presented pending SQL (hash alone would tolerate a collision; equality
  alone would not catch a tampered pending action - both is belt and
  suspenders);
- the tenant tag is type-tagged (``i:1`` vs ``s:1``): Python lets
  ``tenant_id=1`` and ``tenant_id="1"`` both through the contract, and a
  cross-type replay must not verify;
- the actor identity bound is (actor_id, tenant tag) only - NOT the
  privilege flags: grants/revocations between mint and resume are caught by
  the resume path's full rule re-run (a grant is safe by construction, a
  revocation re-REJECTS), so binding them would only forbid legitimate
  grants;
- expiry is an integer epoch, computed from the explicit ``now`` of the
  authority - the guard NEVER reads a wall clock: every temporal decision
  (minting, expiry, decided_at sanity) is made against caller-supplied time,
  keeping the guard deterministic and testable.

``ApprovalKey`` guards the secret: minimum 16 bytes, redacted ``repr`` (the
key must survive being printed in a stack trace or a debug dump without
becoming a credential leak) and a ``generate()`` helper for hosts that do
not manage key material.

``ApprovalAuthority`` bundles what one guard call needs: the key, the token
TTL (ops parameter, not business policy) and the explicit ``now``. The host
constructs one per request with its own clock; semguard has no state to
store approvals in, on purpose - replay accounting (an approved action
executing several times inside its TTL) is the host executor's job, and the
guard documents that loudly.

The signature is verified with ``hmac.compare_digest`` (constant time). A
token that fails any structural check raises ``ApprovalTokenError`` with the
reason; the engine folds that into an APPROVAL_INVALID REJECT - never an
exception to the host, never a pass.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta

from semguard.contracts import ActorContext, Dialect, RiskLevel

__all__ = ["ApprovalAuthority", "ApprovalKey"]


_TOKEN_VERSION = "v1"
_MAC_CONTEXT = b"semguard-approval-v1\x00"
_PAYLOAD_FIELDS = 8
_MIN_KEY_BYTES = 16


class ApprovalTokenError(Exception):
    """The presented token is not one this key issued (typed, foldable)."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class ApprovalBinding:
    """The verified content of a token: what the approval was issued FOR."""

    sql_sha256: str
    actor_id: str  # "" when the minting actor carried no id
    tenant_tag: str  # "i:<int>" or "s:<str>"
    request_id: str
    expires_epoch: int  # UTC seconds, inclusive upper bound of validity
    risk: str  # RiskLevel value
    dialect: str


def _is_naive(value: datetime) -> bool:
    return value.tzinfo is None or value.utcoffset() is None


def _tenant_tag(tenant_id: str | int) -> str:
    """Type-tagged canonical tenant: cross-type look-alikes never match."""
    return ("i:" if isinstance(tenant_id, int) else "s:") + str(tenant_id)


class ApprovalKey:
    """The HMAC secret of the approval flow, redacted in every repr."""

    __slots__ = ("_secret",)

    _secret: bytes  # class-level annotation: __setattr__ is locked, so mypy
    # cannot infer the slot from a self-assignment in __init__

    def __init__(self, secret: bytes) -> None:
        if not isinstance(secret, (bytes, bytearray)):
            raise TypeError("ApprovalKey secret must be bytes, not str (decode-proof)")
        if len(secret) < _MIN_KEY_BYTES:
            raise ValueError(
                f"ApprovalKey secret must be at least {_MIN_KEY_BYTES} bytes "
                f"(got {len(secret)}); a short key is forgeable - generate 32"
            )
        object.__setattr__(self, "_secret", bytes(secret))

    def __setattr__(self, name: str, value: object) -> None:
        raise AttributeError("ApprovalKey is immutable")

    def __repr__(self) -> str:
        return "ApprovalKey(<redacted>)"

    def __eq__(self, other: object) -> bool:
        return isinstance(other, ApprovalKey) and self._secret == other._secret

    def __hash__(self) -> int:
        return hash(self._secret)

    @classmethod
    def generate(cls) -> ApprovalKey:
        """A fresh 256-bit key for hosts that do not manage key material."""
        return cls(secrets.token_bytes(32))

    def _mac(self, payload: bytes) -> bytes:
        return hmac.new(self._secret, _MAC_CONTEXT + payload, hashlib.sha256).digest()


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii")


def _unb64(part: str) -> bytes:
    try:
        return base64.b64decode(part, altchars=b"-_", validate=True)
    except Exception as exc:  # noqa: BLE001 - any decode failure is one typed error
        raise ApprovalTokenError(f"token part is not valid base64url: {exc}") from exc


@dataclass(frozen=True)
class ApprovalAuthority:
    """Key + TTL + explicit clock: everything a guard call needs to mint or
    verify an approval. Construct one per request with the host's real
    ``now``; the guard never invents time."""

    key: ApprovalKey
    ttl_seconds: int  # >= 1; how long an approval stays resumable
    now: datetime  # tz-aware; the guard's clock for THIS call

    def __post_init__(self) -> None:
        if self.ttl_seconds < 1:
            raise ValueError("ttl_seconds must be at least 1 second")
        if _is_naive(self.now):
            raise ValueError("authority now must carry a timezone (naive datetimes are ambiguous)")

    def mint(
        self,
        sql: str,
        actor: ActorContext,
        request_id: str,
        dialect: Dialect,
        risk: RiskLevel,
    ) -> tuple[str, datetime]:
        """Sign a pending action; returns (token, expires_at).

        The ``expires_at`` datetime and the epoch inside the token are
        derived from the same instant, so the resume-path consistency check
        (``int(pending.expires_at.timestamp()) == token epoch``) is exact.
        """
        expires_at = self.now + timedelta(seconds=self.ttl_seconds)
        expires_epoch = int(expires_at.timestamp())
        payload = json.dumps(
            [
                _TOKEN_VERSION,
                hashlib.sha256(sql.encode("utf-8")).hexdigest(),
                actor.actor_id or "",
                _tenant_tag(actor.tenant_id),
                request_id,
                str(expires_epoch),
                risk.value,
                dialect,
            ],
            separators=(",", ":"),
            ensure_ascii=True,
        ).encode("utf-8")
        token = f"{_TOKEN_VERSION}.{_b64(payload)}.{_b64(self.key._mac(payload))}"
        return token, expires_at

    def open(self, token: str) -> ApprovalBinding:
        """Verify a token against this key; raises ``ApprovalTokenError``.

        Constant-time MAC comparison; every structural failure names itself
        in the reason (the engine surfaces it verbatim to the operator).
        """
        parts = token.split(".")
        if len(parts) != 3:
            raise ApprovalTokenError(
                "token must have exactly 3 dot-separated parts (v1.<payload>.<mac>)"
            )
        version, encoded_payload, encoded_mac = parts
        if version != _TOKEN_VERSION:
            raise ApprovalTokenError(f"unsupported token version {version!r}")
        payload = _unb64(encoded_payload)
        mac = _unb64(encoded_mac)
        if not hmac.compare_digest(self.key._mac(payload), mac):
            raise ApprovalTokenError(
                "token signature does not verify (wrong key, or a forged token)"
            )
        fields = _decode_payload(payload)
        return ApprovalBinding(
            sql_sha256=fields[1],
            actor_id=fields[2],
            tenant_tag=fields[3],
            request_id=fields[4],
            expires_epoch=int(fields[5]),
            risk=fields[6],
            dialect=fields[7],
        )


def _decode_payload(payload: bytes) -> list[str]:
    """Parse and validate the canonical payload: exactly 8 strings, v1 head,
    and a canonical integer expiry epoch (the mint path writes ``str(int(...))``).

    A non-canonical epoch - float text, underscores, unicode digits, a sign,
    padding whitespace - is a malformed or forged payload: it refuses as a
    typed token error instead of letting ``int()`` raise downstream, which
    would masquerade as an INTERNAL_ERROR-shaped guard bug (found by the
    increment-9 red team, frozen in the suite)."""
    try:
        raw: object = json.loads(payload.decode("utf-8"))
    except Exception as exc:  # noqa: BLE001 - any parse failure is one typed error
        raise ApprovalTokenError(f"token payload is not valid JSON: {exc}") from exc
    if not isinstance(raw, list) or len(raw) != _PAYLOAD_FIELDS:
        raise ApprovalTokenError(
            f"token payload must be a list of {_PAYLOAD_FIELDS} strings"
        )
    for item in raw:
        if not isinstance(item, str):
            raise ApprovalTokenError("token payload fields must all be strings")
    if raw[0] != _TOKEN_VERSION:
        raise ApprovalTokenError(f"unsupported payload version {raw[0]!r}")
    epoch = raw[5]
    if not (epoch.isascii() and epoch.isdigit()):
        raise ApprovalTokenError(f"token expiry epoch {epoch!r} is not a canonical integer")
    return list[str](raw)  # validated: all 8 elements are str, epoch canonical
