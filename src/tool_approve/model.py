"""Approval requests, answers and the signed approval tokens."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

SECRET_KEYS = ("password", "passwd", "secret", "token", "api_key", "apikey", "authorization", "cookie", "credential")
MIN_KEY_BYTES = 16
_TOKEN_DOMAIN = b"tool-approve/v1:"


class ApprovalDenied(Exception):
    """The call was not approved: denied, expired, unreachable or invalid. ``reason`` says which."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class TokenError(ValueError):
    """An approval token is malformed, has a bad signature, or does not match the call."""


@dataclass(frozen=True, slots=True)
class ApprovalRequest:
    """What an approver sees. ``args`` has secrets redacted; ``args_digest`` binds the exact arguments."""

    id: str
    tool: str
    args: Mapping[str, Any]
    args_digest: str
    principal_id: str | None
    principal_roles: tuple[str, ...]
    reason: str
    created: float
    expires: float

    def to_json(self) -> dict[str, Any]:
        return {
            "type": "tool_approval_request",
            "id": self.id,
            "tool": self.tool,
            "args": dict(self.args),
            "args_digest": self.args_digest,
            "principal": {"id": self.principal_id, "roles": list(self.principal_roles)},
            "reason": self.reason,
            "created": self.created,
            "expires": self.expires,
        }

    @classmethod
    def from_json(cls, data: Mapping[str, Any]) -> ApprovalRequest:
        """The reverse of :meth:`to_json` (used by stores shared between processes)."""
        principal = data.get("principal") or {}
        return cls(
            id=str(data["id"]),
            tool=str(data["tool"]),
            args=dict(data.get("args") or {}),
            args_digest=str(data["args_digest"]),
            principal_id=principal.get("id"),
            principal_roles=tuple(principal.get("roles") or ()),
            reason=str(data.get("reason", "")),
            created=float(data["created"]),
            expires=float(data["expires"]),
        )


@dataclass(frozen=True, slots=True)
class Answer:
    """An approver's answer. ``approver`` is who answered; ``roles`` are their roles."""

    approved: bool
    approver: str
    roles: tuple[str, ...] = ()
    comment: str | None = None

    @classmethod
    def of(cls, value: object) -> Answer:
        """Accept an Answer or a mapping like ``{"approved": true, "approver": "kim", "roles": ["manager"]}``."""
        if isinstance(value, Answer):
            return value
        if not isinstance(value, Mapping):
            raise TypeError(f"an answer must be an Answer or a mapping, got {type(value).__name__}")
        approved = value.get("approved")
        approver = value.get("approver")
        roles = value.get("roles", ())
        comment = value.get("comment")
        if not isinstance(approved, bool):
            raise TypeError("answer.approved must be true or false")
        if not isinstance(approver, str):
            raise TypeError("answer.approver must be a string")
        if isinstance(roles, str) or not isinstance(roles, Iterable) or not all(isinstance(r, str) for r in roles):
            raise TypeError("answer.roles must be a list of strings")
        if comment is not None and not isinstance(comment, str):
            raise TypeError("answer.comment must be a string")
        return cls(approved, approver, tuple(roles), comment)


@dataclass(frozen=True, slots=True)
class Approval:
    """A granted approval and its signed token (keep the token as evidence)."""

    request: ApprovalRequest
    answer: Answer
    token: str = field(repr=False)


def redact(value: object, depth: int = 0) -> Any:
    """A JSON copy of ``value`` with secret-looking keys hidden, for showing to approvers."""
    if value is None or isinstance(value, bool | int | float | str):
        return value
    if depth >= 20:
        return "<too deep>"
    if isinstance(value, Mapping):
        out: dict[str, Any] = {}
        for k, v in value.items():
            key = k if isinstance(k, str) else str(k)
            out[key] = "[REDACTED]" if any(s in key.lower() for s in SECRET_KEYS) else redact(v, depth + 1)
        return out
    if isinstance(value, list | tuple | set | frozenset):
        return [redact(v, depth + 1) for v in value]
    return f"<{type(value).__name__}>"


def _typed(value: object, depth: int = 0) -> Any:
    """A JSON form that keeps every type apart: ``b"x"`` is not ``"b'x'"``, ``(1,)`` is not ``[1]``,
    ``1`` is not ``1.0`` or ``True``."""
    if depth > 50:
        raise ValueError("arguments are nested too deeply to approve")
    if value is None or isinstance(value, bool):
        return ["z", value]
    if isinstance(value, int):
        return ["i", str(value)]
    if isinstance(value, float):
        return ["f", repr(value)]
    if isinstance(value, str):
        return ["s", value]
    if isinstance(value, bytes | bytearray):
        return ["b", base64.b64encode(bytes(value)).decode()]
    if isinstance(value, Mapping):
        items = [[_typed(k, depth + 1), _typed(v, depth + 1)] for k, v in value.items()]
        return ["d", sorted(items, key=lambda item: json.dumps(item[0]))]
    if isinstance(value, tuple):
        return ["u", [_typed(v, depth + 1) for v in value]]
    if isinstance(value, list):
        return ["l", [_typed(v, depth + 1) for v in value]]
    if isinstance(value, set | frozenset):
        return ["e", sorted((_typed(v, depth + 1) for v in value), key=json.dumps)]
    return ["o", f"{type(value).__module__}.{type(value).__qualname__}", repr(value)]


def args_digest(args: Mapping[str, Any] | None) -> str:
    """SHA-256 of the arguments in a typed canonical JSON form (``v2:`` prefix in the hash input).

    Values of different types never share a digest. An object that is not a plain value is
    represented by its type and ``repr``: approve only arguments whose ``repr`` is stable.
    """
    text = json.dumps(_typed(dict(args or {})), separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(b"tool-approve/args/v2:" + text.encode()).hexdigest()


def coerce_key(key: bytes | str) -> bytes:
    raw = key.encode() if isinstance(key, str) else key
    if not isinstance(raw, bytes):
        raise TypeError("key must be bytes or str")
    if len(raw) < MIN_KEY_BYTES:
        raise ValueError(f"key must be at least {MIN_KEY_BYTES} bytes")
    return raw


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _unb64(text: str) -> bytes:
    if not re.fullmatch(r"[A-Za-z0-9_-]*", text):
        raise TokenError("token is not base64url")
    try:
        return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except binascii.Error as exc:
        raise TokenError("token is not base64url") from exc


def _mac(key: bytes, body: str) -> bytes:
    return hmac.new(key, _TOKEN_DOMAIN + body.encode(), hashlib.sha256).digest()


def sign_token(claims: Mapping[str, Any], key: bytes | str) -> str:
    """``<base64url JSON claims>.<base64url HMAC-SHA256>``."""
    body = _b64(json.dumps(dict(claims), sort_keys=True, separators=(",", ":")).encode())
    return f"{body}.{_b64(_mac(coerce_key(key), body))}"


def verify_token(
    token: str,
    key: bytes | str,
    *,
    tool: str | None = None,
    args: Mapping[str, Any] | None = None,
    at: float | None = None,
) -> dict[str, Any]:
    """Check an approval token's signature and return its claims.

    Optionally check that it approves this ``tool`` with these ``args`` and was
    still valid at time ``at`` (seconds since the epoch).
    """
    if not isinstance(token, str) or token.count(".") != 1:
        raise TokenError("token must look like <claims>.<signature>")
    body, sig = token.split(".")
    if not hmac.compare_digest(_unb64(sig), _mac(coerce_key(key), body)):
        raise TokenError("bad signature")
    try:
        claims = json.loads(_unb64(body))
    except ValueError as exc:
        raise TokenError("claims are not JSON") from exc
    if not isinstance(claims, dict):
        raise TokenError("claims are not an object")
    if tool is not None and claims.get("tool") != tool:
        raise TokenError("token is for another tool")
    if args is not None and claims.get("args_digest") != args_digest(args):
        raise TokenError("token is for other arguments")
    if at is not None and not (isinstance(claims.get("exp"), int | float) and at <= claims["exp"]):
        raise TokenError("token has expired")
    return claims
