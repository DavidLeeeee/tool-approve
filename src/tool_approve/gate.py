"""ApprovalGate: asks for approval (``ask``) and answers it by asking a human."""

from __future__ import annotations

import asyncio
import functools
import inspect
import itertools
import logging
import os
import re
import secrets
import time
from collections.abc import Callable, Iterable, Iterator, Mapping
from contextlib import contextmanager
from contextvars import ContextVar, Token
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Generic, TypeVar, cast

from tool_approve.channels import Channel, ConsoleChannel, WebhookChannel
from tool_approve.model import (
    Answer,
    Approval,
    ApprovalDenied,
    ApprovalRequest,
    args_digest,
    coerce_key,
    redact,
    sign_token,
)
from tool_approve.store import MemoryPendingStore, PendingStore, SQLitePendingStore

# One module-level ContextVar for every instance (the Python docs advise against creating
# them per instance: a context keeps each one alive). Each instance owns one key in it.
_SLOTS: ContextVar[Mapping[int, Any]] = ContextVar("tool_approve_slots", default=MappingProxyType({}))
_SLOT_KEYS = itertools.count()
_V = TypeVar("_V")


class _Slot(Generic[_V]):
    """A per-instance value in the current context, with the ``ContextVar`` interface."""

    __slots__ = ("_default", "_key")

    def __init__(self, default: _V) -> None:
        self._key = next(_SLOT_KEYS)
        self._default = default

    def get(self) -> _V:
        return cast(_V, _SLOTS.get().get(self._key, self._default))

    def set(self, value: _V) -> Token[Mapping[int, Any]]:
        return _SLOTS.set(MappingProxyType({**_SLOTS.get(), self._key: value}))

    def reset(self, token: Token[Mapping[int, Any]]) -> None:
        _SLOTS.reset(token)


logger = logging.getLogger("tool_approve")
F = TypeVar("F", bound=Callable[..., Any])
Reauth = Callable[[ApprovalRequest, Answer], bool]
Recorder = Callable[[dict[str, Any]], object]

_SECTION_KEYS = frozenset(
    {
        "require",
        "channel",
        "webhook_url",
        "webhook_secret_env",
        "webhook_timeout",
        "retries",
        "timeout",
        "approver_roles",
        "allow_self_approval",
        "token_key_env",
        "max_pending",
        "reauth_tools",
        "pending_store",
    }
)
POLL_SECONDS = 0.1


def _compile(patterns: Iterable[str], what: str) -> tuple[re.Pattern[str], ...]:
    if isinstance(patterns, str):
        raise TypeError(f"{what} must be a list of tool names or patterns")
    compiled = []
    for pattern in patterns:
        if not isinstance(pattern, str) or not pattern:
            raise TypeError(f"{what} must contain non-empty strings")
        regex = "".join(".*" if c == "*" else "." if c == "?" else re.escape(c) for c in pattern)
        compiled.append(re.compile(regex))
    return tuple(compiled)


def _matches(patterns: tuple[re.Pattern[str], ...], tool: str) -> bool:
    return any(p.fullmatch(tool) for p in patterns)


def _env(name: str) -> str:
    value = os.environ.get(name)
    if not value:
        raise ValueError(f"environment variable {name} is not set")
    return value


@dataclass(frozen=True, slots=True)
class _Caller:
    id: str | None
    roles: tuple[str, ...]


class ApprovalGate:
    """Human approval for risky tool calls.

    As a **gate** it returns ``ask`` for the tools in ``require``. As an **approver**
    (tooljigi calls its ``approve``) it sends an :class:`ApprovalRequest` to the
    channel and waits for an answer until ``timeout``. An approval is valid only if:

    * it arrives before the request expires,
    * the approver is not the caller (unless ``allow_self_approval``),
    * the approver has one of ``approver_roles`` (when set),
    * re-authentication passes, for tools in ``reauth_tools``.

    Every outcome goes to ``on_record``; a granted approval carries an HMAC-signed token.
    If ``on_record`` fails, the approval is refused (no evidence, no run).

    Waiting requests live in ``store``: this process by default. With several processes (web
    server workers), pass :class:`~tool_approve.SQLitePendingStore` (``pending_store = "path"``
    in ``[approve]``) so that an answer delivered to any process reaches the one waiting, and
    set ``token_key`` so every process signs with the same key. Inside an event loop, waiting
    for a human holds no thread.
    """

    name = "approve"
    config_section = "approve"

    def __init__(
        self,
        channel: Channel | None = None,
        *,
        require: Iterable[str] = (),
        timeout: float = 300.0,
        approver_roles: Iterable[str] | None = None,
        allow_self_approval: bool = False,
        token_key: bytes | str | None = None,
        reauth: Reauth | None = None,
        reauth_tools: Iterable[str] = (),
        on_record: Recorder | None = None,
        max_pending: int = 100,
        store: PendingStore | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if channel is not None and not callable(getattr(channel, "send", None)):
            raise TypeError("channel needs a send(request) method")
        if timeout <= 0 or max_pending < 1:
            raise ValueError("timeout must be > 0 and max_pending >= 1")
        if reauth is not None and not callable(reauth):
            raise TypeError("reauth must be callable")
        if on_record is not None and not callable(on_record):
            raise TypeError("on_record must be callable")
        if store is not None and not isinstance(store, PendingStore):
            raise TypeError("store must implement add, answer, get, remove and requests")
        self._channel: Channel = channel if channel is not None else ConsoleChannel()
        self._require = _compile(require, "require")
        self._timeout = float(timeout)
        self._approver_roles = None if approver_roles is None else frozenset(_strings(approver_roles))
        self._allow_self = bool(allow_self_approval)
        self._reauth_tools = _compile(reauth_tools, "reauth_tools")
        if self._reauth_tools and reauth is None:
            raise ValueError("reauth_tools needs a reauth= function")
        self._reauth = reauth
        self._on_record = on_record
        self._max_pending = max_pending
        self._clock = clock
        if token_key is None:
            logger.warning("tool_approve: no token_key; approval tokens use a temporary key for this process only")
            self._key = secrets.token_bytes(32)
        else:
            self._key = coerce_key(token_key)
        self._store: PendingStore = store if store is not None else MemoryPendingStore()
        self._caller: _Slot[_Caller | None] = _Slot(None)

    @classmethod
    def from_config(cls, section: Mapping[str, Any], **kwargs: Any) -> ApprovalGate:
        """Build from the ``[approve]`` section of tooljigi.toml. Code-only options go in ``kwargs``."""
        unknown = sorted(set(section) - _SECTION_KEYS)
        if unknown:
            raise ValueError(f"[approve]: unknown key(s) {unknown}; known: {sorted(_SECTION_KEYS)}")
        options: dict[str, Any] = {}
        for key in ("require", "timeout", "approver_roles", "allow_self_approval", "max_pending", "reauth_tools"):
            if key in section:
                options[key] = section[key]
        if "pending_store" in section:
            options["store"] = SQLitePendingStore(section["pending_store"])
        if "token_key_env" in section:
            options["token_key"] = _env(section["token_key_env"])
        kind = section.get("channel", "cli")
        if "channel" not in kwargs:
            if kind == "cli":
                kwargs["channel"] = ConsoleChannel()
            elif kind == "webhook":
                url = section.get("webhook_url")
                if not isinstance(url, str):
                    raise ValueError('[approve]: channel = "webhook" needs webhook_url')
                secret_env = section.get("webhook_secret_env")
                kwargs["channel"] = WebhookChannel(
                    url,
                    secret=_env(secret_env) if secret_env else None,
                    timeout=section.get("webhook_timeout", 10.0),
                    retries=section.get("retries", 3),
                )
            else:
                raise ValueError(f'[approve]: channel must be "cli" or "webhook", got {kind!r}')
        return cls(**options, **kwargs)

    # ------------------------------------------------------------------- gate

    def check(self, ctx: Any) -> dict[str, str] | None:
        """Gate contract: ``ask`` for required tools at call time, otherwise abstain."""
        if getattr(ctx, "phase", "call") == "call" and _matches(self._require, str(getattr(ctx, "tool", ""))):
            return {"verdict": "ask", "reason": "approval_required"}
        return None

    def approve(self, ctx: Any, decision: Any = None) -> bool | Any:
        """Approver contract (tooljigi): ``True`` only for a valid approval.

        Inside a running event loop this returns an awaitable, so waiting for a
        human does not block the loop.
        """
        principal = getattr(ctx, "principal", None)
        caller = _Caller(_optional_str(getattr(principal, "id", None)), _strings(getattr(principal, "roles", ()) or ()))
        tool = str(getattr(ctx, "tool", ""))
        args = getattr(ctx, "args", None) or {}
        reason = str(getattr(decision, "reason", "") or "approval_required")
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            return self._approve_bool(tool, args, caller, reason)
        return self._approve_async(tool, args, caller, reason)

    def _approve_bool(self, tool: str, args: Mapping[str, Any], caller: _Caller, reason: str) -> bool:
        try:
            self._request(tool, args, caller, reason)
        except ApprovalDenied as exc:
            logger.info("tool_approve: %r not approved: %s", tool, exc.reason)
            return False
        return True

    async def _approve_async(self, tool: str, args: Mapping[str, Any], caller: _Caller, reason: str) -> bool:
        try:
            await self._arequest(tool, args, caller, reason)
        except ApprovalDenied as exc:
            logger.info("tool_approve: %r not approved: %s", tool, exc.reason)
            return False
        return True

    # ------------------------------------------------------------ standalone

    def request(
        self,
        tool: str,
        args: Mapping[str, Any] | None = None,
        *,
        principal_id: str | None = None,
        principal_roles: Iterable[str] = (),
        reason: str = "approval_required",
    ) -> Approval:
        """Ask and wait. Returns the :class:`Approval` or raises :class:`ApprovalDenied`."""
        return self._request(tool, args or {}, _Caller(principal_id, _strings(principal_roles)), reason)

    async def arequest(
        self,
        tool: str,
        args: Mapping[str, Any] | None = None,
        *,
        principal_id: str | None = None,
        principal_roles: Iterable[str] = (),
        reason: str = "approval_required",
    ) -> Approval:
        """Like :meth:`request`, without blocking the event loop (and without holding a thread while waiting)."""
        return await self._arequest(tool, args or {}, _Caller(principal_id, _strings(principal_roles)), reason)

    def resolve(self, request_id: str, answer: Answer | Mapping[str, Any]) -> bool:
        """Deliver an answer that came later (a webhook callback, an approval UI).

        Returns False if the request is unknown, expired or already answered.
        """
        return self._store.answer(request_id, Answer.of(answer))

    def pending(self) -> list[ApprovalRequest]:
        """Requests waiting for an answer, oldest first (for an approval UI)."""
        return self._store.requests()

    @contextmanager
    def caller(self, principal_id: str | None, roles: Iterable[str] = ()) -> Iterator[None]:
        """Who is calling, for functions decorated with :meth:`required`."""
        token = self._caller.set(_Caller(principal_id, _strings(roles)))
        try:
            yield
        finally:
            self._caller.reset(token)

    def required(self, func: F | None = None, /, *, name: str | None = None) -> Any:
        """Decorator: the function runs only after an approval. Raises :class:`ApprovalDenied`."""
        if func is None:
            return lambda f: self._wrap(f, name)
        return self._wrap(func, name)

    def _wrap(self, func: F, name: str | None) -> F:
        tool = name if name is not None else getattr(func, "__name__", None)
        if not isinstance(tool, str) or not tool:
            raise ValueError("cannot tell the tool name; pass name=")
        signature = inspect.signature(func)

        def arguments(args: tuple[Any, ...], kwargs: dict[str, Any]) -> dict[str, Any]:
            bound = signature.bind(*args, **kwargs)
            bound.apply_defaults()
            return {k: v for k, v in bound.arguments.items() if k not in ("self", "cls")}

        if inspect.iscoroutinefunction(func):

            @functools.wraps(func)
            async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                caller = self._caller.get() or _Caller(None, ())
                await self._arequest(tool, arguments(args, kwargs), caller, "approval_required")
                return await func(*args, **kwargs)

            return cast(F, async_wrapper)

        @functools.wraps(func)
        def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
            caller = self._caller.get() or _Caller(None, ())
            self._request(tool, arguments(args, kwargs), caller, "approval_required")
            return func(*args, **kwargs)

        return cast(F, sync_wrapper)

    # ------------------------------------------------------------------- core

    def _new_request(self, tool: str, args: Mapping[str, Any], caller: _Caller, reason: str) -> ApprovalRequest:
        now = self._clock()
        return ApprovalRequest(
            id=secrets.token_urlsafe(16),
            tool=tool,
            args=redact(dict(args)),
            args_digest=args_digest(args),
            principal_id=caller.id,
            principal_roles=caller.roles,
            reason=reason,
            created=now,
            expires=now + self._timeout,
        )

    def _request(self, tool: str, args: Mapping[str, Any], caller: _Caller, reason: str) -> Approval:
        request = self._new_request(tool, args, caller, reason)
        try:
            self._deliver(request)
            try:
                self._wait(request)
            finally:
                answer = self._store.remove(request.id)
            approval = self._validate(request, self._answered(request, answer))
        except ApprovalDenied as exc:
            self._record(request, None, exc.reason, None)
            raise
        self._record(request, approval.answer, "approved", approval.token)
        return approval

    async def _arequest(self, tool: str, args: Mapping[str, Any], caller: _Caller, reason: str) -> Approval:
        """The same steps as :meth:`_request`; waiting polls the store instead of holding a thread."""
        request = self._new_request(tool, args, caller, reason)
        try:
            delivery = asyncio.ensure_future(asyncio.to_thread(self._deliver, request))
            try:
                await asyncio.shield(delivery)
            except asyncio.CancelledError:
                # The caller gave up while the request was being sent: once the sending thread is
                # done, withdraw the request, so a later "yes" finds nothing to approve.
                delivery.add_done_callback(lambda _: self._withdraw(request))
                raise
            try:
                while self._store.get(request.id) is None and self._clock() < request.expires:
                    await asyncio.sleep(min(POLL_SECONDS, max(0.0, request.expires - self._clock())))
            finally:
                # Also on cancellation: removed in this thread, at once (an await could be cancelled).
                answer = self._withdraw(request)
            approval = await asyncio.to_thread(self._validate, request, self._answered(request, answer))
        except ApprovalDenied as exc:
            await asyncio.to_thread(self._record, request, None, exc.reason, None)
            raise
        await asyncio.to_thread(self._record, request, approval.answer, "approved", approval.token)
        return approval

    def _withdraw(self, request: ApprovalRequest) -> Answer | None:
        try:
            return self._store.remove(request.id)
        except Exception:
            logger.exception("tool_approve: could not remove request %s from the pending store", request.id)
            return None

    def _deliver(self, request: ApprovalRequest) -> None:
        """Register the request and send it to the channel (which may answer at once)."""
        if not self._store.add(request, self._max_pending):
            raise ApprovalDenied("approval_busy")
        try:
            immediate = self._channel.send(request)
        except Exception:
            self._store.remove(request.id)
            logger.exception("tool_approve: could not deliver the approval request")
            raise ApprovalDenied("approval_unreachable") from None
        if immediate is not None:
            try:
                self.resolve(request.id, immediate)
            except TypeError as exc:
                self._store.remove(request.id)
                raise ApprovalDenied(f"approval_invalid: {exc}") from None

    def _wait(self, request: ApprovalRequest) -> None:
        wait = getattr(self._store, "wait", None)
        if callable(wait):  # an in-process store wakes up as soon as the answer arrives
            wait(request.id, request.expires - self._clock())
            return
        while self._store.get(request.id) is None and self._clock() < request.expires:
            time.sleep(min(POLL_SECONDS, request.expires - self._clock()))

    def _answered(self, request: ApprovalRequest, answer: Answer | None) -> Answer:
        if answer is None or self._clock() > request.expires:
            raise ApprovalDenied("approval_expired")
        return answer

    def _validate(self, request: ApprovalRequest, answer: Answer) -> Approval:
        if not answer.approver:
            raise ApprovalDenied("approval_invalid: no approver")
        if not answer.approved:
            raise ApprovalDenied("approval_denied")
        if not self._allow_self and request.principal_id is not None and answer.approver == request.principal_id:
            raise ApprovalDenied("approval_invalid: self_approval")
        if self._approver_roles is not None and not self._approver_roles.intersection(answer.roles):
            raise ApprovalDenied("approval_invalid: approver_role")
        if self._reauth is not None and (not self._reauth_tools or _matches(self._reauth_tools, request.tool)):
            try:
                ok = self._reauth(request, answer) is True
            except Exception:
                logger.exception("tool_approve: re-authentication failed")
                ok = False
            if not ok:
                raise ApprovalDenied("reauth_failed")
        now = self._clock()
        if now > request.expires:  # re-authentication can take a while: the approval must still be in time
            raise ApprovalDenied("approval_expired")
        claims = {
            "v": 2,
            "rid": request.id,
            "tool": request.tool,
            "args_digest": request.args_digest,
            "sub": request.principal_id,
            "approver": answer.approver,
            "approver_roles": list(answer.roles),
            "iat": now,
            "exp": request.expires,
        }
        return Approval(request, answer, sign_token(claims, self._key))

    def _record(self, request: ApprovalRequest, answer: Answer | None, outcome: str, token: str | None) -> None:
        if self._on_record is None:
            return
        record = {
            "event": "approval",
            "request_id": request.id,
            "tool": request.tool,
            "args_digest": request.args_digest,
            "principal_id": request.principal_id,
            "approved": outcome == "approved",
            "approver": answer.approver if answer else None,
            "approver_roles": list(answer.roles) if answer else [],
            "outcome": outcome,
            "token": token,
        }
        try:
            self._on_record(record)
        except Exception:
            logger.exception("tool_approve: on_record failed")
            if outcome == "approved":
                raise ApprovalDenied("approval_record_failed") from None


def _strings(values: Iterable[object]) -> tuple[str, ...]:
    if isinstance(values, str):
        raise TypeError("roles must be a list of strings")
    out = tuple(values)
    if not all(isinstance(v, str) for v in out):
        raise TypeError("roles must be a list of strings")
    return cast(tuple[str, ...], out)


def _optional_str(value: object) -> str | None:
    return value if isinstance(value, str) and value else None
