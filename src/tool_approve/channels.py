"""How approval requests reach a human: the terminal, a webhook, or your own function."""

from __future__ import annotations

import getpass
import hashlib
import hmac
import json
import logging
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterable, Mapping
from typing import IO, Any, Protocol, runtime_checkable

from tool_approve.model import Answer, ApprovalRequest

logger = logging.getLogger("tool_approve")
_LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
MAX_RESPONSE = 64 * 1024
_RETRY_STATUS = frozenset({429, 500, 502, 503, 504})


class _NoRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None  # urllib then raises HTTPError for the 3xx answer


_OPENER = urllib.request.build_opener(_NoRedirects())


def _retryable(exc: urllib.error.URLError) -> bool:
    """Only failures where the request surely did not arrive, or the server asks to retry."""
    if isinstance(exc, urllib.error.HTTPError):
        return exc.code in _RETRY_STATUS
    return True  # connection refused, name not found, connect timeout


@runtime_checkable
class Channel(Protocol):
    """Delivers a request. Returns the answer now, or ``None`` if it will come later through ``resolve``."""

    def send(self, request: ApprovalRequest) -> Answer | Mapping[str, Any] | None: ...


class ConsoleChannel:
    """Asks in the terminal. For local development and CLI agents.

    The approver is ``console:<operating-system user>`` unless you name one.
    """

    def __init__(
        self,
        *,
        approver: str | None = None,
        roles: Iterable[str] = (),
        prompt: Callable[[str], str] = input,
        out: IO[str] | None = None,
    ) -> None:
        self.approver = approver
        self.roles = tuple(roles)
        self._prompt = prompt
        self._out = out

    def send(self, request: ApprovalRequest) -> Answer:
        """Ask in the terminal. The approver id is ``console:<os user>`` unless you named one: the
        person at the terminal is not the same id as an app user, so self-approval rules apply to
        app users only."""
        out = self._out if self._out is not None else sys.stderr
        who = request.principal_id or "unknown caller"
        print(f"\n[tool-approve] {who} wants to run {request.tool!r} ({request.reason})", file=out)
        print(f"  arguments: {json.dumps(dict(request.args), ensure_ascii=False, sort_keys=True)}", file=out)
        print(f"  expires in {max(0, round(request.expires - time.time()))}s", file=out)
        reply = self._prompt("Approve? [y/N]: ")
        approver = self.approver or f"console:{getpass.getuser()}"
        return Answer(reply.strip().lower() in ("y", "yes"), approver, self.roles)


class FunctionChannel:
    """Calls ``send(request)``. Return an answer, or ``None`` and call ``Approvals.resolve`` later."""

    def __init__(self, send: Callable[[ApprovalRequest], Answer | Mapping[str, Any] | None]) -> None:
        if not callable(send):
            raise TypeError("send must be callable")
        self._send = send

    def send(self, request: ApprovalRequest) -> Answer | Mapping[str, Any] | None:
        return self._send(request)


class WebhookChannel:
    """POSTs the request as JSON (with retries).

    * ``secret`` signs the body: header ``X-Tool-Approve-Signature: sha256=<hex HMAC>``.
    * If the response body is an answer (``{"approved": ..., "approver": ...}``) it is used at once;
      otherwise the answer comes later through ``Approvals.resolve``.
    * Only ``https://`` URLs, except ``http://localhost`` for development. Redirects are not
      followed (a redirect could lead to an address the URL check refuses).
    * Retries only when the request surely did not arrive or the server asks for it: connection
      failures, HTTP 429 and 5xx. A 4xx answer or a timeout while reading the response is not
      retried (the request may have arrived). Every attempt carries ``Idempotency-Key: <request id>``.
    """

    def __init__(
        self,
        url: str,
        *,
        secret: bytes | str | None = None,
        timeout: float = 10.0,
        retries: int = 3,
        backoff: float = 1.0,
        headers: Mapping[str, str] | None = None,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        parts = urllib.parse.urlsplit(url)
        local = parts.scheme == "http" and parts.hostname in _LOCAL_HOSTS
        if not parts.hostname or not (parts.scheme == "https" or local):
            raise ValueError("webhook url must be https:// (http:// only for localhost)")
        if retries < 0 or timeout <= 0 or backoff < 0:
            raise ValueError("retries and backoff must be >= 0 and timeout > 0")
        self.url = url
        self._secret = secret.encode() if isinstance(secret, str) else secret
        self._timeout = timeout
        self._retries = retries
        self._backoff = backoff
        self._headers = dict(headers or {})
        self._sleep = sleep

    def _post(self, body: bytes, request_id: str) -> bytes:
        headers = {
            "Content-Type": "application/json",
            "User-Agent": "tool-approve",
            **self._headers,
            "Idempotency-Key": request_id,
        }
        if self._secret:
            mac = hmac.new(self._secret, body, hashlib.sha256).hexdigest()
            headers["X-Tool-Approve-Signature"] = f"sha256={mac}"
        req = urllib.request.Request(self.url, data=body, headers=headers, method="POST")  # noqa: S310 - scheme checked
        try:
            with _OPENER.open(req, timeout=self._timeout) as response:
                data: bytes = response.read(MAX_RESPONSE + 1)
        except urllib.error.HTTPError as exc:
            exc.close()  # an HTTPError holds the response body open; Python 3.14 warns if it is left to the GC
            raise
        return data

    def send(self, request: ApprovalRequest) -> Answer | None:
        body = json.dumps(request.to_json(), ensure_ascii=False, sort_keys=True).encode()
        attempt = 0
        while True:
            try:
                data = self._post(body, request.id)
                break
            except urllib.error.URLError as exc:
                if attempt >= self._retries or not _retryable(exc):
                    raise
                logger.warning("tool_approve: webhook failed (%s); retry %d/%d", exc, attempt + 1, self._retries)
                self._sleep(self._backoff * (2**attempt))
                attempt += 1
        if not data.strip() or len(data) > MAX_RESPONSE:
            return None
        try:
            reply = json.loads(data)
        except ValueError:
            return None
        if isinstance(reply, Mapping) and "approved" in reply:
            return Answer.of(reply)
        return None
