"""Re-review fixes: cancelled waits, late re-authentication, webhook retries and redirects, digests."""

from __future__ import annotations

import asyncio
import http.server
import socket
import threading
import time
from collections.abc import Iterator
from typing import Any, ClassVar

import pytest

from tool_approve import (
    Answer,
    ApprovalDenied,
    ApprovalGate,
    FunctionChannel,
    TokenError,
    WebhookChannel,
    args_digest,
    sign_token,
    verify_token,
)
from tool_approve.channels import _retryable
from tool_approve.model import ApprovalRequest

KEY = "k" * 32


# ------------------------------------------------- AP1: a cancelled wait leaves nothing behind


def test_a_cancelled_wait_withdraws_the_request() -> None:
    records: list[dict[str, Any]] = []
    gate = ApprovalGate(FunctionChannel(lambda request: None), token_key=KEY, on_record=records.append)

    async def main() -> None:
        task = asyncio.create_task(gate.arequest("delete_user", {"id": 7}, principal_id="alice"))
        while not gate.pending():
            await asyncio.sleep(0.01)
        request_id = gate.pending()[0].id
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert gate.pending() == []
        # a human answers later: nothing to approve, nothing recorded as approved
        assert gate.resolve(request_id, Answer(True, "kim")) is False

    asyncio.run(main())
    assert all(r["outcome"] != "approved" for r in records)


def test_cancelled_while_the_request_is_being_sent() -> None:
    sending = threading.Event()
    release = threading.Event()

    def slow_channel(request: ApprovalRequest) -> None:
        sending.set()
        release.wait(5)

    gate = ApprovalGate(FunctionChannel(slow_channel), token_key=KEY)

    async def main() -> None:
        task = asyncio.create_task(gate.arequest("delete_user", {"id": 7}))
        while not sending.is_set():
            await asyncio.sleep(0.01)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert len(gate.pending()) == 1  # the sending thread is still running
        release.set()
        for _ in range(200):
            if not gate.pending():
                break
            await asyncio.sleep(0.01)
        assert gate.pending() == []  # withdrawn as soon as the send finished

    asyncio.run(main())


def test_a_store_that_fails_to_remove_is_logged(caplog: pytest.LogCaptureFixture) -> None:
    gate = ApprovalGate(FunctionChannel(lambda request: {"approved": True, "approver": "kim"}), token_key=KEY)

    def broken(request_id: str) -> None:
        raise OSError("disk")

    gate._store.remove = broken  # type: ignore[method-assign]
    with pytest.raises(ApprovalDenied, match="approval_expired"):
        asyncio.run(gate.arequest("delete_user", {}))
    assert "could not remove" in caplog.text


# --------------------------------------------- AP2: an approval must still be valid after reauth


def test_slow_reauthentication_cannot_outlive_the_request() -> None:
    now = [1000.0]

    def reauth(request: ApprovalRequest, answer: Answer) -> bool:
        now[0] += 120  # the approver took two minutes to re-authenticate
        return True

    gate = ApprovalGate(
        FunctionChannel(lambda request: {"approved": True, "approver": "kim"}),
        token_key=KEY,
        timeout=60,
        reauth=reauth,
        clock=lambda: now[0],
    )
    with pytest.raises(ApprovalDenied, match="approval_expired"):
        gate.request("delete_user", {}, principal_id="alice")


def test_token_issued_before_it_expires() -> None:
    gate = ApprovalGate(FunctionChannel(lambda request: {"approved": True, "approver": "kim"}), token_key=KEY)
    claims = verify_token(gate.request("t", {"a": 1}).token, KEY, tool="t", args={"a": 1})
    assert claims["v"] == 2 and claims["iat"] <= claims["exp"]


# ------------------------------------------------------- AP3: webhook redirects and retries


class Handler(http.server.BaseHTTPRequestHandler):
    plan: ClassVar[list[tuple[int, dict[str, str], bytes]]] = []
    hits: ClassVar[list[dict[str, str]]] = []

    def respond(self) -> None:
        Handler.hits.append(dict(self.headers))
        status, headers, body = Handler.plan.pop(0) if Handler.plan else (200, {}, b"")
        self.send_response(status)
        for name, value in headers.items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:
        self.rfile.read(int(self.headers["Content-Length"]))
        self.respond()

    do_GET = respond

    def log_message(self, *args: Any) -> None:
        pass


@pytest.fixture
def server() -> Iterator[str]:
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    Handler.plan.clear()
    Handler.hits.clear()
    yield f"http://127.0.0.1:{httpd.server_address[1]}"
    httpd.shutdown()
    httpd.server_close()


def request(**over: Any) -> ApprovalRequest:
    fields: dict[str, Any] = {
        "id": "r1",
        "tool": "delete_user",
        "args": {},
        "args_digest": args_digest({}),
        "principal_id": "alice",
        "principal_roles": (),
        "reason": "risky",
        "created": 0.0,
        "expires": 1e12,
    }
    return ApprovalRequest(**{**fields, **over})


def test_webhook_does_not_follow_redirects(server: str) -> None:
    """A redirect could lead to an address the URL check refuses, whose answer would approve."""
    yes = b'{"approved": true, "approver": "kim"}'
    Handler.plan[:] = [(302, {"Location": f"{server}/internal"}, b""), (200, {}, yes)]
    hook = WebhookChannel(f"{server}/hook", retries=3, sleep=lambda s: None)
    with pytest.raises(OSError, match="302"):
        hook.send(request())
    assert len(Handler.hits) == 1  # neither followed nor retried


def test_webhook_retries_only_when_the_request_did_not_land(server: str) -> None:
    hook = WebhookChannel(f"{server}/hook", retries=3, sleep=lambda s: None)
    Handler.plan[:] = [(400, {}, b"bad")]
    with pytest.raises(OSError, match="400"):
        hook.send(request())
    assert len(Handler.hits) == 1
    Handler.hits.clear()
    Handler.plan[:] = [(503, {}, b""), (429, {}, b""), (200, {}, b'{"approved": true, "approver": "kim"}')]
    assert hook.send(request(id="r2")) == Answer(True, "kim")
    assert len(Handler.hits) == 3 and {h["Idempotency-Key"] for h in Handler.hits} == {"r2"}


def test_webhook_read_timeout_is_not_retried() -> None:
    """The server got the request but answers slowly: sending it again would ask twice."""
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen()
    accepted: list[socket.socket] = []

    def accept() -> None:
        while True:
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            accepted.append(conn)  # read nothing, answer nothing

    threading.Thread(target=accept, daemon=True).start()
    port = listener.getsockname()[1]
    hook = WebhookChannel(f"http://127.0.0.1:{port}/x", retries=3, timeout=0.3, sleep=lambda s: None)
    started = time.perf_counter()
    with pytest.raises(OSError):
        hook.send(request())
    assert len(accepted) == 1 and time.perf_counter() - started < 3
    listener.close()
    for conn in accepted:
        conn.close()


def test_retryable() -> None:
    import urllib.error

    assert _retryable(urllib.error.URLError("refused"))
    for code, retry in ((500, True), (502, True), (429, True), (404, False), (401, False)):
        error = urllib.error.HTTPError("u", code, "x", {}, None)  # type: ignore[arg-type]
        try:
            assert _retryable(error) is retry
        finally:
            error.close()  # Python 3.14 warns about an HTTPError left to the GC


# ------------------------------------------------------------- AP4: tokens and digests


def test_a_truncated_signature_is_a_token_error() -> None:
    body, sig = sign_token({"tool": "t"}, KEY).split(".")
    with pytest.raises(TokenError, match="base64url"):
        verify_token(f"{body}.{sig[:1]}", KEY)


@pytest.mark.parametrize(
    ("first", "second"),
    [
        ({"a": b"x"}, {"a": "b'x'"}),
        ({"a": (1, 2)}, {"a": [1, 2]}),
        ({"a": 1}, {"a": 1.0}),
        ({"a": 1}, {"a": True}),
        ({"a": None}, {"a": "None"}),
        ({1: "x"}, {"1": "x"}),
        ({"a": {1, 2}}, {"a": [1, 2]}),
    ],
)
def test_digests_keep_types_apart(first: dict[Any, Any], second: dict[Any, Any]) -> None:
    assert args_digest(first) != args_digest(second)


def test_digest_is_stable_and_order_free() -> None:
    assert args_digest({"a": {3, 1, 2}, "b": {"y": 1, "x": 2}}) == args_digest({"b": {"x": 2, "y": 1}, "a": {2, 3, 1}})
    assert args_digest({"a": bytearray(b"x")}) == args_digest({"a": b"x"})

    class Thing:
        def __repr__(self) -> str:
            return "Thing()"

    assert args_digest({"t": Thing()}) == args_digest({"t": Thing()})
    deep: Any = 1
    for _ in range(60):
        deep = [deep]
    with pytest.raises(ValueError, match="deeply"):
        args_digest({"d": deep})


def test_console_approver_is_not_an_app_user(monkeypatch: pytest.MonkeyPatch) -> None:
    import io

    import tool_approve.channels as channels
    from tool_approve import ConsoleChannel

    monkeypatch.setattr(channels.getpass, "getuser", lambda: "alice")
    console = ConsoleChannel(prompt=lambda text: "y", out=io.StringIO())
    gate = ApprovalGate(console, token_key=KEY)
    assert gate.request("t", {}, principal_id="alice").answer.approver == "console:alice"
