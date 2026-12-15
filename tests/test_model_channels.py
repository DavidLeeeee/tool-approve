from __future__ import annotations

import hashlib
import hmac
import http.server
import io
import json
import socket
import threading
from collections.abc import Iterator
from typing import Any, ClassVar

import pytest

import tool_approve.channels as channels
from tool_approve import (
    Answer,
    ApprovalRequest,
    ConsoleChannel,
    FunctionChannel,
    TokenError,
    WebhookChannel,
    args_digest,
    sign_token,
    verify_token,
)
from tool_approve.cli import main
from tool_approve.model import redact

KEY = "k" * 32


def make_request(**over: Any) -> ApprovalRequest:
    fields: dict[str, Any] = {
        "id": "r1",
        "tool": "delete_user",
        "args": {"user_id": "7"},
        "args_digest": args_digest({"user_id": "7"}),
        "principal_id": "alice",
        "principal_roles": ("viewer",),
        "reason": "approval_required",
        "created": 1000.0,
        "expires": 1300.0,
    }
    fields.update(over)
    return ApprovalRequest(**fields)


# ------------------------------------------------------------------ answers


def test_answer_of() -> None:
    a = Answer(True, "kim")
    assert Answer.of(a) is a
    assert Answer.of({"approved": False, "approver": "kim", "roles": ["m"], "comment": "no"}) == Answer(
        False, "kim", ("m",), "no"
    )
    bad: list[object] = [
        "yes",
        {"approved": "yes", "approver": "kim"},
        {"approved": True, "approver": 3},
        {"approved": True, "approver": "kim", "roles": "m"},
        {"approved": True, "approver": "kim", "roles": [1]},
        {"approved": True, "approver": "kim", "comment": 3},
    ]
    for value in bad:
        with pytest.raises(TypeError):
            Answer.of(value)


def test_redact_and_digest() -> None:
    class Thing:
        pass

    value = {"user": "u", "API_KEY": "x", "deep": [{"password": "p"}], 3: Thing(), "t": (1, 2.5, None, True)}
    assert redact(value) == {
        "user": "u",
        "API_KEY": "[REDACTED]",
        "deep": [{"password": "[REDACTED]"}],
        "3": "<Thing>",
        "t": [1, 2.5, None, True],
    }
    nested: Any = 1
    for _ in range(25):
        nested = [nested]
    assert "<too deep>" in json.dumps(redact(nested))
    assert args_digest({"a": 1, "b": 2}) == args_digest({"b": 2, "a": 1}) != args_digest({"a": 2, "b": 1})
    assert args_digest(None) == args_digest({})


# ------------------------------------------------------------------- tokens


def test_tokens() -> None:
    claims = {"tool": "delete_user", "args_digest": args_digest({"user_id": "7"}), "exp": 2000}
    token = sign_token(claims, KEY)
    assert verify_token(token, KEY) == claims
    assert verify_token(token, KEY.encode(), tool="delete_user", args={"user_id": "7"}, at=1999)["exp"] == 2000
    problems = {
        "not-a-token": "look like",
        token + "x": "bad signature",
        token.split(".")[0] + ".%%": "base64url",
    }
    for bad, message in problems.items():
        with pytest.raises(TokenError, match=message):
            verify_token(bad, KEY)
    with pytest.raises(TokenError, match="bad signature"):
        verify_token(token, "x" * 32)
    with pytest.raises(TokenError, match="another tool"):
        verify_token(token, KEY, tool="other")
    with pytest.raises(TokenError, match="other arguments"):
        verify_token(token, KEY, args={"user_id": "8"})
    with pytest.raises(TokenError, match="expired"):
        verify_token(token, KEY, at=2001)
    not_json = channels.json  # keep import used
    assert not_json is json


def test_token_claims_must_be_an_object() -> None:
    from tool_approve.model import _b64, _mac

    for body in (b"[1]", b"{not json"):
        encoded = _b64(body)
        token = f"{encoded}.{_b64(_mac(KEY.encode(), encoded))}"
        with pytest.raises(TokenError, match="claims"):
            verify_token(token, KEY)


def test_keys() -> None:
    with pytest.raises(ValueError, match="at least 16"):
        sign_token({}, "short")
    with pytest.raises(TypeError):
        sign_token({}, 5)  # type: ignore[arg-type]


def test_cli(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    token = sign_token({"tool": "t"}, KEY)
    monkeypatch.setenv("K", KEY)
    assert main(["verify-token", token, "--key-env", "K", "--tool", "t"]) == 0
    assert '"tool": "t"' in capsys.readouterr().out
    assert main(["verify-token", token + "x", "--key-env", "K"]) == 1
    monkeypatch.setenv("SHORT", "short")
    assert main(["verify-token", token, "--key-env", "SHORT"]) == 1
    monkeypatch.delenv("NOPE", raising=False)
    assert main(["verify-token", token, "--key-env", "NOPE"]) == 2
    with pytest.raises(SystemExit):
        main(["--version"])


# ----------------------------------------------------------------- channels


def test_console_channel(monkeypatch: pytest.MonkeyPatch) -> None:
    out = io.StringIO()
    yes = ConsoleChannel(approver="kim", roles=["manager"], prompt=lambda text: " Yes ", out=out)
    assert yes.send(make_request(expires=0.0)) == Answer(True, "kim", ("manager",))
    assert "alice wants to run 'delete_user'" in out.getvalue() and '"user_id": "7"' in out.getvalue()
    monkeypatch.setattr(channels.getpass, "getuser", lambda: "osuser")
    no = ConsoleChannel(prompt=lambda text: "")
    monkeypatch.setattr(channels.sys, "stderr", io.StringIO())
    assert no.send(make_request(principal_id=None)) == Answer(False, "console:osuser", ())


def test_function_channel() -> None:
    assert FunctionChannel(lambda r: None).send(make_request()) is None
    with pytest.raises(TypeError):
        FunctionChannel("x")  # type: ignore[arg-type]


def test_webhook_validation() -> None:
    for url in ("http://example.com/hook", "ftp://x", "https://", "file:///etc/passwd"):
        with pytest.raises(ValueError, match="https"):
            WebhookChannel(url)
    with pytest.raises(ValueError, match="retries"):
        WebhookChannel("https://example.com", retries=-1)
    WebhookChannel("http://localhost:9/x")


class Handler(http.server.BaseHTTPRequestHandler):
    replies: ClassVar[list[bytes]] = []
    seen: ClassVar[list[tuple[dict[str, str], bytes]]] = []

    def do_POST(self) -> None:
        body = self.rfile.read(int(self.headers["Content-Length"]))
        Handler.seen.append((dict(self.headers), body))
        reply = Handler.replies.pop(0)
        self.send_response(200)
        self.send_header("Content-Length", str(len(reply)))
        self.end_headers()
        self.wfile.write(reply)

    def log_message(self, *args: Any) -> None:
        pass


@pytest.fixture
def server() -> Iterator[str]:
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    Handler.seen.clear()
    yield f"http://127.0.0.1:{httpd.server_address[1]}/hook"
    httpd.shutdown()
    httpd.server_close()


def test_webhook_answers(server: str, monkeypatch: pytest.MonkeyPatch) -> None:
    Handler.replies[:] = [
        json.dumps({"approved": True, "approver": "kim", "roles": ["manager"]}).encode(),
        b"",
        b"not json",
        b'{"queued": true}',
    ]
    hook = WebhookChannel(server, secret="s3cret", headers={"X-Team": "ops"})
    assert hook.send(make_request()) == Answer(True, "kim", ("manager",))
    headers, body = Handler.seen[0]
    expected = hmac.new(b"s3cret", body, hashlib.sha256).hexdigest()
    assert headers["X-Tool-Approve-Signature"] == f"sha256={expected}" and headers["X-Team"] == "ops"
    assert json.loads(body)["type"] == "tool_approval_request"
    assert hook.send(make_request()) is None
    assert hook.send(make_request()) is None
    assert WebhookChannel(server).send(make_request()) is None
    assert "X-Tool-Approve-Signature" not in Handler.seen[-1][0]
    monkeypatch.setattr(channels, "MAX_RESPONSE", 4)
    Handler.replies[:] = [b'{"approved": true}']
    assert hook.send(make_request()) is None


def test_webhook_retries_then_fails() -> None:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    slept: list[float] = []
    hook = WebhookChannel(f"http://127.0.0.1:{port}/x", retries=2, backoff=0.5, timeout=1, sleep=slept.append)
    with pytest.raises(OSError):
        hook.send(make_request())
    assert slept == [0.5, 1.0]
