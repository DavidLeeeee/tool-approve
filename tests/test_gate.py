from __future__ import annotations

import asyncio
import functools
import inspect
import logging
import threading
import time
from dataclasses import dataclass, field
from typing import Any

import pytest

from tool_approve import (
    Answer,
    ApprovalDenied,
    ApprovalGate,
    ApprovalRequest,
    ConsoleChannel,
    FunctionChannel,
    WebhookChannel,
    verify_token,
)

KEY = "k" * 32


@dataclass
class Principal:
    id: str | None = "alice"
    roles: tuple[str, ...] = ("viewer",)


@dataclass
class Ctx:
    tool: str = "delete_user"
    args: Any = field(default_factory=lambda: {"user_id": "7"})
    principal: Any = field(default_factory=Principal)
    phase: str = "call"


@dataclass
class Decision:
    reason: str = "risky"


def answering(answer: object) -> FunctionChannel:
    return FunctionChannel(lambda request: answer)  # type: ignore[arg-type,return-value]


def gate(answer: object = None, **kwargs: Any) -> ApprovalGate:
    kwargs.setdefault("token_key", KEY)
    channel = kwargs.pop("channel", None) or answering(answer)
    return ApprovalGate(channel, **kwargs)


def denied(g: ApprovalGate, **kwargs: Any) -> str:
    with pytest.raises(ApprovalDenied) as info:
        g.request("delete_user", {"user_id": "7"}, principal_id="alice", **kwargs)
    return info.value.reason


def test_gate_asks_for_required_tools() -> None:
    g = gate(require=["delete_*", "refund"])
    assert g.check(Ctx()) == {"verdict": "ask", "reason": "approval_required"}
    assert g.check(Ctx(tool="refund")) is not None
    assert g.check(Ctx(tool="refunds")) is None
    assert g.check(Ctx(phase="list")) is None
    assert g.name == "approve" and g.config_section == "approve"


def test_approval_with_signed_token() -> None:
    records: list[dict[str, Any]] = []
    g = gate({"approved": True, "approver": "kim", "roles": ["manager"]}, on_record=records.append)
    approval = g.request("delete_user", {"user_id": "7", "token": "secret"}, principal_id="alice")
    assert approval.answer == Answer(True, "kim", ("manager",))
    assert approval.request.args == {"user_id": "7", "token": "[REDACTED]"}
    claims = verify_token(approval.token, KEY, tool="delete_user", args={"user_id": "7", "token": "secret"})
    assert claims["approver"] == "kim" and claims["sub"] == "alice" and claims["rid"] == approval.request.id
    assert records[0]["outcome"] == "approved" and records[0]["token"] == approval.token
    assert g.pending() == []


def test_refusals() -> None:
    assert denied(gate(Answer(False, "kim"))) == "approval_denied"
    assert denied(gate(Answer(True, ""))) == "approval_invalid: no approver"
    assert denied(gate(Answer(True, "alice"))) == "approval_invalid: self_approval"
    assert gate(Answer(True, "alice"), allow_self_approval=True).request("t", principal_id="alice")
    assert gate(Answer(True, "x")).request("t")  # anonymous caller: nothing to compare
    roles = gate(Answer(True, "kim", ("viewer",)), approver_roles=["manager"])
    assert denied(roles) == "approval_invalid: approver_role"
    assert denied(gate({"approved": "yes"})).startswith("approval_invalid:")


def test_channel_failure_is_unreachable(caplog: pytest.LogCaptureFixture) -> None:
    def broken(request: ApprovalRequest) -> None:
        raise ConnectionError("down")

    assert denied(gate(channel=FunctionChannel(broken))) == "approval_unreachable"
    assert "could not deliver" in caplog.text


def test_reauth() -> None:
    calls: list[str] = []

    def reauth(request: ApprovalRequest, answer: Answer) -> bool:
        calls.append(request.tool)
        return answer.approver == "kim"

    ok = gate(Answer(True, "kim"), reauth=reauth, reauth_tools=["delete_*"])
    ok.request("delete_user", principal_id="alice")
    ok.request("get_user", principal_id="alice")
    assert calls == ["delete_user"]
    assert denied(gate(Answer(True, "lee"), reauth=reauth)) == "reauth_failed"

    def boom(request: ApprovalRequest, answer: Answer) -> bool:
        raise RuntimeError("passkey service down")

    assert denied(gate(Answer(True, "kim"), reauth=boom)) == "reauth_failed"
    with pytest.raises(ValueError, match="reauth="):
        gate(reauth_tools=["x"])


def test_expiry_and_late_answers() -> None:
    g = gate(None, timeout=0.05)
    assert denied(g) == "approval_expired"

    now = [1000.0]
    slow = ApprovalGate(
        FunctionChannel(lambda r: now.__setitem__(0, 2000.0) or Answer(True, "kim")),  # type: ignore[func-returns-value]
        token_key=KEY,
        clock=lambda: now[0],
    )
    assert denied(slow) == "approval_expired"


def test_resolve_from_another_thread() -> None:
    g = gate(None, timeout=5)
    seen: list[ApprovalRequest] = []

    def answer_later() -> None:
        while not g.pending():
            time.sleep(0.005)
        request = g.pending()[0]
        seen.append(request)
        assert g.resolve(request.id, {"approved": True, "approver": "kim"})
        assert not g.resolve(request.id, Answer(True, "kim"))

    worker = threading.Thread(target=answer_later)
    worker.start()
    approval = g.request("delete_user", principal_id="alice")
    worker.join()
    assert approval.request.id == seen[0].id
    assert not g.resolve("unknown", Answer(True, "kim"))


def test_max_pending() -> None:
    g = gate(None, timeout=5, max_pending=1)
    results: list[str] = []
    worker = threading.Thread(target=lambda: results.append(denied(g)))
    worker.start()
    while not g.pending():
        time.sleep(0.005)
    assert denied(g) == "approval_busy"
    g.resolve(g.pending()[0].id, Answer(False, "kim"))
    worker.join()
    assert results == ["approval_denied"]


def test_record_failures(caplog: pytest.LogCaptureFixture) -> None:
    def broken(record: dict[str, Any]) -> None:
        raise OSError("disk full")

    assert denied(gate(Answer(True, "kim"), on_record=broken)) == "approval_record_failed"
    assert denied(gate(Answer(False, "kim"), on_record=broken)) == "approval_denied"
    assert "on_record failed" in caplog.text


def test_approver_contract_sync_and_async(caplog: pytest.LogCaptureFixture) -> None:
    yes = gate(Answer(True, "kim"))
    assert yes.approve(Ctx(), Decision()) is True
    no = gate(Answer(False, "kim"))
    with caplog.at_level(logging.INFO, "tool_approve"):
        assert no.approve(Ctx(args=None, principal=None)) is False
    assert "not approved: approval_denied" in caplog.text

    async def in_loop() -> None:
        pending = yes.approve(Ctx(principal=Principal(roles=())), Decision())
        assert inspect.isawaitable(pending)
        assert await pending is True
        approval = await yes.arequest("t", {"a": 1}, principal_id="bob", principal_roles=["x"])
        assert approval.answer.approver == "kim"

    asyncio.run(in_loop())


def test_required_decorator() -> None:
    g = gate(Answer(True, "kim"))
    ran: list[str] = []

    class Service:
        @g.required(name="svc.delete")
        def delete(self, user_id: str, hard: bool = False) -> str:
            ran.append(user_id)
            return "deleted"

    with g.caller("alice", ["viewer"]):
        assert Service().delete("7") == "deleted"

    blocked = gate(Answer(True, "alice"))

    @blocked.required
    def wipe() -> None:
        ran.append("wipe")

    with blocked.caller("alice"), pytest.raises(ApprovalDenied):
        wipe()

    @g.required
    async def drop(table: str) -> str:
        return table

    async def run() -> None:
        assert await drop("t") == "t"

    asyncio.run(run())
    assert ran == ["7"]
    with pytest.raises(ValueError, match="name="):
        g.required(functools.partial(print))


def test_from_config(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("APPROVE_KEY", KEY)
    monkeypatch.setenv("HOOK_SECRET", "s")
    cli = ApprovalGate.from_config({"require": ["delete_*"], "token_key_env": "APPROVE_KEY", "timeout": 60})
    assert isinstance(cli._channel, ConsoleChannel) and cli.check(Ctx()) is not None
    hook = ApprovalGate.from_config(
        {
            "channel": "webhook",
            "webhook_url": "https://approvals.example.com/hook",
            "webhook_secret_env": "HOOK_SECRET",
            "retries": 1,
            "approver_roles": ["manager"],
            "token_key_env": "APPROVE_KEY",
        }
    )
    assert isinstance(hook._channel, WebhookChannel)
    plain = ApprovalGate.from_config(
        {"channel": "webhook", "webhook_url": "https://a.example.com"}, token_key=KEY, channel=answering(None)
    )
    assert isinstance(plain._channel, FunctionChannel)
    assert isinstance(
        ApprovalGate.from_config(
            {"channel": "webhook", "webhook_url": "https://a.example.com"}, token_key=KEY
        )._channel,
        WebhookChannel,
    )
    for section, message in (
        ({"requires": []}, "unknown key"),
        ({"channel": "sms"}, "cli"),
        ({"channel": "webhook"}, "webhook_url"),
        ({"token_key_env": "MISSING_ENV"}, "MISSING_ENV"),
    ):
        monkeypatch.delenv("MISSING_ENV", raising=False)
        with pytest.raises(ValueError, match=message):
            ApprovalGate.from_config(section)


def test_constructor_validation(caplog: pytest.LogCaptureFixture) -> None:
    with pytest.raises(TypeError, match="send"):
        ApprovalGate(object())  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="timeout"):
        gate(timeout=0)
    with pytest.raises(TypeError, match="reauth"):
        gate(reauth="x")
    with pytest.raises(TypeError, match="on_record"):
        gate(on_record="x")
    with pytest.raises(TypeError, match="require"):
        gate(require="delete_*")
    with pytest.raises(TypeError, match="non-empty"):
        gate(require=[""])
    for roles in ("manager", [1]):
        with pytest.raises(TypeError, match="roles"):
            gate(approver_roles=roles)
    with caplog.at_level(logging.WARNING, "tool_approve"):
        ApprovalGate(answering(None))
    assert "temporary key" in caplog.text


def test_callers_of_two_gates_are_independent() -> None:
    a = gate(Answer(True, "alice"))
    b = gate(Answer(True, "alice"))

    @a.required
    def fa() -> str:
        return "a"

    @b.required
    def fb() -> str:
        return "b"

    with a.caller("bob"), b.caller("alice"):
        assert fa() == "a"  # bob's call, approved by alice
        with pytest.raises(ApprovalDenied):
            fb()  # alice cannot approve her own call
