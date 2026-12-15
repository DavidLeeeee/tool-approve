"""1.0: pending stores (one process, several processes) and waiting without a thread."""

from __future__ import annotations

import asyncio
import multiprocessing
import time
from pathlib import Path
from typing import Any

import pytest

from tool_approve import (
    Answer,
    ApprovalDenied,
    ApprovalGate,
    ApprovalRequest,
    FunctionChannel,
    MemoryPendingStore,
    PendingStore,
    SQLitePendingStore,
)

KEY = "k" * 32


def request(rid: str = "r1", expires: float | None = None) -> ApprovalRequest:
    now = time.time()
    return ApprovalRequest(
        rid, "delete_user", {"id": "7"}, "d", "alice", ("viewer",), "risky", now, expires or now + 60
    )


@pytest.mark.parametrize("kind", ["memory", "sqlite"])
def test_store_contract(kind: str, tmp_path: Path) -> None:
    store: Any = MemoryPendingStore() if kind == "memory" else SQLitePendingStore(tmp_path / "p.sqlite")
    assert isinstance(store, PendingStore)
    assert store.add(request("a"), limit=2) and store.add(request("b"), limit=2)
    assert not store.add(request("c"), limit=2)
    assert [r.id for r in store.requests()] == ["a", "b"]
    assert store.get("a") is None
    yes = Answer(True, "kim", ("manager",), "ok")
    assert store.answer("a", yes) and not store.answer("a", Answer(False, "lee")) and not store.answer("zz", yes)
    assert store.get("a") == yes
    assert [r.id for r in store.requests()] == ["b"]  # answered requests are not waiting any more
    assert store.remove("a") == yes and store.remove("a") is None and store.remove("b") is None
    assert store.requests() == []


def test_sqlite_store_drops_requests_long_expired(tmp_path: Path) -> None:
    store = SQLitePendingStore(tmp_path / "p.sqlite", keep_expired=0)
    assert store.add(request("old", expires=time.time() - 1), limit=1)
    assert store.requests() == []  # expired requests are not listed
    assert store.add(request("new"), limit=1)  # and are cleared to make room


def test_request_round_trip() -> None:
    original = request()
    assert ApprovalRequest.from_json(original.to_json()) == original


def _answer_later(path: str, approver: str) -> None:
    store = SQLitePendingStore(path)
    deadline = time.time() + 20
    while time.time() < deadline:
        waiting = store.requests()
        if waiting:
            store.answer(waiting[0].id, Answer(True, approver, ("manager",)))
            return
        time.sleep(0.05)


def test_answer_from_another_process(tmp_path: Path) -> None:
    path = str(tmp_path / "pending.sqlite")
    gate = ApprovalGate(FunctionChannel(lambda r: None), token_key=KEY, store=SQLitePendingStore(path), timeout=20)
    other = multiprocessing.get_context("spawn").Process(target=_answer_later, args=(path, "kim"))
    other.start()
    try:
        approval = gate.request("delete_user", {"user_id": "7"}, principal_id="alice")
    finally:
        other.join(timeout=30)
    assert approval.answer.approver == "kim"
    assert gate.pending() == []


def test_from_config_with_pending_store(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("APPROVE_KEY", KEY)
    gate = ApprovalGate.from_config(
        {"pending_store": str(tmp_path / "p.sqlite"), "token_key_env": "APPROVE_KEY", "timeout": 0.3},
        channel=FunctionChannel(lambda r: None),
    )
    with pytest.raises(ApprovalDenied, match="approval_expired"):
        gate.request("t")
    with pytest.raises(TypeError, match="store must implement"):
        ApprovalGate(token_key=KEY, store=object())  # type: ignore[arg-type]


class Ctx:
    tool = "delete_user"
    args: dict[str, Any] = {}  # noqa: RUF012 - read only
    principal = None


def test_waiting_in_an_event_loop_holds_no_thread() -> None:
    from concurrent.futures import ThreadPoolExecutor

    gate = ApprovalGate(FunctionChannel(lambda r: None), token_key=KEY, timeout=10, max_pending=500)

    async def main() -> list[bool]:
        asyncio.get_running_loop().set_default_executor(ThreadPoolExecutor(max_workers=4))
        tasks = [asyncio.ensure_future(gate.approve(Ctx(), None)) for _ in range(200)]  # 50x the threads
        while len(gate.pending()) < 200:
            await asyncio.sleep(0.01)
        for index, pending in enumerate(gate.pending()):
            gate.resolve(pending.id, {"approved": index % 2 == 0, "approver": "kim"})
        return await asyncio.gather(*tasks)

    results = asyncio.run(asyncio.wait_for(main(), 20))
    assert results.count(True) == 100 and results.count(False) == 100


def test_async_denials_and_expiry() -> None:
    expired = ApprovalGate(FunctionChannel(lambda r: None), token_key=KEY, timeout=0.2)
    refused = ApprovalGate(FunctionChannel(lambda r: {"approved": False, "approver": "kim"}), token_key=KEY)

    async def main() -> tuple[str, str]:
        reasons = []
        for g in (expired, refused):
            try:
                await g.arequest("t", {}, principal_id="alice")
            except ApprovalDenied as exc:
                reasons.append(exc.reason)
        return reasons[0], reasons[1]

    assert asyncio.run(main()) == ("approval_expired", "approval_denied")


def test_unreachable_and_invalid_immediate_answers_leave_nothing_behind() -> None:
    def boom(request: ApprovalRequest) -> None:
        raise ConnectionError

    broken = ApprovalGate(FunctionChannel(boom), token_key=KEY)
    with pytest.raises(ApprovalDenied, match="approval_unreachable"):
        broken.request("t")
    garbage = ApprovalGate(FunctionChannel(lambda r: {"approved": "yes"}), token_key=KEY)  # type: ignore[arg-type,return-value]
    with pytest.raises(ApprovalDenied, match="approval_invalid"):
        garbage.request("t")
    assert broken.pending() == [] and garbage.pending() == []


def test_sqlite_store_rolls_back_on_error(tmp_path: Path) -> None:
    store = SQLitePendingStore(tmp_path / "p.sqlite")
    assert store.add(request("a"), limit=5)
    with pytest.raises(Exception, match="UNIQUE"):
        store.add(request("a"), limit=5)
    assert [r.id for r in store.requests()] == ["a"]
