"""Where approval requests wait for an answer.

The default keeps them in this process. With several processes (web server workers) the answer
may reach a different process than the one waiting, so use :class:`SQLitePendingStore`: a file
every process on the machine shares (standard library ``sqlite3``, no extra dependency). For
several machines, implement :class:`PendingStore` on a shared database or Redis.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from contextlib import closing
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol, runtime_checkable

from tool_approve.model import Answer, ApprovalRequest

__all__ = ["MemoryPendingStore", "PendingStore", "SQLitePendingStore"]


@runtime_checkable
class PendingStore(Protocol):
    """Requests waiting for an answer. Every method must be safe to call from several threads."""

    def add(self, request: ApprovalRequest, limit: int) -> bool:
        """Store a new request; ``False`` if ``limit`` requests are already waiting."""
        ...

    def answer(self, request_id: str, answer: Answer) -> bool:
        """Store the first answer; ``False`` if the request is unknown or already answered."""
        ...

    def get(self, request_id: str) -> Answer | None:
        """The answer so far, without removing the request."""
        ...

    def remove(self, request_id: str) -> Answer | None:
        """Forget the request and return its answer, if any."""
        ...

    def requests(self) -> list[ApprovalRequest]:
        """Waiting requests, oldest first."""
        ...


@dataclass
class _Entry:
    request: ApprovalRequest
    answer: Answer | None = None
    done: threading.Event = field(default_factory=threading.Event)


class MemoryPendingStore:
    """In this process only. Fine for one process; answers sent to another process are lost."""

    def __init__(self) -> None:
        self._entries: dict[str, _Entry] = {}
        self._lock = threading.Lock()

    def add(self, request: ApprovalRequest, limit: int) -> bool:
        with self._lock:
            if len(self._entries) >= limit:
                return False
            self._entries[request.id] = _Entry(request)
            return True

    def answer(self, request_id: str, answer: Answer) -> bool:
        with self._lock:
            entry = self._entries.get(request_id)
            if entry is None or entry.answer is not None:
                return False
            entry.answer = answer
        entry.done.set()
        return True

    def get(self, request_id: str) -> Answer | None:
        with self._lock:
            entry = self._entries.get(request_id)
            return entry.answer if entry is not None else None

    def remove(self, request_id: str) -> Answer | None:
        with self._lock:
            entry = self._entries.pop(request_id, None)
        return entry.answer if entry is not None else None

    def requests(self) -> list[ApprovalRequest]:
        now = time.time()
        with self._lock:
            waiting = [e.request for e in self._entries.values() if e.answer is None and e.request.expires >= now]
        return sorted(waiting, key=lambda r: r.created)

    def wait(self, request_id: str, timeout: float) -> None:
        """Return when the request is answered or ``timeout`` seconds passed."""
        with self._lock:
            entry = self._entries.get(request_id)
        if entry is not None and timeout > 0:
            entry.done.wait(timeout)


def _answer_json(answer: Answer) -> str:
    return json.dumps(
        {
            "approved": answer.approved,
            "approver": answer.approver,
            "roles": list(answer.roles),
            "comment": answer.comment,
        }
    )


class SQLitePendingStore:
    """Shared by every process on one machine through a SQLite file.

    Requests whose expiry passed more than ``keep_expired`` seconds ago are deleted when new
    requests arrive, so a crashed process does not leave them behind.
    """

    def __init__(self, path: str | Path, *, keep_expired: float = 60.0) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._keep_expired = keep_expired
        self._now = time.time
        with closing(self._connect()) as db, db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute(
                "CREATE TABLE IF NOT EXISTS pending ("
                "id TEXT PRIMARY KEY, request TEXT NOT NULL, answer TEXT, created REAL NOT NULL, expires REAL NOT NULL)"
            )

    def _connect(self) -> sqlite3.Connection:
        # A short-lived connection per call: safe across threads and after fork.
        db = sqlite3.connect(self.path, timeout=30, isolation_level=None)
        db.execute("PRAGMA busy_timeout = 30000")
        return db

    def add(self, request: ApprovalRequest, limit: int) -> bool:
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                db.execute("DELETE FROM pending WHERE expires < ?", (self._now() - self._keep_expired,))
                (count,) = db.execute("SELECT COUNT(*) FROM pending").fetchone()
                if count >= limit:
                    db.execute("COMMIT")
                    return False
                db.execute(
                    "INSERT INTO pending (id, request, answer, created, expires) VALUES (?, ?, NULL, ?, ?)",
                    (request.id, json.dumps(request.to_json()), request.created, request.expires),
                )
                db.execute("COMMIT")
                return True
            except BaseException:
                db.execute("ROLLBACK")
                raise

    def answer(self, request_id: str, answer: Answer) -> bool:
        with closing(self._connect()) as db:
            cursor = db.execute(
                "UPDATE pending SET answer = ? WHERE id = ? AND answer IS NULL", (_answer_json(answer), request_id)
            )
            return cursor.rowcount == 1

    def get(self, request_id: str) -> Answer | None:
        with closing(self._connect()) as db:
            row = db.execute("SELECT answer FROM pending WHERE id = ?", (request_id,)).fetchone()
        return Answer.of(json.loads(row[0])) if row is not None and row[0] is not None else None

    def remove(self, request_id: str) -> Answer | None:
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT answer FROM pending WHERE id = ?", (request_id,)).fetchone()
            db.execute("DELETE FROM pending WHERE id = ?", (request_id,))
            db.execute("COMMIT")
        return Answer.of(json.loads(row[0])) if row is not None and row[0] is not None else None

    def requests(self) -> list[ApprovalRequest]:
        with closing(self._connect()) as db:
            rows = db.execute(
                "SELECT request FROM pending WHERE answer IS NULL AND expires >= ? ORDER BY created", (self._now(),)
            ).fetchall()
        return [ApprovalRequest.from_json(json.loads(raw)) for (raw,) in rows]
