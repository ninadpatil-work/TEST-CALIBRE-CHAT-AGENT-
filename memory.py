from __future__ import annotations

import hashlib
import json
import logging
import secrets
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator, Optional

logger = logging.getLogger("test_calibre_copilot.audit")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _stamp(value: datetime) -> str:
    return value.isoformat(timespec="seconds")


def _hash(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


class ConversationStore:
    """App-owned SQLite store. It never connects to or writes to Test Calibre."""

    def __init__(self, path: Path, retention_days: int = 30) -> None:
        self.path = Path(path)
        self.retention_days = max(1, retention_days)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=10)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        return connection

    @contextmanager
    def _connection(self) -> Iterator[sqlite3.Connection]:
        connection = self._connect()
        try:
            yield connection
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def _initialize(self) -> None:
        with self._connection() as connection:
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS auth_sessions (
                    token_hash TEXT PRIMARY KEY,
                    csrf_hash TEXT NOT NULL,
                    user_id TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    last_seen_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS conversations (
                    conversation_id TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL,
                    title TEXT NOT NULL,
                    project_id TEXT NOT NULL,
                    release_id TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_conversations_user_updated
                    ON conversations(user_id, updated_at DESC);
                CREATE TABLE IF NOT EXISTS messages (
                    message_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    conversation_id TEXT NOT NULL REFERENCES conversations(conversation_id) ON DELETE CASCADE,
                    user_id TEXT NOT NULL,
                    role TEXT NOT NULL CHECK(role IN ('user', 'assistant')),
                    content TEXT NOT NULL,
                    metadata_json TEXT NOT NULL DEFAULT '{}',
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_messages_conversation
                    ON messages(conversation_id, message_id);
                """
            )

    def purge_expired(self) -> None:
        now = _stamp(_now())
        with self._connection() as connection:
            conversation_count = connection.execute("DELETE FROM conversations WHERE expires_at <= ?", (now,)).rowcount
            session_count = connection.execute("DELETE FROM auth_sessions WHERE expires_at <= ?", (now,)).rowcount
        if conversation_count or session_count:
            logger.info(
                "retention_cleanup conversations=%s sessions=%s outcome=success",
                conversation_count,
                session_count,
            )

    def create_session(
        self,
        user_id: str,
        absolute_hours: int,
        auth_source: str = "demo",
        role_name: str = "",
        account_id: str = "",
    ) -> tuple[str, str]:
        now = _now()
        raw_token = secrets.token_urlsafe(32)
        csrf_token = secrets.token_urlsafe(32)
        with self._connection() as connection:
            connection.execute(
                "INSERT INTO auth_sessions(token_hash, csrf_hash, user_id, created_at, last_seen_at, expires_at) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (_hash(raw_token), _hash(csrf_token), user_id, _stamp(now), _stamp(now), _stamp(now + timedelta(hours=absolute_hours))),
            )
        return raw_token, csrf_token

    def get_session(self, raw_token: str, idle_minutes: int) -> Optional[dict[str, str]]:
        now = _now()
        token_hash = _hash(raw_token)
        with self._connection() as connection:
            row = connection.execute("SELECT * FROM auth_sessions WHERE token_hash = ?", (token_hash,)).fetchone()
            if row is None:
                return None
            last_seen = datetime.fromisoformat(row["last_seen_at"])
            expires_at = datetime.fromisoformat(row["expires_at"])
            if expires_at <= now or last_seen + timedelta(minutes=idle_minutes) <= now:
                connection.execute("DELETE FROM auth_sessions WHERE token_hash = ?", (token_hash,))
                return None
            connection.execute(
                "UPDATE auth_sessions SET last_seen_at = ? WHERE token_hash = ?",
                (_stamp(now), token_hash),
            )
            return {"user_id": row["user_id"], "csrf_hash": row["csrf_hash"]}

    def verify_csrf(self, session: dict[str, str], supplied: str) -> bool:
        return secrets.compare_digest(session["csrf_hash"], _hash(supplied))

    def revoke_session(self, raw_token: str) -> None:
        with self._connection() as connection:
            connection.execute("DELETE FROM auth_sessions WHERE token_hash = ?", (_hash(raw_token),))

    def create_conversation(self, user_id: str, project_id: str, release_id: str, title: str = "New chat") -> dict[str, Any]:
        self.purge_expired()
        now = _now()
        conversation_id = str(uuid.uuid4())
        safe_title = " ".join(title.split())[:100] or "New chat"
        with self._connection() as connection:
            connection.execute(
                "INSERT INTO conversations(conversation_id, user_id, title, project_id, release_id, created_at, updated_at, expires_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    conversation_id,
                    user_id,
                    safe_title,
                    project_id,
                    release_id,
                    _stamp(now),
                    _stamp(now),
                    _stamp(now + timedelta(days=self.retention_days)),
                ),
            )
        return self.get_conversation(user_id, conversation_id)  # type: ignore[return-value]

    def list_conversations(self, user_id: str, limit: int = 50) -> list[dict[str, Any]]:
        self.purge_expired()
        with self._connection() as connection:
            rows = connection.execute(
                "SELECT conversation_id, title, project_id, release_id, created_at, updated_at "
                "FROM conversations WHERE user_id = ? ORDER BY updated_at DESC LIMIT ?",
                (user_id, min(max(limit, 1), 100)),
            ).fetchall()
        return [dict(row) for row in rows]

    def get_conversation(self, user_id: str, conversation_id: str) -> Optional[dict[str, Any]]:
        self.purge_expired()
        with self._connection() as connection:
            row = connection.execute(
                "SELECT conversation_id, title, project_id, release_id, created_at, updated_at "
                "FROM conversations WHERE user_id = ? AND conversation_id = ?",
                (user_id, conversation_id),
            ).fetchone()
            if row is None:
                return None
            message_rows = connection.execute(
                "SELECT role, content, metadata_json, created_at FROM messages "
                "WHERE user_id = ? AND conversation_id = ? ORDER BY message_id",
                (user_id, conversation_id),
            ).fetchall()
        result = dict(row)
        result["messages"] = [
            {
                "role": message["role"],
                "content": message["content"],
                "metadata": json.loads(message["metadata_json"]),
                "created_at": message["created_at"],
            }
            for message in message_rows
        ]
        return result

    def append_message(
        self,
        user_id: str,
        conversation_id: str,
        role: str,
        content: str,
        metadata: Optional[dict[str, Any]] = None,
    ) -> None:
        if role not in {"user", "assistant"}:
            raise ValueError("Unsupported conversation role.")
        if len(content) > 4000:
            raise ValueError("Conversation message exceeds the storage limit.")
        now = _now()
        expires = _stamp(now + timedelta(days=self.retention_days))
        with self._connection() as connection:
            owned = connection.execute(
                "SELECT title FROM conversations WHERE user_id = ? AND conversation_id = ?",
                (user_id, conversation_id),
            ).fetchone()
            if owned is None:
                raise KeyError(conversation_id)
            connection.execute(
                "INSERT INTO messages(conversation_id, user_id, role, content, metadata_json, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (conversation_id, user_id, role, content, json.dumps(metadata or {}, ensure_ascii=False), _stamp(now)),
            )
            new_title = " ".join(content.split())[:100] if role == "user" and owned["title"] == "New chat" else owned["title"]
            connection.execute(
                "UPDATE conversations SET title = ?, updated_at = ?, expires_at = ? "
                "WHERE user_id = ? AND conversation_id = ?",
                (new_title, _stamp(now), expires, user_id, conversation_id),
            )

    def delete_conversation(self, user_id: str, conversation_id: str) -> bool:
        with self._connection() as connection:
            cursor = connection.execute(
                "DELETE FROM conversations WHERE user_id = ? AND conversation_id = ?",
                (user_id, conversation_id),
            )
            return cursor.rowcount == 1
