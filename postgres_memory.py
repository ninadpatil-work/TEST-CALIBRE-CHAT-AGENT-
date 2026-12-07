from __future__ import annotations

import hashlib
import json
import logging
import math
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Optional, Sequence

from sqlalchemy import create_engine, text

logger = logging.getLogger("test_calibre_copilot.audit")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _stamp(value: datetime) -> str:
    return value.isoformat(timespec="seconds")


def _hash(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


class PostgresConversationStore:
    """App-owned PostgreSQL history/session store; separate from Test Calibre MySQL."""

    def __init__(self, url: str, retention_days: int = 30, vector_dimensions: Optional[int] = None) -> None:
        if not url:
            raise ValueError("CHAT_POSTGRES_URL must be configured for PostgreSQL chat storage.")
        if vector_dimensions is not None and not 1 <= vector_dimensions <= 65535:
            raise ValueError("PGVECTOR_DIMENSIONS is outside the supported range.")
        self.retention_days = max(1, retention_days)
        self.vector_dimensions = vector_dimensions
        self.engine = create_engine(
            url,
            pool_pre_ping=True,
            pool_timeout=10,
            connect_args={"connect_timeout": 10},
        )
        self._initialize()

    def _initialize(self) -> None:
        statements = (
            """CREATE TABLE IF NOT EXISTS tc_auth_sessions (
                token_hash TEXT PRIMARY KEY, csrf_hash TEXT NOT NULL, user_id TEXT NOT NULL,
                auth_source TEXT NOT NULL DEFAULT 'demo', role_name TEXT NOT NULL DEFAULT '',
                account_id TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL, last_seen_at TEXT NOT NULL, expires_at TEXT NOT NULL)""",
            "ALTER TABLE tc_auth_sessions ADD COLUMN IF NOT EXISTS auth_source TEXT NOT NULL DEFAULT 'demo'",
            "ALTER TABLE tc_auth_sessions ADD COLUMN IF NOT EXISTS role_name TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE tc_auth_sessions ADD COLUMN IF NOT EXISTS account_id TEXT NOT NULL DEFAULT ''",
            """CREATE TABLE IF NOT EXISTS tc_conversations (
                conversation_id TEXT PRIMARY KEY, user_id TEXT NOT NULL, title TEXT NOT NULL,
                project_id TEXT NOT NULL, release_id TEXT NOT NULL, created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL, expires_at TEXT NOT NULL)""",
            "CREATE INDEX IF NOT EXISTS tc_conversations_owner_updated ON tc_conversations(user_id, updated_at DESC)",
            """CREATE TABLE IF NOT EXISTS tc_messages (
                message_id BIGSERIAL PRIMARY KEY,
                conversation_id TEXT NOT NULL REFERENCES tc_conversations(conversation_id) ON DELETE CASCADE,
                user_id TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('user', 'assistant')),
                content TEXT NOT NULL, metadata_json TEXT NOT NULL DEFAULT '{}', created_at TEXT NOT NULL)""",
            "CREATE INDEX IF NOT EXISTS tc_messages_owner_conversation ON tc_messages(user_id, conversation_id, message_id)",
            """CREATE TABLE IF NOT EXISTS tc_query_audit (
                audit_id BIGSERIAL PRIMARY KEY,
                conversation_id TEXT,
                user_id TEXT NOT NULL,
                project_id TEXT NOT NULL,
                release_id TEXT NOT NULL,
                question TEXT NOT NULL,
                generated_sql TEXT NOT NULL DEFAULT '',
                mcp_tool TEXT NOT NULL DEFAULT '',
                row_count INTEGER NOT NULL DEFAULT 0,
                outcome TEXT NOT NULL,
                latency_ms DOUBLE PRECISION NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL)""",
            "CREATE INDEX IF NOT EXISTS tc_query_audit_user_created ON tc_query_audit(user_id, created_at DESC)",
        )
        with self.engine.begin() as connection:
            for statement in statements:
                connection.execute(text(statement))
            if self.vector_dimensions is not None:
                extension_ready = connection.execute(text(
                    "SELECT EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'vector')"
                )).scalar_one()
                if not extension_ready:
                    raise RuntimeError("pgvector is not installed in the configured database; ask the database administrator to provision it.")
                # Dimension is validated as an integer configuration value, never user/model input.
                connection.execute(text(
                    """CREATE TABLE IF NOT EXISTS tc_memory_vectors (
                        memory_id BIGSERIAL PRIMARY KEY,
                        conversation_id TEXT NOT NULL REFERENCES tc_conversations(conversation_id) ON DELETE CASCADE,
                        user_id TEXT NOT NULL, project_id TEXT NOT NULL, content TEXT NOT NULL,
                        embedding vector(""" + str(self.vector_dimensions) + ") NOT NULL, created_at TEXT NOT NULL)"
                ))
                connection.execute(text(
                    "CREATE INDEX IF NOT EXISTS tc_memory_vectors_owner_scope ON tc_memory_vectors(user_id, project_id, conversation_id)"
                ))

    def purge_expired(self) -> None:
        now = _stamp(_now())
        with self.engine.begin() as connection:
            conversations = connection.execute(text("DELETE FROM tc_conversations WHERE expires_at <= :now"), {"now": now}).rowcount
            sessions = connection.execute(text("DELETE FROM tc_auth_sessions WHERE expires_at <= :now"), {"now": now}).rowcount
        if conversations or sessions:
            logger.info("retention_cleanup conversations=%s sessions=%s outcome=success", conversations, sessions)

    def create_session(
        self,
        user_id: str,
        absolute_hours: int,
        auth_source: str = "demo",
        role_name: str = "",
        account_id: str = "",
    ) -> tuple[str, str]:
        now = _now()
        token, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        with self.engine.begin() as connection:
            connection.execute(text(
                "INSERT INTO tc_auth_sessions("
                "token_hash, csrf_hash, user_id, auth_source, role_name, account_id, "
                "created_at, last_seen_at, expires_at"
                ") VALUES ("
                ":token_hash, :csrf_hash, :user_id, :auth_source, :role_name, :account_id, "
                ":created_at, :last_seen_at, :expires_at"
                ")"
            ), {"token_hash": _hash(token), "csrf_hash": _hash(csrf), "user_id": user_id,
                "auth_source": auth_source, "role_name": role_name, "account_id": account_id,
                "created_at": _stamp(now), "last_seen_at": _stamp(now),
                "expires_at": _stamp(now + timedelta(hours=absolute_hours))})
        return token, csrf

    def get_session(self, raw_token: str, idle_minutes: int) -> Optional[dict[str, str]]:
        now = _now()
        token_hash = _hash(raw_token)
        with self.engine.begin() as connection:
            row = connection.execute(text("SELECT * FROM tc_auth_sessions WHERE token_hash = :token_hash FOR UPDATE"),
                                     {"token_hash": token_hash}).mappings().first()
            if row is None:
                return None
            if datetime.fromisoformat(row["expires_at"]) <= now or datetime.fromisoformat(row["last_seen_at"]) + timedelta(minutes=idle_minutes) <= now:
                connection.execute(text("DELETE FROM tc_auth_sessions WHERE token_hash = :token_hash"), {"token_hash": token_hash})
                return None
            connection.execute(text("UPDATE tc_auth_sessions SET last_seen_at = :now WHERE token_hash = :token_hash"),
                               {"now": _stamp(now), "token_hash": token_hash})
            return {
                "user_id": row["user_id"],
                "csrf_hash": row["csrf_hash"],
                "auth_source": str(row.get("auth_source") or "demo"),
                "role_name": str(row.get("role_name") or ""),
                "account_id": str(row.get("account_id") or ""),
            }

    def verify_csrf(self, session: dict[str, str], supplied: str) -> bool:
        return secrets.compare_digest(session["csrf_hash"], _hash(supplied))

    def revoke_session(self, raw_token: str) -> None:
        with self.engine.begin() as connection:
            connection.execute(text("DELETE FROM tc_auth_sessions WHERE token_hash = :token_hash"), {"token_hash": _hash(raw_token)})

    def create_conversation(self, user_id: str, project_id: str, release_id: str, title: str = "New chat") -> dict[str, Any]:
        self.purge_expired()
        now = _now()
        conversation_id = str(uuid.uuid4())
        safe_title = " ".join(title.split())[:100] or "New chat"
        with self.engine.begin() as connection:
            connection.execute(text(
                "INSERT INTO tc_conversations(conversation_id,user_id,title,project_id,release_id,created_at,updated_at,expires_at) "
                "VALUES (:id,:user_id,:title,:project_id,:release_id,:now,:now,:expires)"
            ), {"id": conversation_id, "user_id": user_id, "title": safe_title, "project_id": project_id,
                "release_id": release_id, "now": _stamp(now), "expires": _stamp(now + timedelta(days=self.retention_days))})
        return self.get_conversation(user_id, conversation_id)  # type: ignore[return-value]

    def list_conversations(self, user_id: str, limit: int = 50) -> list[dict[str, Any]]:
        self.purge_expired()
        with self.engine.begin() as connection:
            rows = connection.execute(text(
                "SELECT conversation_id,title,project_id,release_id,created_at,updated_at FROM tc_conversations "
                "WHERE user_id=:user_id ORDER BY updated_at DESC LIMIT :limit"
            ), {"user_id": user_id, "limit": min(max(limit, 1), 100)}).mappings().all()
        return [dict(row) for row in rows]

    def get_conversation(self, user_id: str, conversation_id: str) -> Optional[dict[str, Any]]:
        self.purge_expired()
        with self.engine.begin() as connection:
            row = connection.execute(text(
                "SELECT conversation_id,title,project_id,release_id,created_at,updated_at FROM tc_conversations "
                "WHERE user_id=:user_id AND conversation_id=:conversation_id"
            ), {"user_id": user_id, "conversation_id": conversation_id}).mappings().first()
            if row is None:
                return None
            messages = connection.execute(text(
                "SELECT role,content,metadata_json,created_at FROM tc_messages "
                "WHERE user_id=:user_id AND conversation_id=:conversation_id ORDER BY message_id"
            ), {"user_id": user_id, "conversation_id": conversation_id}).mappings().all()
        result = dict(row)
        result["messages"] = [{"role": item["role"], "content": item["content"],
                               "metadata": json.loads(item["metadata_json"]), "created_at": item["created_at"]}
                              for item in messages]
        return result

    def append_message(self, user_id: str, conversation_id: str, role: str, content: str,
                       metadata: Optional[dict[str, Any]] = None) -> None:
        if role not in {"user", "assistant"}:
            raise ValueError("Unsupported conversation role.")
        if len(content) > 4000:
            raise ValueError("Conversation message exceeds the storage limit.")
        now = _now()
        with self.engine.begin() as connection:
            owned = connection.execute(text(
                "SELECT title FROM tc_conversations WHERE user_id=:user_id AND conversation_id=:conversation_id FOR UPDATE"
            ), {"user_id": user_id, "conversation_id": conversation_id}).mappings().first()
            if owned is None:
                raise KeyError(conversation_id)
            connection.execute(text(
                "INSERT INTO tc_messages(conversation_id,user_id,role,content,metadata_json,created_at) "
                "VALUES (:conversation_id,:user_id,:role,:content,:metadata,:created_at)"
            ), {"conversation_id": conversation_id, "user_id": user_id, "role": role, "content": content,
                "metadata": json.dumps(metadata or {}, ensure_ascii=False), "created_at": _stamp(now)})
            title = " ".join(content.split())[:100] if role == "user" and owned["title"] == "New chat" else owned["title"]
            connection.execute(text(
                "UPDATE tc_conversations SET title=:title,updated_at=:now,expires_at=:expires "
                "WHERE user_id=:user_id AND conversation_id=:conversation_id"
            ), {"title": title, "now": _stamp(now), "expires": _stamp(now + timedelta(days=self.retention_days)),
                "user_id": user_id, "conversation_id": conversation_id})

    def delete_conversation(self, user_id: str, conversation_id: str) -> bool:
        with self.engine.begin() as connection:
            result = connection.execute(text(
                "DELETE FROM tc_conversations WHERE user_id=:user_id AND conversation_id=:conversation_id"
            ), {"user_id": user_id, "conversation_id": conversation_id})
        return result.rowcount == 1

    def record_query_audit(
        self,
        user_id: str,
        project_id: str,
        release_id: str,
        question: str,
        generated_sql: str,
        mcp_tool: str,
        row_count: int,
        outcome: str,
        latency_ms: float = 0.0,
        conversation_id: Optional[str] = None,
    ) -> None:
        """Persist NL->SQL->MCP execution audit rows in PostgreSQL."""
        with self.engine.begin() as connection:
            connection.execute(
                text(
                    "INSERT INTO tc_query_audit("
                    "conversation_id, user_id, project_id, release_id, question, "
                    "generated_sql, mcp_tool, row_count, outcome, latency_ms, created_at"
                    ") VALUES ("
                    ":conversation_id, :user_id, :project_id, :release_id, :question, "
                    ":generated_sql, :mcp_tool, :row_count, :outcome, :latency_ms, :created_at"
                    ")"
                ),
                {
                    "conversation_id": conversation_id,
                    "user_id": user_id,
                    "project_id": project_id,
                    "release_id": release_id,
                    "question": question[:1000],
                    "generated_sql": generated_sql[:4000],
                    "mcp_tool": mcp_tool[:100],
                    "row_count": int(row_count),
                    "outcome": outcome[:50],
                    "latency_ms": float(latency_ms),
                    "created_at": _stamp(_now()),
                },
            )

    def add_memory_vector(self, user_id: str, project_id: str, allowed_project_ids: Sequence[str],
                          conversation_id: str, content: str, embedding: Sequence[float]) -> None:
        """Store an approved local embedding; callers must not pass model/chat permissions as memory."""
        self._check_vector(embedding)
        if self.vector_dimensions is None:
            raise RuntimeError("pgvector memory is not enabled or its approved dimensions are not configured.")
        if project_id not in set(allowed_project_ids):
            raise PermissionError("The current principal is not authorized for this memory project.")
        owned = self.get_conversation(user_id, conversation_id)
        if owned is None or owned["project_id"] != project_id:
            raise KeyError(conversation_id)
        vector_value = "[" + ",".join(format(float(value), ".9g") for value in embedding) + "]"
        with self.engine.begin() as connection:
            connection.execute(text(
                "INSERT INTO tc_memory_vectors(conversation_id,user_id,project_id,content,embedding,created_at) "
                "VALUES (:conversation_id,:user_id,:project_id,:content,CAST(:embedding AS vector),:created_at)"
            ), {"conversation_id": conversation_id, "user_id": user_id, "project_id": project_id,
                "content": content[:1000], "embedding": vector_value, "created_at": _stamp(_now())})

    def search_memory_vectors(self, user_id: str, project_id: str, allowed_project_ids: Sequence[str],
                              embedding: Sequence[float], limit: int = 5) -> list[dict[str, Any]]:
        self._check_vector(embedding)
        if self.vector_dimensions is None:
            return []
        if project_id not in set(allowed_project_ids):
            raise PermissionError("The current principal is not authorized for this memory project.")
        vector_value = "[" + ",".join(format(float(value), ".9g") for value in embedding) + "]"
        with self.engine.begin() as connection:
            rows = connection.execute(text(
                "SELECT conversation_id,content,(embedding <=> CAST(:embedding AS vector)) AS distance "
                "FROM tc_memory_vectors WHERE user_id=:user_id AND project_id=:project_id "
                "AND conversation_id IN (SELECT conversation_id FROM tc_conversations WHERE user_id=:user_id "
                "AND project_id=:project_id AND expires_at>:now) ORDER BY embedding <=> CAST(:embedding AS vector) LIMIT :limit"
            ), {"embedding": vector_value, "user_id": user_id, "project_id": project_id,
                "now": _stamp(_now()), "limit": min(max(limit, 1), 10)}).mappings().all()
        return [dict(row) for row in rows]

    def _check_vector(self, embedding: Sequence[float]) -> None:
        if self.vector_dimensions is None or len(embedding) != self.vector_dimensions:
            raise ValueError("Embedding dimensions do not match the approved pgvector configuration.")
        if any(not math.isfinite(float(value)) for value in embedding):
            raise ValueError("Embedding contains a non-finite value.")
