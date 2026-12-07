from __future__ import annotations

from typing import Any, Optional

from pydantic import BaseModel, Field


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=100)
    password: str = Field(min_length=1, max_length=200)


class ChatRequest(BaseModel):
    question: str = Field(min_length=1, max_length=2000)
    project_id: Optional[str] = Field(default=None, max_length=100)
    release_id: Optional[str] = Field(default=None, max_length=100)
    conversation_id: Optional[str] = Field(default=None, max_length=100)


class ChatResponse(BaseModel):
    conversation_id: str
    answer: str
    intent: str
    scope: dict[str, str]
    retrieved_at: str
    source_ids: list[str]
    filters: dict[str, Any]
    metrics: dict[str, Any]
    gates: dict[str, Any]
    data: dict[str, Any]
    agent_mode: str
    generated_sql: str = ""
    mcp_tools: list[str] = Field(default_factory=list)
    sql_latency_ms: float = 0.0


class ConversationCreateRequest(BaseModel):
    project_id: str = Field(min_length=1, max_length=100)
    release_id: str = Field(min_length=1, max_length=100)
    title: str = Field(default="New chat", max_length=100)
