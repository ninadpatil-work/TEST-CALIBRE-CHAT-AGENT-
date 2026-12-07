from __future__ import annotations

from datetime import datetime, timezone

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse

from app.agent import create_agent
from app.audit import audit_event, audit_query, logger
from app.auth import (
    SESSION_COOKIE_NAME,
    authenticate,
    current_principal,
    require_action,
    require_csrf,
    require_project_access,
)
from app.config import get_settings
from app.guardrails import GuardrailViolation, validate_input
from app.memory import ConversationStore
from app.mcp_client import MCPMySQLClient
from app.metrics import compute_metrics, evaluate_gates
from app.postgres_memory import PostgresConversationStore
from app.models import ChatRequest, ChatResponse, ConversationCreateRequest, LoginRequest
from app.repository import SyntheticRepository
from app.mysql_repository import MySQLRepository
from app.rate_limit import FixedWindowLimiter

settings = get_settings()
if settings.data_mode == "mysql":
    repository = MySQLRepository(settings)
    mcp_client = MCPMySQLClient(settings, engine=repository._engine)
else:
    repository = SyntheticRepository()
    mcp_client = None
if settings.conversation_backend == "postgres":
    conversation_store = PostgresConversationStore(
        settings.postgres_url,
        settings.chat_retention_days,
        settings.pgvector_dimensions if settings.pgvector_enabled else None,
    )
else:
    conversation_store = ConversationStore(settings.conversation_db_path, settings.chat_retention_days)
agent = create_agent(repository, settings, mcp_client=mcp_client)
rate_limiter = FixedWindowLimiter()
app = FastAPI(title="Test Calibre Copilot Prototype", version="0.2.0")


def _authenticated(request: Request):
    return current_principal(request, conversation_store, settings, repository=repository)


def _csrf(request: Request, session: dict[str, str]) -> None:
    require_csrf(request, conversation_store, session)


def _validate_scope(principal, project_id: str, release_id: str) -> None:
    require_action(principal, "releases:read")
    require_project_access(principal, project_id)
    try:
        if hasattr(repository, "ensure_release_exists"):
            repository.ensure_release_exists(project_id, release_id)
        else:
            repository.get_release_summary(project_id, release_id)
    except KeyError:
        raise HTTPException(status_code=404, detail="The selected project or release was not found.") from None


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "data_mode": settings.data_mode}


@app.post("/auth/login")
def login(payload: LoginRequest, request: Request) -> JSONResponse:
    client_ip = request.client.host if request.client else "unknown"
    login_key = f"login:{client_ip}"
    if not rate_limiter.allow(login_key, limit=5, window_seconds=300):
        logger.warning("login outcome=rate_limited")
        raise HTTPException(status_code=429, detail="Too many sign-in attempts. Wait and retry.")
    principal = authenticate(payload.username, payload.password, settings, repository=repository)
    if principal is None:
        logger.warning("login outcome=failed")
        raise HTTPException(status_code=401, detail="Username or password is incorrect.")
    rate_limiter.reset(login_key)
    # The server creates a new opaque session after authentication; no client-supplied ID is reused.
    existing_token = request.cookies.get(SESSION_COOKIE_NAME)
    if existing_token:
        conversation_store.revoke_session(existing_token)
    raw_token, csrf_token = conversation_store.create_session(
        principal.user_id,
        settings.session_absolute_hours,
        auth_source=principal.auth_source,
        role_name=principal.role,
        account_id=principal.account_id,
    )
    result = JSONResponse(
        {
            "user_id": principal.user_id,
            "username": principal.username,
            "role": principal.role,
            "auth_source": principal.auth_source,
            "permissions": sorted(principal.permissions),
            "csrf_token": csrf_token,
        }
    )
    result.set_cookie(
        SESSION_COOKIE_NAME,
        raw_token,
        httponly=True,
        secure=settings.app_env == "production",
        samesite="lax",
        max_age=settings.session_absolute_hours * 60 * 60,
        path="/",
    )
    logger.info("login user=%s outcome=success", principal.user_id)
    return result


@app.post("/auth/logout")
def logout(request: Request) -> JSONResponse:
    raw_token = request.cookies.get(SESSION_COOKIE_NAME, "")
    if raw_token:
        session = conversation_store.get_session(raw_token, settings.session_idle_minutes)
        if session is not None:
            _csrf(request, session)
            conversation_store.revoke_session(raw_token)
            logger.info("logout user=%s outcome=success", session["user_id"])
    result = JSONResponse({"status": "signed out"})
    result.delete_cookie(SESSION_COOKIE_NAME, path="/", httponly=True, secure=settings.app_env == "production", samesite="lax")
    return result


@app.get("/auth/me")
def who_am_i(request: Request) -> dict[str, str]:
    principal, _, _ = _authenticated(request)
    return {
        "user_id": principal.user_id,
        "username": principal.username,
        "role": principal.role,
        "auth_source": principal.auth_source,
    }


@app.get("/api/projects")
def projects(request: Request) -> list[dict[str, object]]:
    principal, _, _ = _authenticated(request)
    require_action(principal, "projects:read")
    result = repository.list_projects(tuple(principal.allowed_project_ids))
    audit_event(principal.user_id, "projects:read", "success", resource_id=str(len(result)))
    return result


@app.get("/api/releases")
def releases(project_id: str, request: Request) -> list[dict[str, object]]:
    principal, _, _ = _authenticated(request)
    require_action(principal, "releases:read")
    require_project_access(principal, project_id)
    try:
        result = repository.list_releases(project_id)
        audit_event(principal.user_id, "releases:read", "success", scope=project_id)
        return result
    except KeyError:
        raise HTTPException(status_code=404, detail="Project was not found.") from None


@app.get("/api/overview")
def overview(project_id: str, release_id: str, request: Request) -> dict[str, object]:
    principal, _, _ = _authenticated(request)
    require_action(principal, "releases:read")
    require_action(principal, "execution:read")
    require_project_access(principal, project_id)
    try:
        summary_bundle = repository.get_release_summary(project_id, release_id)
    except KeyError:
        raise HTTPException(status_code=404, detail="The selected project or release was not found.") from None

    release_summary = summary_bundle["release"]
    defect_summary: dict[str, object] | None = None
    recent_defects: list[dict[str, object]] = []
    failed_cases: list[dict[str, object]] = []
    defects_for_metrics = None

    if "defects:read" in principal.permissions or "*" in principal.permissions:
        recent_defects = repository.list_defects(project_id, release_id)
        if hasattr(repository, "get_defect_summary"):
            defect_summary = repository.get_defect_summary(project_id, release_id)
            if getattr(repository, "defect_mappings_ready", True) and not defect_summary.get("has_unmapped_codes"):
                defects_for_metrics = recent_defects
        else:
            defect_summary = {
                "total": len(recent_defects),
                "has_unmapped_codes": False,
                "open_high_or_showstopper": None,
                "open_total": None,
            }
            defects_for_metrics = recent_defects

    if "test_cases:read" in principal.permissions or "*" in principal.permissions:
        failed_cases = repository.list_test_cases(project_id, release_id, status="Failed")

    open_high_override = (
        defect_summary.get("open_high_or_showstopper")
        if defect_summary is not None and defects_for_metrics is not None
        else None
    )
    metrics = compute_metrics(release_summary, defects_for_metrics, open_high_override=open_high_override)
    gates = evaluate_gates(metrics, settings)
    audit_event(principal.user_id, "overview:read", "success", scope=f"{project_id}/{release_id}")
    return {
        "project": summary_bundle["project"],
        "release": release_summary,
        "metrics": metrics,
        "gates": gates,
        "defect_summary": defect_summary,
        "failed_cases": failed_cases,
        "recent_defects": recent_defects,
        "retrieved_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }


@app.get("/api/conversations")
def conversations(request: Request) -> list[dict[str, object]]:
    principal, _, _ = _authenticated(request)
    require_action(principal, "conversations:manage")
    result = [
        item
        for item in conversation_store.list_conversations(principal.user_id)
        if item["project_id"] in principal.allowed_project_ids
    ]
    audit_event(principal.user_id, "conversations:list", "success", resource_id=str(len(result)))
    return result


@app.post("/api/conversations")
def create_conversation(payload: ConversationCreateRequest, request: Request) -> dict[str, object]:
    principal, session, _ = _authenticated(request)
    _csrf(request, session)
    require_action(principal, "conversations:manage")
    if not rate_limiter.allow(f"conversation_create:{principal.user_id}", limit=10, window_seconds=60):
        audit_event(principal.user_id, "conversations:create", "rate_limited")
        raise HTTPException(status_code=429, detail="Too many new conversations. Wait and retry.")
    _validate_scope(principal, payload.project_id, payload.release_id)
    result = conversation_store.create_conversation(
        principal.user_id, payload.project_id, payload.release_id, payload.title
    )
    audit_event(principal.user_id, "conversations:create", "success", str(result["conversation_id"]))
    return result


@app.get("/api/conversations/{conversation_id}")
def get_conversation(conversation_id: str, request: Request) -> dict[str, object]:
    principal, _, _ = _authenticated(request)
    require_action(principal, "conversations:manage")
    stored = conversation_store.get_conversation(principal.user_id, conversation_id)
    if stored is None:
        # Hide whether another user's conversation ID exists.
        audit_event(principal.user_id, "conversations:read", "not_found", conversation_id)
        raise HTTPException(status_code=404, detail="Conversation was not found.")
    require_project_access(principal, str(stored["project_id"]))
    audit_event(principal.user_id, "conversations:read", "success", conversation_id)
    return stored


@app.delete("/api/conversations/{conversation_id}")
def delete_conversation(conversation_id: str, request: Request) -> JSONResponse:
    principal, session, _ = _authenticated(request)
    _csrf(request, session)
    require_action(principal, "conversations:manage")
    stored = conversation_store.get_conversation(principal.user_id, conversation_id)
    if stored is None:
        audit_event(principal.user_id, "conversations:delete", "not_found", conversation_id)
        raise HTTPException(status_code=404, detail="Conversation was not found.")
    require_project_access(principal, str(stored["project_id"]))
    conversation_store.delete_conversation(principal.user_id, conversation_id)
    audit_event(principal.user_id, "conversations:delete", "success", conversation_id)
    return JSONResponse({"status": "deleted"})


@app.post("/api/chat", response_model=ChatResponse)
def chat(payload: ChatRequest, request: Request) -> ChatResponse:
    principal, session, _ = _authenticated(request)
    _csrf(request, session)
    require_action(principal, "agent:use")
    if not rate_limiter.allow(f"chat:{principal.user_id}", limit=30, window_seconds=60):
        audit_event(principal.user_id, "agent:use", "rate_limited", payload.conversation_id or "")
        raise HTTPException(status_code=429, detail="Too many requests. Wait a moment and retry.")
    try:
        validate_input(payload.question)
    except GuardrailViolation as error:
        audit_event(principal.user_id, "agent:input_guard", "blocked")
        raise HTTPException(status_code=400, detail=str(error)) from None

    if payload.conversation_id:
        conversation = conversation_store.get_conversation(principal.user_id, payload.conversation_id)
        if conversation is None:
            raise HTTPException(status_code=404, detail="Conversation was not found.")
        project_id = str(conversation["project_id"])
        release_id = str(conversation["release_id"])
        if payload.project_id and payload.project_id != project_id:
            audit_event(principal.user_id, "agent:scope_change", "rejected", payload.conversation_id)
            raise HTTPException(status_code=409, detail="Start a new conversation to change project scope.")
        if payload.release_id and payload.release_id != release_id:
            audit_event(principal.user_id, "agent:scope_change", "rejected", payload.conversation_id)
            raise HTTPException(status_code=409, detail="Start a new conversation to change release scope.")
    else:
        project_id = payload.project_id or ""
        release_id = payload.release_id or ""
        if not project_id or not release_id:
            raise HTTPException(status_code=422, detail="Select a project and release before asking a question.")
        _validate_scope(principal, project_id, release_id)
        conversation = conversation_store.create_conversation(
            principal.user_id, project_id, release_id, "New chat"
        )

    _validate_scope(principal, project_id, release_id)
    conversation_id = str(conversation["conversation_id"])
    with audit_query(principal.user_id, payload.question, project_id, release_id) as audit:
        conversation_store.append_message(principal.user_id, conversation_id, "user", payload.question)
        saved = conversation_store.get_conversation(principal.user_id, conversation_id) or {}
        history = list(saved.get("messages", []))[:-1][-8:]
        try:
            result = agent.invoke(
                {
                    "question": payload.question,
                    "project_id": project_id,
                    "release_id": release_id,
                    "principal": principal,
                    "history": history,
                }
            )
        except HTTPException as error:
            audit["result"] = "denied"
            conversation_store.append_message(
                principal.user_id,
                conversation_id,
                "assistant",
                "I can't access the requested information with your current permissions.",
                {"status": "denied"},
            )
            raise error
        except GuardrailViolation as error:
            audit["result"] = "blocked"
            conversation_store.append_message(
                principal.user_id, conversation_id, "assistant", str(error), {"status": "blocked"}
            )
            raise HTTPException(status_code=400, detail=str(error)) from None
        except ValueError as error:
            audit["result"] = "invalid_request"
            conversation_store.append_message(
                principal.user_id, conversation_id, "assistant", str(error), {"status": "invalid_request"}
            )
            raise HTTPException(status_code=422, detail=str(error)) from None
        except Exception:
            audit["result"] = "error"
            conversation_store.append_message(
                principal.user_id,
                conversation_id,
                "assistant",
                "I couldn't retrieve a reliable answer. Please retry or contact support if the problem continues.",
                {"status": "service_error"},
            )
            raise HTTPException(status_code=503, detail="The agent service is temporarily unavailable.") from None

        audit["tool_calls"] = [] if result["intent"] == "clarify" else [result["intent"]]
        audit["result"] = "success"
        mode = result["agent_mode"].casefold()
        if any(marker in mode for marker in ("fallback", "unavailable", "rejected", "incomplete")):
            audit_event(principal.user_id, "agent:model", "fallback", conversation_id)
        metadata = {
            "intent": result["intent"],
            "scope": {"project_id": project_id, "release_id": release_id},
            "retrieved_at": result["retrieved_at"],
            "source_ids": result["source_ids"],
            "filters": result["filters"],
            "metrics": result["metrics"],
            "gates": result["gates"],
            "agent_mode": result["agent_mode"],
            "generated_sql": result.get("generated_sql", ""),
            "mcp_tools": result.get("mcp_tools", []),
            "sql_latency_ms": result.get("sql_latency_ms", 0.0),
        }
        conversation_store.append_message(
            principal.user_id, conversation_id, "assistant", result["answer"], metadata
        )
        if hasattr(conversation_store, "record_query_audit"):
            conversation_store.record_query_audit(
                user_id=principal.user_id,
                project_id=project_id,
                release_id=release_id,
                question=payload.question,
                generated_sql=result.get("generated_sql", ""),
                mcp_tool=",".join(result.get("mcp_tools", [])),
                row_count=len(result.get("sql_rows", [])),
                outcome="success",
                latency_ms=float(result.get("sql_latency_ms", 0.0)),
                conversation_id=conversation_id,
            )
        return ChatResponse(
            conversation_id=conversation_id,
            answer=result["answer"],
            intent=result["intent"],
            scope={"project_id": project_id, "release_id": release_id},
            retrieved_at=result["retrieved_at"],
            source_ids=result["source_ids"],
            filters=result["filters"],
            metrics=result["metrics"],
            gates=result["gates"],
            data=result["data"],
            agent_mode=result["agent_mode"],
            generated_sql=result.get("generated_sql", ""),
            mcp_tools=result.get("mcp_tools", []),
            sql_latency_ms=float(result.get("sql_latency_ms", 0.0)),
        )
