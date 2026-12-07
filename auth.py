from __future__ import annotations

import hashlib
import hmac
import logging
from dataclasses import dataclass
from typing import Any, Optional

from fastapi import HTTPException, Request

from app.config import Settings
from app.memory import ConversationStore
from app.postgres_memory import PostgresConversationStore

SESSION_COOKIE_NAME = "tc_session"
_logger = logging.getLogger("test_calibre_copilot.audit")


@dataclass(frozen=True)
class Principal:
    user_id: str
    username: str
    role: str
    permissions: frozenset[str]
    allowed_project_ids: frozenset[str]
    auth_source: str = "demo"
    account_id: str = ""


def _verify_password_hash(password: str, stored_hash: str) -> bool:
    """Verify plaintext password against LoopBack bcrypt or SHA-256/plaintext test hash."""
    if not stored_hash:
        return False
    if stored_hash.startswith(("$2a$", "$2b$", "$2y$")):
        try:
            import bcrypt  # type: ignore[import-not-found]

            return bcrypt.checkpw(password.encode("utf-8"), stored_hash.encode("utf-8"))
        except ImportError:
            _logger.warning("auth bcrypt_unavailable=true")
            return False
    if stored_hash.startswith("sha256:"):
        digest = hashlib.sha256(password.encode("utf-8")).hexdigest()
        return hmac.compare_digest(digest, stored_hash.split(":", 1)[1])
    return hmac.compare_digest(password, stored_hash)


# Maps TestCalibre MySQL `permission` / `s_rule_module` module keywords to Copilot read actions.
_MYSQL_MODULE_ACTION_MAP: dict[str, tuple[str, ...]] = {
    "project": ("projects:read", "project_health:read"),
    "release": ("releases:read",),
    "execution": ("execution:read",),
    "testsuite": ("execution:read",),
    "test suite": ("execution:read",),
    "testcase": ("test_cases:read",),
    "test case": ("test_cases:read",),
    "defect": ("defects:read",),
    "bug": ("defects:read",),
    "dashboard": ("project_health:read", "execution:read", "releases:read"),
    "report": ("project_health:read", "execution:read", "releases:read"),
    "agent": ("agent:use",),
    "copilot": ("agent:use",),
    "rtm": ("releases:read",),
}

# Maps TestCalibre MySQL table names to required Copilot read actions for table-level RBAC.
TABLE_ACTION_REQUIREMENTS: dict[str, str] = {
    "s_project": "projects:read",
    "s_project_kpi": "project_health:read",
    "s_release": "releases:read",
    "s_release_kpi": "releases:read",
    "s_project_activity": "releases:read",
    "s_riskissue": "releases:read",
    "s_rtm": "releases:read",
    "s_testcase": "test_cases:read",
    "s_testcase_steps": "test_cases:read",
    "s_testcasefinal": "execution:read",
    "s_testsuite": "execution:read",
    "s_testexecution": "execution:read",
    "s_testcaserun": "execution:read",
    "s_defect": "defects:read",
    "s_defectstatusmaster": "defects:read",
    "s_severity": "defects:read",
    "severitymaster": "defects:read",
    "s_defecttypemaster": "defects:read",
}


def _map_mysql_modules_to_actions(db_modules: list[str], role: str) -> set[str]:
    """Translate MySQL `permission` / `s_rule_module` entries into Copilot read actions."""
    if role.casefold() == "admin":
        return {
            "projects:read",
            "releases:read",
            "agent:use",
            "project_health:read",
            "execution:read",
            "defects:read",
            "test_cases:read",
            "conversations:manage",
        }
    mapped: set[str] = set()
    for module_name in db_modules:
        lowered = module_name.casefold()
        for keyword, actions in _MYSQL_MODULE_ACTION_MAP.items():
            if keyword in lowered:
                mapped.update(actions)
    if mapped:
        # Authenticated MySQL users with at least one read module can use the chat/history UI.
        mapped.update({"agent:use", "conversations:manage"})
    return mapped


def _principal(
    username: str,
    account: dict[str, Any],
    settings: Settings,
    auth_source: str = "demo",
) -> Principal:
    role = str(account.get("role", ""))
    role_policy = settings.rbac_policy.get(role, {})
    policy_actions = role_policy.get("actions", []) if isinstance(role_policy, dict) else []
    role_projects = role_policy.get("project_ids", []) if isinstance(role_policy, dict) else []
    user_projects = account.get("project_ids", [])
    if not isinstance(policy_actions, list) or not isinstance(role_projects, list) or not isinstance(user_projects, list):
        policy_actions, role_projects, user_projects = [], [], []

    db_modules = account.get("db_modules") or []
    if auth_source == "mysql":
        # MySQL-authenticated users take their project list directly from s_project_members
        # (not limited to DEMO_PROJECT_IDS), and derive actions from MySQL permission tables
        # when available (intersected with policy if both are present, or fallback to policy).
        db_actions = _map_mysql_modules_to_actions(list(map(str, db_modules)), role)
        if db_actions:
            effective_actions = db_actions & set(map(str, policy_actions)) if policy_actions and "*" not in policy_actions else db_actions
        else:
            effective_actions = set(map(str, policy_actions))
        allowed_projects = set(map(str, user_projects))
    else:
        effective_actions = set(map(str, policy_actions))
        if "*" in role_projects:
            allowed_projects = set(map(str, user_projects)) & set(settings.demo_project_ids)
        else:
            allowed_projects = set(map(str, role_projects)) & set(map(str, user_projects)) & set(settings.demo_project_ids)

    return Principal(
        user_id=str(account.get("user_id") or username),
        username=username,
        role=role,
        permissions=frozenset(effective_actions),
        allowed_project_ids=frozenset(allowed_projects),
        auth_source=auth_source,
        account_id=str(account.get("account_id") or ""),
    )


def authenticate(
    username: str,
    password: str,
    settings: Settings,
    repository: Optional[Any] = None,
) -> Principal | None:
    """Authenticate against MySQL `accountuser` when enabled/granted, or demo fallback."""
    use_mysql = settings.auth_mode in {"auto", "mysql"} and repository is not None and hasattr(repository, "get_auth_user_by_username")
    if use_mysql:
        try:
            mysql_user = repository.get_auth_user_by_username(username)
            if mysql_user is not None:
                if _verify_password_hash(password, mysql_user["password_hash"]):
                    return _principal(mysql_user["username"], mysql_user, settings, auth_source="mysql")
                return None
            if settings.auth_mode == "mysql":
                return None
        except PermissionError:
            if settings.auth_mode == "mysql":
                _logger.warning("auth source=mysql outcome=tables_not_granted")
                return None
            _logger.info("auth source=mysql outcome=fallback_to_demo reason=tables_not_granted")

    if settings.auth_mode == "mysql":
        return None
    account = settings.demo_users.get(username)
    if not isinstance(account, dict):
        return None
    configured_password = account.get("password")
    if not isinstance(configured_password, str) or not hmac.compare_digest(password, configured_password):
        return None
    return _principal(username, account, settings, auth_source="demo")


def current_principal(
    request: Request,
    store: ConversationStore | PostgresConversationStore,
    settings: Settings,
    repository: Optional[Any] = None,
) -> tuple[Principal, dict[str, str], str]:
    raw_token = request.cookies.get(SESSION_COOKIE_NAME, "")
    if not raw_token:
        _logger.warning("auth action=protected_request outcome=unauthenticated")
        raise HTTPException(status_code=401, detail="Sign in to use Test Calibre Copilot.")
    session = store.get_session(raw_token, settings.session_idle_minutes)
    if session is None:
        _logger.warning("auth action=protected_request outcome=expired_or_invalid")
        raise HTTPException(status_code=401, detail="Your session expired. Sign in again.")

    if settings.auth_mode in {"auto", "mysql"} and repository is not None and hasattr(repository, "get_auth_user_by_id"):
        try:
            mysql_user = repository.get_auth_user_by_id(session["user_id"])
            if mysql_user is not None:
                return _principal(mysql_user["username"], mysql_user, settings, auth_source="mysql"), session, raw_token
        except PermissionError:
            if settings.auth_mode == "mysql":
                store.revoke_session(raw_token)
                raise HTTPException(status_code=401, detail="MySQL user tables are not accessible.") from None

    if settings.auth_mode != "mysql":
        for username, account in settings.demo_users.items():
            if str(account.get("user_id") or username) == session["user_id"]:
                return _principal(username, account, settings, auth_source="demo"), session, raw_token

    store.revoke_session(raw_token)
    _logger.warning("auth action=protected_request outcome=account_removed user_id=%s", session["user_id"])
    raise HTTPException(status_code=401, detail="This account is no longer available.")


def require_action(principal: Principal, action: str) -> None:
    if action not in principal.permissions and "*" not in principal.permissions:
        _logger.warning("authorization user=%s action=%s outcome=denied", principal.user_id, action)
        raise HTTPException(status_code=403, detail="Your role is not authorized for this action.")


def require_project_access(principal: Principal, project_id: str) -> None:
    if project_id not in principal.allowed_project_ids:
        _logger.warning("authorization user=%s action=project_access project=%s outcome=denied", principal.user_id, project_id[:100])
        raise HTTPException(status_code=403, detail="You do not have access to this project.")


def require_csrf(request: Request, store: ConversationStore | PostgresConversationStore, session: dict[str, str]) -> None:
    supplied = request.headers.get("X-CSRF-Token", "")
    if not supplied or not store.verify_csrf(session, supplied):
        _logger.warning("csrf user=%s outcome=denied", session["user_id"])
        raise HTTPException(status_code=403, detail="The request failed its CSRF check.")
