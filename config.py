from __future__ import annotations

import os
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

from dotenv import load_dotenv

load_dotenv()
PROJECT_ROOT = Path(__file__).resolve().parents[1]


def _load_json_env(name: str, default: Any) -> Any:
    raw = os.getenv(name, "").strip()
    return json.loads(raw) if raw else default


def _load_json_file(path_value: str) -> dict[str, Any]:
    path = Path(path_value)
    if not path.is_absolute():
        path = PROJECT_ROOT / path
    try:
        loaded = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    if not isinstance(loaded, dict):
        raise ValueError("RBAC policy must be a JSON object keyed by role.")
    return loaded


def _optional_float(name: str) -> Optional[float]:
    value = os.getenv(name, "").strip()
    return float(value) if value else None


def _optional_int(name: str) -> Optional[int]:
    value = os.getenv(name, "").strip()
    return int(value) if value else None


@dataclass(frozen=True)
class Settings:
    app_env: str
    auth_mode: str
    demo_users: dict[str, dict[str, Any]]
    rbac_policy: dict[str, dict[str, Any]]
    demo_project_ids: tuple[str, ...]
    conversation_db_path: Path
    conversation_backend: str
    postgres_url: str
    pgvector_enabled: bool
    pgvector_dimensions: Optional[int]
    chat_retention_days: int
    session_idle_minutes: int
    session_absolute_hours: int
    data_mode: str
    mysql_host: str
    mysql_port: int
    mysql_database: str
    mysql_user: str
    mysql_password: str
    mysql_defect_status_map: dict[str, str]
    mysql_defect_severity_map: dict[str, str]
    ollama_enabled: bool
    ollama_base_url: str
    ollama_model: str
    ollama_allowed_hosts: tuple[str, ...]
    gate_min_execution_coverage: Optional[float]
    gate_min_pass_rate: Optional[float]
    gate_max_open_high_defects: Optional[int]
    gate_max_active_blockers: Optional[int]
    api_base_url: str


def get_settings() -> Settings:
    projects = tuple(
        project_id.strip()
        for project_id in os.getenv("DEMO_PROJECT_IDS", "TC-DEMO-PAY").split(",")
        if project_id.strip()
    )
    demo_users = _load_json_env(
        "DEMO_USERS_JSON",
        {
            "demo": {
                "user_id": "demo-user-001",
                "password": "demo",
                "role": "qa_lead",
                "project_ids": ["TC-DEMO-PAY"],
            }
        },
    )
    if not isinstance(demo_users, dict):
        raise ValueError("DEMO_USERS_JSON must be an object keyed by username.")
    seen_user_ids: set[str] = set()
    for username, account in demo_users.items():
        if not isinstance(account, dict) or not isinstance(account.get("password"), str) or not account.get("role"):
            raise ValueError(f"Demo account {username!r} must have a password and role.")
        user_id = str(account.get("user_id") or username)
        if user_id in seen_user_ids:
            raise ValueError("Each configured demo account must have a unique user_id.")
        seen_user_ids.add(user_id)
    policy_file = os.getenv("RBAC_POLICY_FILE", "config/rbac_policy.example.json")
    db_path = Path(os.getenv("CONVERSATION_DB_PATH", "data/conversations.sqlite3"))
    if not db_path.is_absolute():
        db_path = PROJECT_ROOT / db_path
    backend = os.getenv("CHAT_STORE_BACKEND", "sqlite").strip().lower()
    if backend not in {"sqlite", "postgres"}:
        raise ValueError("CHAT_STORE_BACKEND must be 'sqlite' or 'postgres'.")
    postgres_url = os.getenv("CHAT_POSTGRES_URL", "").strip()
    if backend == "postgres" and not postgres_url:
        raise ValueError("CHAT_POSTGRES_URL is required when CHAT_STORE_BACKEND=postgres.")
    pgvector_dimensions = _optional_int("PGVECTOR_DIMENSIONS")
    pgvector_enabled = os.getenv("PGVECTOR_ENABLED", "false").strip().lower() == "true"
    if pgvector_enabled and (pgvector_dimensions is None or pgvector_dimensions < 1):
        raise ValueError("Set an approved positive PGVECTOR_DIMENSIONS value when PGVECTOR_ENABLED=true.")
    if pgvector_enabled and backend != "postgres":
        raise ValueError("PGVECTOR_ENABLED requires CHAT_STORE_BACKEND=postgres.")
    data_mode = os.getenv("DATA_MODE", "synthetic").strip().lower()
    if data_mode not in {"synthetic", "mysql"}:
        raise ValueError("DATA_MODE must be 'synthetic' or 'mysql'.")
    auth_mode = os.getenv("AUTH_MODE", "auto").strip().lower()
    if auth_mode not in {"auto", "mysql", "demo"}:
        raise ValueError("AUTH_MODE must be 'auto', 'mysql', or 'demo'.")
    mysql_host = os.getenv("MYSQL_HOST", "127.0.0.1").strip()
    mysql_database = os.getenv("MYSQL_DATABASE", "").strip()
    mysql_user = os.getenv("MYSQL_USER", "").strip()
    mysql_password = os.getenv("MYSQL_PASSWORD", "")
    if data_mode == "mysql" and not all((mysql_host, mysql_database, mysql_user, mysql_password)):
        raise ValueError("DATA_MODE=mysql requires MYSQL_HOST, MYSQL_DATABASE, MYSQL_USER, and MYSQL_PASSWORD in .env.")
    status_map = _load_json_env("MYSQL_DEFECT_STATUS_MAP_JSON", {})
    severity_map = _load_json_env("MYSQL_DEFECT_SEVERITY_MAP_JSON", {})
    if not isinstance(status_map, dict) or not isinstance(severity_map, dict):
        raise ValueError("MySQL defect mapping settings must be JSON objects keyed by source code.")
    return Settings(
        app_env=os.getenv("APP_ENV", "development").strip().lower(),
        auth_mode=auth_mode,
        demo_users=demo_users,
        rbac_policy=_load_json_file(policy_file),
        demo_project_ids=projects,
        conversation_db_path=db_path,
        conversation_backend=backend,
        postgres_url=postgres_url,
        pgvector_enabled=pgvector_enabled,
        pgvector_dimensions=pgvector_dimensions,
        chat_retention_days=int(os.getenv("CHAT_RETENTION_DAYS", "30")),
        session_idle_minutes=int(os.getenv("SESSION_IDLE_MINUTES", "30")),
        session_absolute_hours=int(os.getenv("SESSION_ABSOLUTE_HOURS", "8")),
        data_mode=data_mode,
        mysql_host=mysql_host,
        mysql_port=int(os.getenv("MYSQL_PORT", "3306")),
        mysql_database=mysql_database,
        mysql_user=mysql_user,
        mysql_password=mysql_password,
        mysql_defect_status_map={str(k): str(v) for k, v in status_map.items()},
        mysql_defect_severity_map={str(k): str(v) for k, v in severity_map.items()},
        ollama_enabled=os.getenv("OLLAMA_ENABLED", "false").strip().lower() == "true",
        ollama_base_url=os.getenv("OLLAMA_BASE_URL", "").strip(),
        ollama_model=os.getenv("OLLAMA_MODEL", "").strip(),
        ollama_allowed_hosts=tuple(
            host.strip().casefold()
            for host in os.getenv("OLLAMA_ALLOWED_HOSTS", "localhost,127.0.0.1,::1").split(",")
            if host.strip()
        ),
        gate_min_execution_coverage=_optional_float("GATE_MIN_EXECUTION_COVERAGE"),
        gate_min_pass_rate=_optional_float("GATE_MIN_PASS_RATE"),
        gate_max_open_high_defects=_optional_int("GATE_MAX_OPEN_HIGH_DEFECTS"),
        gate_max_active_blockers=_optional_int("GATE_MAX_ACTIVE_BLOCKERS"),
        api_base_url=os.getenv("API_BASE_URL", "http://127.0.0.1:8000").rstrip("/"),
    )
