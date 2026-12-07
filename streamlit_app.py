from __future__ import annotations

import requests
import streamlit as st

from app.config import get_settings

settings = get_settings()
st.set_page_config(page_title="Test Calibre Copilot", page_icon="🧪", layout="wide")
st.title("Test Calibre Copilot")
mode_label = "MySQL read-only mode" if settings.data_mode == "mysql" else "synthetic fixtures"
st.caption(f"Read-only Test Calibre Copilot · {mode_label} · chat history is stored separately")


def _api_error(response: requests.Response) -> str:
    try:
        payload = response.json()
        return str(payload.get("detail", "The service returned an error."))
    except ValueError:
        return "The service could not be reached. Start the FastAPI service and retry."


def _percent(value) -> str:
    return "N/A" if value is None else f"{value:.1f}%"


def _render_records(rows: list[dict] | None) -> None:
    if not rows:
        return
    st.markdown("**Matching records**")
    st.dataframe(rows, use_container_width=True, hide_index=True)


def _render_evidence(meta: dict) -> None:
    metrics = meta.get("metrics", {})
    gates = meta.get("gates", {})
    if metrics or gates.get("status"):
        columns = st.columns(4)
        columns[0].metric("Coverage", _percent(metrics.get("execution_coverage_pct")))
        columns[1].metric("Pass rate", _percent(metrics.get("pass_rate_pct")))
        open_high = metrics.get("open_high_or_showstopper_defects")
        columns[2].metric("Open high defects", "—" if open_high is None else open_high)
        columns[3].metric("Release gates", gates.get("status", "—"))
    if "planned_tests" in metrics:
        st.caption(
            f"Tests: {metrics.get('planned_tests', 0)} planned · "
            f"{metrics.get('passed_tests', 0)} passed · "
            f"{metrics.get('failed_tests', 0)} failed · "
            f"{metrics.get('blocked_tests', 0)} blocked · "
            f"{metrics.get('not_executed_tests', 0)} not executed"
        )
    source_ids = meta.get("source_ids", [])
    source_preview = ", ".join(source_ids[:5])
    if len(source_ids) > 5:
        source_preview += f" (+{len(source_ids) - 5} more)"
    st.caption(
        f"Retrieved: {meta.get('retrieved_at', '—')} · Sources: {source_preview or 'none'}"
    )
    if meta.get("filters"):
        st.caption(f"Filters: {meta['filters']} · Agent: {meta.get('agent_mode', '—')}")
    if meta.get("generated_sql"):
        tools_label = ", ".join(meta.get("mcp_tools") or []) or "none"
        latency = meta.get("sql_latency_ms", 0.0)
        with st.expander(f"Generated SQL & MCP execution ({tools_label} · {latency:.1f} ms)"):
            st.code(meta["generated_sql"], language="sql")
    _render_records(meta.get("rows"))


if "api_client" not in st.session_state:
    st.session_state.api_client = requests.Session()
if "user" not in st.session_state:
    st.session_state.user = None
if "csrf_token" not in st.session_state:
    st.session_state.csrf_token = ""
if "messages" not in st.session_state:
    st.session_state.messages = []
if "conversation_id" not in st.session_state:
    st.session_state.conversation_id = None
if "active_scope" not in st.session_state:
    st.session_state.active_scope = None

client: requests.Session = st.session_state.api_client
csrf_headers = {"X-CSRF-Token": st.session_state.csrf_token}


def _clear_expired_login() -> None:
    client.cookies.clear()
    st.session_state.user = None
    st.session_state.csrf_token = ""
    st.session_state.messages = []
    st.session_state.conversation_id = None
    st.session_state.active_scope = None
    st.rerun()


def _handle_request_error(error: requests.RequestException) -> None:
    response = getattr(error, "response", None)
    if response is not None and response.status_code == 401:
        _clear_expired_login()


if not st.session_state.user:
    st.info(
        "Sign in with your TestCalibre MySQL account (or configured demo account). "
        "Sessions and chat history are stored in PostgreSQL."
    )
    with st.form("login_form"):
        username = st.text_input("Username", value="demo")
        password = st.text_input("Password", value="demo", type="password")
        submit = st.form_submit_button("Sign in", type="primary")
    if submit:
        try:
            response = client.post(
                f"{settings.api_base_url}/auth/login",
                json={"username": username, "password": password},
                timeout=10,
            )
            if response.ok:
                body = response.json()
                st.session_state.user = {
                    "username": body["username"],
                    "role": body["role"],
                    "user_id": body["user_id"],
                    "auth_source": body.get("auth_source", "demo"),
                    "permissions": body.get("permissions", []),
                }
                st.session_state.csrf_token = body["csrf_token"]
                st.session_state.messages = []
                st.session_state.conversation_id = None
                st.session_state.active_scope = None
                st.rerun()
            st.error(_api_error(response))
        except requests.RequestException:
            st.error("The service could not be reached. Start the FastAPI service and retry.")
    st.stop()


try:
    projects_response = client.get(f"{settings.api_base_url}/api/projects", timeout=10)
    projects_response.raise_for_status()
    project_items = projects_response.json()
except requests.RequestException as error:
    _handle_request_error(error)
    st.error("Your session may have expired, or the service could not be reached. Sign in again or retry.")
    st.stop()

if not project_items:
    st.warning("No projects are available to this role.")
    st.stop()

project_labels = {
    item["project_id"]: f"{item['name']} · {item['project_id']}"
    for item in project_items
}
pending_scope = st.session_state.pop("pending_scope", None)
if pending_scope:
    st.session_state["selected_project"], st.session_state["selected_release"] = pending_scope
default_project = st.session_state.get("selected_project", next(iter(project_labels)))
if default_project not in project_labels:
    default_project = next(iter(project_labels))
    st.session_state["selected_project"] = default_project

with st.sidebar:
    st.write(f"Signed in as **{st.session_state.user['username']}**")
    st.caption(
        f"Role: {st.session_state.user['role']} · Auth: {st.session_state.user.get('auth_source', 'demo')}"
    )
    perms = st.session_state.user.get("permissions") or []
    if perms:
        st.caption(f"Permissions: {', '.join(perms)}")
    st.caption(f"History retention: {settings.chat_retention_days} days")
    selected_project = st.selectbox(
        "Project",
        list(project_labels),
        index=list(project_labels).index(default_project),
        format_func=lambda key: project_labels[key],
        key="selected_project",
    )
    try:
        release_response = client.get(
            f"{settings.api_base_url}/api/releases",
            params={"project_id": selected_project},
            timeout=10,
        )
        release_response.raise_for_status()
        release_items = release_response.json()
    except requests.RequestException as error:
        _handle_request_error(error)
        st.error("Could not load releases for the selected project.")
        st.stop()

    if not release_items:
        st.warning("No releases are available for this project.")
        st.stop()

    release_labels = {
        item["release_id"]: f"{item['name']} · {item['release_id']}"
        for item in release_items
    }
    default_release = st.session_state.get("selected_release", next(iter(release_labels)))
    if default_release not in release_labels:
        default_release = next(iter(release_labels))
        st.session_state["selected_release"] = default_release
    selected_release = st.selectbox(
        "Release",
        list(release_labels),
        index=list(release_labels).index(default_release),
        format_func=lambda key: release_labels[key],
        key="selected_release",
    )
    if st.button("↻ Refresh database snapshot", use_container_width=True):
        st.rerun()

current_scope = (selected_project, selected_release)
if st.session_state.active_scope and st.session_state.active_scope != current_scope:
    st.session_state.conversation_id = None
    st.session_state.messages = []
    st.session_state.active_scope = None
    st.sidebar.info("Scope changed. A new conversation will start so the prior chat stays isolated.")

try:
    history_response = client.get(f"{settings.api_base_url}/api/conversations", timeout=10)
    history_response.raise_for_status()
    saved_conversations = history_response.json()
except requests.RequestException as error:
    _handle_request_error(error)
    st.error("Chat history could not be loaded for this account.")
    st.stop()

with st.sidebar:
    if st.button("＋ New conversation", use_container_width=True):
        try:
            response = client.post(
                f"{settings.api_base_url}/api/conversations",
                headers=csrf_headers,
                json={
                    "project_id": selected_project,
                    "release_id": selected_release,
                    "title": "New chat",
                },
                timeout=10,
            )
            response.raise_for_status()
            opened = response.json()
            st.session_state.conversation_id = opened["conversation_id"]
            st.session_state.active_scope = current_scope
            st.session_state.messages = []
            st.rerun()
        except requests.RequestException as error:
            _handle_request_error(error)
            st.error("Could not start a new conversation.")

    st.markdown("**Previous conversations**")
    for saved in saved_conversations[:20]:
        st.text(str(saved["title"])[:100])
        if st.button(
            f"Open · {saved['updated_at'][:16]}",
            key=f"open_{saved['conversation_id']}",
            use_container_width=True,
        ):
            try:
                response = client.get(
                    f"{settings.api_base_url}/api/conversations/{saved['conversation_id']}",
                    timeout=10,
                )
                response.raise_for_status()
                opened = response.json()
                st.session_state.conversation_id = opened["conversation_id"]
                st.session_state.active_scope = (
                    opened["project_id"],
                    opened["release_id"],
                )
                st.session_state.pending_scope = (
                    opened["project_id"],
                    opened["release_id"],
                )
                st.session_state.messages = [
                    {
                        "role": message["role"],
                        "content": message["content"],
                        "meta": message.get("metadata", {}),
                    }
                    for message in opened["messages"]
                ]
                st.rerun()
            except requests.RequestException as error:
                _handle_request_error(error)
                st.error("That conversation could not be resumed.")

    if st.session_state.conversation_id and st.button(
        "Delete this conversation",
        use_container_width=True,
    ):
        try:
            response = client.delete(
                f"{settings.api_base_url}/api/conversations/{st.session_state.conversation_id}",
                headers=csrf_headers,
                timeout=10,
            )
            response.raise_for_status()
            st.session_state.conversation_id = None
            st.session_state.active_scope = None
            st.session_state.messages = []
            st.rerun()
        except requests.RequestException as error:
            _handle_request_error(error)
            st.error("That conversation could not be deleted.")

    if st.button("Sign out", use_container_width=True):
        try:
            client.post(
                f"{settings.api_base_url}/auth/logout",
                headers=csrf_headers,
                timeout=5,
            )
        except requests.RequestException:
            pass
        st.session_state.clear()
        st.rerun()

# Live Release Overview pulled directly from the backend repository
overview_data = None
try:
    overview_response = client.get(
        f"{settings.api_base_url}/api/overview",
        params={"project_id": selected_project, "release_id": selected_release},
        timeout=15,
    )
    if overview_response.ok:
        overview_data = overview_response.json()
except requests.RequestException as error:
    _handle_request_error(error)

if overview_data:
    proj = overview_data["project"]
    rel = overview_data["release"]
    ov_metrics = overview_data["metrics"]
    ov_gates = overview_data["gates"]
    defect_sum = overview_data.get("defect_summary") or {}

    with st.container(border=True):
        header_left, header_right = st.columns([3, 1])
        header_left.subheader(f"{proj['name']} — {rel['name']}")
        header_left.caption(
            f"Project status: {proj.get('status', 'Unknown')} · RAG: {proj.get('rag', 'Unknown')} · "
            f"Snapshot: {overview_data.get('retrieved_at', '—')}"
        )
        gate_status = ov_gates.get("status", "Assessment Incomplete")
        if gate_status == "Gates Met":
            header_right.success(f"Gates: {gate_status}")
        elif gate_status == "Not Ready":
            header_right.error(f"Gates: {gate_status}")
        else:
            header_right.warning(f"Gates: {gate_status}")

        kpis = st.columns(5)
        kpis[0].metric("Planned Tests", ov_metrics.get("planned_tests", 0))
        kpis[1].metric(
            "Passed / Failed",
            f"{ov_metrics.get('passed_tests', 0)} / {ov_metrics.get('failed_tests', 0)}",
        )
        kpis[2].metric("Execution Coverage", _percent(ov_metrics.get("execution_coverage_pct")))
        kpis[3].metric("Pass Rate", _percent(ov_metrics.get("pass_rate_pct")))
        kpis[4].metric("Total Defects", defect_sum.get("total", "—"))

        with st.expander("View live database records (Failed cases, Defects & Gate checks)"):
            tab_failed, tab_defects, tab_gates = st.tabs(
                ["Failed Test Cases", "Latest Defects", "Release Gate Checks"]
            )
            with tab_failed:
                failed_rows = overview_data.get("failed_cases", [])
                if failed_rows:
                    st.dataframe(failed_rows, use_container_width=True, hide_index=True)
                else:
                    st.info("No failed test cases found in this release.")
            with tab_defects:
                defect_rows = overview_data.get("recent_defects", [])
                if defect_sum.get("has_unmapped_codes"):
                    sev_desc = ", ".join(
                        f"{k}: {v}" for k, v in (defect_sum.get("severity_counts") or {}).items()
                    )
                    stat_desc = ", ".join(
                        f"{k}: {v}" for k, v in (defect_sum.get("status_counts") or {}).items()
                    )
                    st.caption(
                        f"Total in DB: {defect_sum.get('total', 0)} "
                        f"(showing latest {len(defect_rows)}). "
                        f"Severity codes: [{sev_desc}] · Status codes: [{stat_desc}]"
                    )
                if defect_rows:
                    st.dataframe(defect_rows, use_container_width=True, hide_index=True)
                else:
                    st.info("No defects found in this release.")
            with tab_gates:
                checks = ov_gates.get("checks", {})
                gate_rows = [
                    {
                        "Check": name,
                        "Measured Value": details.get("value"),
                        "Threshold": details.get("threshold") if details.get("threshold") is not None else "Not configured",
                        "Status": details.get("status"),
                    }
                    for name, details in checks.items()
                ]
                st.dataframe(gate_rows, use_container_width=True, hide_index=True)

st.caption(
    f"Current chat scope: Project {selected_project} / {release_labels[selected_release]} · "
    "History saved in app-owned PostgreSQL/SQLite store"
)

suggestions = st.columns(5)
for column, question in zip(
    suggestions,
    (
        "Show execution progress",
        "What failed in the latest UAT cycle?",
        "Show defects",
        "What is the project health?",
        "Is this release ready?",
    ),
):
    column.button(
        question,
        key=f"suggest_{question}",
        use_container_width=True,
        on_click=lambda q=question: st.session_state.update(pending_question=q),
    )

for item in st.session_state.messages:
    with st.chat_message(item["role"]):
        st.text(item["content"])
        if item["role"] == "assistant" and item.get("meta", {}).get("retrieved_at"):
            _render_evidence(item["meta"])

pending = st.session_state.pop("pending_question", None)
question = st.chat_input("Ask about this project or release") or pending
if question:
    st.session_state.active_scope = current_scope
    if not st.session_state.conversation_id:
        try:
            created = client.post(
                f"{settings.api_base_url}/api/conversations",
                headers=csrf_headers,
                json={
                    "project_id": selected_project,
                    "release_id": selected_release,
                    "title": "New chat",
                },
                timeout=10,
            )
            created.raise_for_status()
            st.session_state.conversation_id = created.json()["conversation_id"]
        except requests.RequestException as error:
            _handle_request_error(error)
            st.error("Could not start a conversation. Check your permissions and retry.")
            st.stop()

    st.session_state.messages.append({"role": "user", "content": question})
    with st.chat_message("user"):
        st.text(question)

    with st.chat_message("assistant"):
        with st.spinner("Retrieving current evidence…"):
            try:
                response = client.post(
                    f"{settings.api_base_url}/api/chat",
                    headers=csrf_headers,
                    json={
                        "question": question,
                        "project_id": selected_project,
                        "release_id": selected_release,
                        "conversation_id": st.session_state.conversation_id,
                    },
                    timeout=180,
                )
                if response.ok:
                    result = response.json()
                    st.session_state.conversation_id = result["conversation_id"]
                    st.text(result["answer"])
                    rows = (
                        result.get("data", {}).get("sql_rows")
                        or result.get("data", {}).get("defects")
                        or result.get("data", {}).get("test_cases")
                    )
                    meta = {
                        key: result[key]
                        for key in (
                            "intent",
                            "scope",
                            "retrieved_at",
                            "source_ids",
                            "filters",
                            "metrics",
                            "gates",
                            "agent_mode",
                            "generated_sql",
                            "mcp_tools",
                            "sql_latency_ms",
                        )
                    }
                    if rows:
                        meta["rows"] = rows
                    _render_evidence(meta)
                    st.session_state.messages.append(
                        {
                            "role": "assistant",
                            "content": result["answer"],
                            "meta": meta,
                        }
                    )
                else:
                    if response.status_code == 401:
                        _clear_expired_login()
                    message = _api_error(response)
                    st.error(message)
                    st.session_state.messages.append(
                        {"role": "assistant", "content": message}
                    )
            except requests.Timeout:
                message = (
                    "Chat timed out after 180 seconds. Check Ollama model loading "
                    "and the FastAPI terminal."
                )
                st.error(message)
                st.session_state.messages.append(
                    {"role": "assistant", "content": message}
                )
            except requests.RequestException:
                message = "The service could not be reached. Check that FastAPI is running, then retry."
                st.error(message)
                st.session_state.messages.append(
                    {"role": "assistant", "content": message}
                )
