from __future__ import annotations

import logging
import time
from contextlib import contextmanager
from typing import Iterator

from app.guardrails import redact_for_audit

logger = logging.getLogger("test_calibre_copilot.audit")


def audit_event(
    user_id: str,
    action: str,
    outcome: str,
    resource_id: str = "",
    scope: str = "",
) -> None:
    logger.info(
        "user=%s action=%s resource=%s scope=%s outcome=%s",
        user_id,
        action,
        resource_id[:100],
        scope[:200],
        outcome,
    )


@contextmanager
def audit_query(username: str, question: str, project_id: str, release_id: str) -> Iterator[dict[str, object]]:
    started = time.perf_counter()
    outcome: dict[str, object] = {"tool_calls": [], "result": "started"}
    try:
        yield outcome
    except Exception:
        outcome["result"] = "error"
        raise
    finally:
        elapsed_ms = round((time.perf_counter() - started) * 1000, 1)
        logger.info(
            "user=%s query=%r scope=%s/%s tools=%s outcome=%s latency_ms=%s",
            username,
            redact_for_audit(question),
            project_id,
            release_id,
            ",".join(str(tool) for tool in outcome["tool_calls"]),
            outcome["result"],
            elapsed_ms,
        )
