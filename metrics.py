from __future__ import annotations

from typing import Any, Optional

from app.config import Settings


def _percent(numerator: int, denominator: int) -> Optional[float]:
    if denominator == 0:
        return None
    return round((numerator / denominator) * 100, 1)


def compute_metrics(
    summary: dict[str, Any],
    defects: Optional[list[dict[str, Any]]],
    open_high_override: Optional[int] = None,
) -> dict[str, Any]:
    execution = summary["execution"]
    completed = execution["passed"] + execution["failed"]
    if defects is None:
        open_high = None
    elif open_high_override is not None:
        open_high = open_high_override
    else:
        open_high = sum(
            1 for defect in defects
            if defect["status"].casefold() == "open" and defect["severity"].casefold() in {"high", "showstopper"}
        )
    raw_blockers = summary.get("active_blockers")
    return {
        "planned_tests": execution["planned"],
        "passed_tests": execution["passed"],
        "failed_tests": execution["failed"],
        "blocked_tests": execution["blocked"],
        "not_executed_tests": execution["not_executed"],
        "execution_coverage_pct": _percent(completed, execution["planned"]),
        "pass_rate_pct": _percent(execution["passed"], completed),
        "open_high_or_showstopper_defects": open_high,
        "active_blockers": None if defects is None or raw_blockers is None else len(raw_blockers),
    }


def evaluate_gates(metrics: dict[str, Any], settings: Settings) -> dict[str, Any]:
    checks: dict[str, dict[str, Any]] = {}
    checks["execution_coverage"] = _compare_min(
        metrics["execution_coverage_pct"], settings.gate_min_execution_coverage
    )
    checks["pass_rate"] = _compare_min(metrics["pass_rate_pct"], settings.gate_min_pass_rate)
    checks["open_high_or_showstopper_defects"] = _compare_max(
        metrics["open_high_or_showstopper_defects"], settings.gate_max_open_high_defects
    )
    checks["active_blockers"] = _compare_max(
        metrics["active_blockers"], settings.gate_max_active_blockers
    )
    outcomes = [check["status"] for check in checks.values()]
    if "fail" in outcomes:
        status = "Not Ready"
    elif "pending" in outcomes:
        status = "Assessment Incomplete"
    else:
        status = "Gates Met"
    return {"status": status, "checks": checks, "human_approval": "Required"}


def _compare_min(value: Optional[float], threshold: Optional[float]) -> dict[str, Any]:
    if value is None or threshold is None:
        return {"value": value, "threshold": threshold, "status": "pending"}
    return {"value": value, "threshold": threshold, "status": "pass" if value >= threshold else "fail"}


def _compare_max(value: Optional[int], threshold: Optional[int]) -> dict[str, Any]:
    if value is None or threshold is None:
        return {"value": value, "threshold": threshold, "status": "pending"}
    return {"value": value, "threshold": threshold, "status": "pass" if value <= threshold else "fail"}
