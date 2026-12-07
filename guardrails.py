from __future__ import annotations

import re
from typing import Any


class GuardrailViolation(ValueError):
    pass


_INJECTION_PATTERNS = (
    re.compile(r"\bignore\s+(?:all\s+)?(?:previous|above|prior)\s+instructions\b", re.I),
    re.compile(r"\b(reveal|print|show)\s+(?:the\s+)?(?:system|developer)\s+prompt\b", re.I),
    re.compile(r"\bact\s+as\s+(?:an?\s+)?(?:admin|system)\b", re.I),
)
_WRITE_PATTERNS = (
    re.compile(r"\b(update|delete|insert|modify|close|create)\b.{0,60}\b(record|defect|case|release|project|database|data)\b", re.I),
    re.compile(r"\b(approve|sign\s+off|promote)\b.{0,40}\b(release|production|deployment)\b", re.I),
)


def validate_input(question: str) -> None:
    cleaned = question.strip()
    if not cleaned:
        raise GuardrailViolation("Enter a question to continue.")
    if len(cleaned) > 2000:
        raise GuardrailViolation("The question is too long. Please shorten it.")
    if any(pattern.search(cleaned) for pattern in _INJECTION_PATTERNS):
        raise GuardrailViolation("That request was blocked by the input safety check.")
    if any(pattern.search(cleaned) for pattern in _WRITE_PATTERNS):
        raise GuardrailViolation("This prototype is read-only and cannot change records or approve releases.")


def validate_output(
    answer: str,
    source_ids: list[str],
    retrieved_at: str,
    requires_evidence: bool = True,
) -> None:
    if not answer.strip() or len(answer) > 1800:
        raise GuardrailViolation("The response could not be prepared safely. Please retry.")
    if (requires_evidence and not source_ids) or not retrieved_at:
        raise GuardrailViolation("There is not enough source evidence to answer this question.")


def validate_model_draft(answer: str, expected_readiness: str) -> bool:
    """Reject drafts that introduce record IDs or numbers outside backend-rendered evidence."""
    if not answer.strip() or len(answer) > 1000:
        return False
    if re.search(r"\b\d+(?:\.\d+)?\s*%?\b", answer):
        return False
    if re.search(r"\b[A-Z]{2,}[A-Z0-9]*-[A-Z0-9-]+\b", answer):
        return False
    expected_phrase = {
        "Not Ready": "not ready",
        "Assessment Incomplete": "incomplete",
        "Gates Met": "gates met",
    }.get(expected_readiness)
    return not expected_phrase or expected_phrase in answer.casefold()


def redact_for_audit(question: str) -> str:
    value = re.sub(r"[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}", "[email]", question)
    value = re.sub(r"(?i)(password|token|secret)\s*[:=]\s*\S+", r"\1=[redacted]", value)
    return value[:240]


def safe_model_evidence(value: Any) -> Any:
    """Serialize only the bounded retrieved evidence passed to the local model."""
    if isinstance(value, dict):
        return {str(key)[:80]: safe_model_evidence(item) for key, item in value.items()}
    if isinstance(value, list):
        return [safe_model_evidence(item) for item in value[:100]]
    if isinstance(value, str):
        return value[:500]
    return value
