"""Local redaction helpers shared by the desktop API inspector.

The inspector intentionally treats request records as sensitive by default.
"""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

SENSITIVE_NAME_PARTS = (
    "authorization",
    "cookie",
    "csrf",
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "private_key",
    "session",
    "signature",
    "credential",
)
REDACTED = "[REDACTED]"
MAX_VISIBLE_VALUE_LENGTH = 300


def is_sensitive_name(name: str) -> bool:
    normalized = name.lower().replace("-", "_")
    return any(fragment in normalized for fragment in SENSITIVE_NAME_PARTS)


def clip(value: Any, limit: int = MAX_VISIBLE_VALUE_LENGTH) -> str:
    text = str(value)
    return text if len(text) <= limit else f"{text[:limit]}… [truncated]"


def redact_headers(headers: dict[str, Any]) -> dict[str, str]:
    return {
        str(name): REDACTED if is_sensitive_name(str(name)) else clip(value)
        for name, value in headers.items()
    }


def redact_url(url: str) -> str:
    parsed = urlsplit(url)
    if not parsed.query:
        return url
    query = [
        (name, REDACTED if is_sensitive_name(name) else value)
        for name, value in parse_qsl(parsed.query, keep_blank_values=True)
    ]
    return urlunsplit((parsed.scheme, parsed.netloc, parsed.path, urlencode(query), parsed.fragment))


def redact_json_value(value: Any, key_hint: str = "") -> Any:
    if key_hint and is_sensitive_name(key_hint):
        return REDACTED
    if isinstance(value, dict):
        return {str(key): redact_json_value(item, str(key)) for key, item in value.items()}
    if isinstance(value, list):
        return [redact_json_value(item, key_hint) for item in value]
    if isinstance(value, str):
        return clip(value)
    return value


def redact_body(body: str | None, content_type: str = "") -> str | None:
    """Return a safe preview, withholding opaque bodies instead of guessing."""
    if not body:
        return None
    normalized_type = content_type.lower()
    try:
        parsed = json.loads(body)
    except (TypeError, ValueError):
        if "application/x-www-form-urlencoded" in normalized_type:
            parsed_form = parse_qsl(body, keep_blank_values=True)
            safe_form = {
                key: REDACTED if is_sensitive_name(key) else clip(value)
                for key, value in parsed_form
            }
            return json.dumps(safe_form, indent=2, ensure_ascii=False)
        return "[Body withheld: non-JSON content]"
    return json.dumps(redact_json_value(parsed), indent=2, ensure_ascii=False)


def redact_record(record: dict[str, Any]) -> dict[str, Any]:
    """Apply a defensive pass before a record is shown or exported."""
    safe = dict(record)
    safe["url"] = redact_url(str(record.get("url", "")))
    for field in ("request_headers", "response_headers"):
        headers = record.get(field)
        if isinstance(headers, dict):
            safe[field] = redact_headers(headers)
    for field in ("request_body", "response_body"):
        body = record.get(field)
        if isinstance(body, str):
            safe[field] = redact_body(body, "application/json")
    return safe
