#!/usr/bin/env python3
"""Deterministic tests for the desktop inspector’s local-safe capture behavior."""

from __future__ import annotations

import json
import queue
import unittest

from api_inspector import CaptureRecord, InspectorApp
from redaction import REDACTED, redact_body, redact_headers, redact_url


class RedactionTests(unittest.TestCase):
    def test_url_query_redaction(self) -> None:
        value = redact_url("https://example.test/api?token=secret&mode=brief")
        self.assertIn("token=%5BREDACTED%5D", value)
        self.assertIn("mode=brief", value)

    def test_sensitive_headers_are_redacted(self) -> None:
        result = redact_headers({"Authorization": "Bearer secret", "Accept": "application/json"})
        self.assertEqual(result["Authorization"], REDACTED)
        self.assertEqual(result["Accept"], "application/json")

    def test_nested_json_body_redaction(self) -> None:
        body = '{"account":"demo","identity":{"api_token":"hidden"}}'
        safe = json.loads(redact_body(body, "application/json") or "{}")
        self.assertEqual(safe["account"], "demo")
        self.assertEqual(safe["identity"]["api_token"], REDACTED)

    def test_opaque_body_is_withheld(self) -> None:
        self.assertEqual(redact_body("raw=secret", "text/plain"), "[Body withheld: non-JSON content]")


class FakeResponse:
    status = 201
    headers = {
        "content-type": "application/json",
        "x-api-key": "not-for-display",
    }


class FakeRequest:
    method = "POST"
    resource_type = "fetch"
    url = "https://authorized.example.test/api/profile?token=not-for-display&mode=brief"
    headers = {
        "content-type": "application/json",
        "authorization": "Bearer not-for-display",
    }
    post_data = '{"display_name":"Demo","session_token":"not-for-display"}'

    def response(self) -> FakeResponse:
        return FakeResponse()


class CaptureCallbackTests(unittest.TestCase):
    def test_callback_queues_metadata_only_redacted_record(self) -> None:
        app = object.__new__(InspectorApp)
        app.events = queue.Queue()
        app._capture_request_finished(FakeRequest())
        event = app.events.get_nowait()
        self.assertIsInstance(event, CaptureRecord)
        assert isinstance(event, CaptureRecord)
        self.assertEqual(event.method, "POST")
        self.assertEqual(event.status, 201)
        self.assertIn("token=%5BREDACTED%5D", event.url)
        self.assertIn("mode=brief", event.url)
        self.assertEqual(event.request_headers["authorization"], REDACTED)
        self.assertEqual(event.response_headers["x-api-key"], REDACTED)
        request_body = json.loads(event.request_body or "{}")
        self.assertEqual(request_body["session_token"], REDACTED)
        self.assertIsNone(event.response_body)


if __name__ == "__main__":
    unittest.main(verbosity=2)
