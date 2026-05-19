"""Unit tests for the structured logging surface."""

from __future__ import annotations

import io
import json

from appsec_kg.observability import (
    bind_run_context,
    clear_context,
    configure,
    get_logger,
)


def test_json_log_event_is_parseable() -> None:
    sink = io.StringIO()
    configure(level="INFO", format="json", stream=sink)
    clear_context()
    run_id = bind_run_context()
    log = get_logger("test")
    log.info("hello_world", phase="unit", count=3)

    line = sink.getvalue().strip().splitlines()[-1]
    event = json.loads(line)
    assert event["event"] == "hello_world"
    assert event["phase"] == "unit"
    assert event["count"] == 3
    assert event["run_id"] == run_id
    assert event["level"] == "info"
    assert "timestamp" in event


def test_console_format_does_not_emit_json() -> None:
    sink = io.StringIO()
    configure(level="INFO", format="console", stream=sink)
    clear_context()
    log = get_logger("test")
    log.info("hello_console")

    output = sink.getvalue()
    assert "hello_console" in output
    # Console renderer never produces a parseable JSON object as the line.
    last_line = output.strip().splitlines()[-1]
    try:
        json.loads(last_line)
    except json.JSONDecodeError:
        return
    raise AssertionError("console renderer unexpectedly produced JSON output")
