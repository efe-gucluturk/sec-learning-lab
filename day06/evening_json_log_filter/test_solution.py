"""Tests for the JSON log filter. Uses sample strings and temporary files only."""

import argparse

import pytest
import solution


def test_parse_lines_skips_blank_and_counts_bad():
    lines = ['{"source": "web"}', "", "   ", "not json", "[1, 2]", "42"]
    assert solution.parse_lines(lines) == ([{"source": "web"}], 3)


def test_parse_filter_splits_on_first_equals():
    assert solution.parse_filter("query=a=b") == ("query", "a=b")
    assert solution.parse_filter("user=") == ("user", "")


@pytest.mark.parametrize("text", ["user", "=alice", ""])
def test_parse_filter_rejects_bad_input(text):
    with pytest.raises(argparse.ArgumentTypeError):
        solution.parse_filter(text)


def test_matches_requires_all_filters():
    event = {"user": "alice", "status": 401, "ok": False, "note": None}
    assert solution.matches(event, [])
    assert solution.matches(event, [("user", "alice"), ("status", "401")])
    assert solution.matches(event, [("ok", "false"), ("note", "null")])
    assert not solution.matches(event, [("user", "alice"), ("status", "200")])
    assert not solution.matches(event, [("missing", "null")])


@pytest.mark.parametrize(("event", "expected"), [
    ({"level": "ERROR"}, True),
    ({"level": "critical"}, True),
    ({"level": "info"}, False),
    ({"status": 399}, False),
    ({"status": 400}, True),
    ({"status": "503"}, True),
    ({"status": "failed"}, False),
    ({"status": None}, False),
    ({"status": float("inf")}, False),
    ({}, False),
])
def test_is_anomaly(event, expected):
    assert solution.is_anomaly(event) is expected


def test_count_anomalies_per_source():
    events = [
        {"ip": "10.0.0.1", "status": 401},
        {"ip": "10.0.0.1", "level": "error"},
        {"ip": "10.0.0.2", "status": 200},
        {"status": 500},
    ]
    counts = solution.count_anomalies(events, "ip")
    assert counts == {"10.0.0.1": 2, "(unknown)": 1}


def test_count_anomalies_handles_non_string_source():
    events = [{"source": ["a"], "status": 500}]
    assert solution.count_anomalies(events) == {'["a"]': 1}


def test_main_filters_and_reports(tmp_path, capsys):
    log = tmp_path / "app.log"
    log.write_text(
        '{"source": "web", "user": "alice", "status": 401}\n'
        '{"source": "web", "user": "bob", "status": 500}\n'
        '{"source": "db", "user": "alice", "level": "info"}\n'
        "broken line\n",
        encoding="utf-8-sig",
    )
    assert solution.main([str(log), "-f", "user=alice"]) == 0
    out = capsys.readouterr().out
    assert "3 read, 2 matched, 1 bad lines" in out
    assert "Anomalies: 1" in out
    assert "1  'web'" in out
    assert "'db'" not in out


def test_main_escapes_control_characters(tmp_path, capsys):
    log = tmp_path / "app.log"
    log.write_text('{"source": "\\u001b[2Jevil", "status": 500}\n')
    assert solution.main([str(log)]) == 0
    out = capsys.readouterr().out
    assert "\x1b" not in out
    assert "\\x1b[2Jevil" in out


def test_main_rejects_missing_file(tmp_path, capsys):
    assert solution.main([str(tmp_path / "nope.log")]) == 1
    assert "cannot read log file" in capsys.readouterr().err
