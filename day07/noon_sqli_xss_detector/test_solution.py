"""Tests for the SQLi & XSS detector. Uses sample strings and temporary files only."""

import pytest
import solution


@pytest.mark.parametrize(("text", "expected"), [
    ("' OR '1'='1", ("SQLi", "always-true condition")),
    ("5 or 1=1", ("SQLi", "always-true condition")),
    ('" AND "a"="a', ("SQLi", "always-true condition")),
    ("1 UnIoN aLl SeLeCt name FROM users", ("SQLi", "UNION SELECT")),
    ("1; DROP TABLE users", ("SQLi", "stacked query")),
    ("admin'--", ("SQLi", "quote then comment")),
    ("admin') #", ("SQLi", "quote then comment")),
    ("1 AND SLEEP(5)", ("SQLi", "time delay")),
    ("1; WAITFOR DELAY '0:0:5'", ("SQLi", "time delay")),
    ("<ScRiPt>alert(1)</script>", ("XSS", "script tag")),
    ("<img src=x onerror=alert(1)>", ("XSS", "event handler")),
    ("<svg/onload=alert(1)>", ("XSS", "event handler")),
    ('<a href="javascript:alert(1)">x</a>', ("XSS", "javascript: URL")),
    ("<iframe src=//example.test>", ("XSS", "embedding tag")),
])
def test_scan_flags_patterns(text, expected):
    assert expected in solution.scan(text)


@pytest.mark.parametrize("text", [
    "",
    "Hello, world!",
    "O'Brien",
    "rock or roll",
    "color=red or size=10",
    "or 1=10",
    "The workers' union selected a leader",
    "I sleep (a lot); update me later",
    "JavaScript: The Good Parts",
    "turn it on = true",
    "2 < 3 and online=yes",
])
def test_scan_ignores_ordinary_text(text):
    assert solution.scan(text) == []


@pytest.mark.parametrize("text", [
    "%3Cscript%3Ealert(1)%3C%2Fscript%3E",
    "&lt;script&gt;alert(1)&lt;/script&gt;",
])
def test_scan_decodes_input(text):
    assert ("XSS", "script tag") in solution.scan(text)


def test_scan_decodes_plus_as_space():
    assert ("SQLi", "UNION SELECT") in solution.scan("1+union+select+2")


def test_scan_reports_both_categories():
    categories = {category for category, _ in solution.scan("' or 1=1 <script>")}
    assert categories == {"SQLi", "XSS"}


def test_main_exit_codes(capsys):
    assert solution.main(["hello"]) == 0
    assert "0 of 1 input(s) flagged." in capsys.readouterr().out
    assert solution.main(["hello", "<script>"]) == 1
    out = capsys.readouterr().out
    assert "2. FLAGGED [XSS: script tag]" in out
    assert "1 of 2 input(s) flagged." in out


def test_main_accepts_leading_dash_after_separator():
    assert solution.main(["--", "-1 or 1=1"]) == 1


def test_main_reads_file_and_escapes_output(tmp_path, capsys):
    path = tmp_path / "inputs.txt"
    path.write_text("safe\n\x1b[2J<script>\n", encoding="utf-8-sig")
    assert solution.main(["--file", str(path)]) == 1
    out = capsys.readouterr().out
    assert "1. no match 'safe'" in out
    assert "1 of 2 input(s) flagged." in out
    assert "\x1b" not in out


def test_main_errors(tmp_path, capsys):
    empty = tmp_path / "empty.txt"
    empty.write_text("")
    assert solution.main([]) == 2
    assert solution.main(["--file", str(empty)]) == 2
    assert solution.main(["--file", str(tmp_path / "missing.txt")]) == 2
    err = capsys.readouterr().err
    assert "at least one string" in err
    assert "cannot read file" in err
