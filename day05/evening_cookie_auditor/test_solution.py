"""Tests for the cookie security flag checker. Uses sample strings only."""

import pytest
import solution

GOOD = "Set-Cookie: sid=abc123; Path=/; Secure; HttpOnly; SameSite=Strict"
BAD = "Set-Cookie: tracking=xyz; Path=/"


def test_parse_set_cookie():
    name, attrs = solution.parse_set_cookie(GOOD)
    assert name == "sid"
    assert attrs["secure"] is True
    assert attrs["httponly"] is True
    assert attrs["samesite"] == "Strict"
    assert attrs["path"] == "/"


def test_parse_rejects_garbage():
    with pytest.raises(ValueError):
        solution.parse_set_cookie("Set-Cookie: ; Secure")


def test_good_cookie_has_no_problems():
    assert solution.audit_cookie(GOOD) == ("sid", [])


def test_bad_cookie_reports_all_missing_flags():
    name, problems = solution.audit_cookie(BAD)
    assert name == "tracking"
    assert problems == ["missing Secure", "missing HttpOnly", "missing SameSite"]


def test_flags_are_case_insensitive():
    _, problems = solution.audit_cookie("a=1; secure; HTTPONLY; samesite=lax")
    assert problems == []


def test_samesite_none_requires_secure():
    _, problems = solution.audit_cookie("a=1; HttpOnly; SameSite=None")
    assert "SameSite=None requires Secure" in problems


def test_invalid_samesite_value():
    _, problems = solution.audit_cookie("a=1; Secure; HttpOnly; SameSite=Maybe")
    assert problems == ["invalid SameSite value 'Maybe'"]


def test_host_prefix_rules():
    ok = "__Host-id=1; Secure; HttpOnly; SameSite=Lax; Path=/"
    assert solution.audit_cookie(ok)[1] == []
    bad = "__Host-id=1; Secure; HttpOnly; SameSite=Lax; Path=/; Domain=example.com"
    assert "__Host- cookie needs Path=/ and no Domain" in solution.audit_cookie(bad)[1]


def test_audit_lines_skips_comments_and_blanks():
    results = solution.audit_lines(["# comment", "", GOOD, "not a cookie"])
    assert results[0] == ("sid", [])
    assert results[1][0] == "?"


def test_main_with_file(tmp_path, capsys):
    path = tmp_path / "headers.txt"
    path.write_text(f"{GOOD}\n{BAD}\n")
    assert solution.main([str(path)]) == 1
    out = capsys.readouterr().out
    assert "[ OK ] sid" in out
    assert "[WARN] tracking" in out
    assert "1 cookie(s) with problems." in out


def test_main_with_header_option(capsys):
    assert solution.main(["-H", GOOD]) == 0
    assert "0 cookie(s) with problems." in capsys.readouterr().out
