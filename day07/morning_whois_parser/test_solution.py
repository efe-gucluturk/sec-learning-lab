"""Tests for the WHOIS parser. Uses sample strings and temporary files only."""

import io
from datetime import date

import pytest
import solution

SAMPLE = """\
% This is a comment line
   Domain Name: EXAMPLE.COM
   Registrar WHOIS Server: whois.example-registrar.test
   Registrar URL: http://www.example-registrar.test
   Updated Date: 2024-08-14T07:01:34Z
   Creation Date: 1995-08-14T04:00:00Z
   Registry Expiry Date: 2027-08-13T04:00:00Z
   Registrar: Example Registrar, Inc.
   Registrar IANA ID: 376
"""


def test_parse_whois_sample():
    assert solution.parse_whois(SAMPLE) == {
        "registrar": "Example Registrar, Inc.",
        "created": date(1995, 8, 14),
        "updated": date(2024, 8, 14),
        "expires": date(2027, 8, 13),
    }


def test_parse_whois_uses_first_usable_value():
    text = "created:\ncreated: soon\nCREATED: 2001.02.03\ncreated: 2010-01-01"
    assert solution.parse_whois(text)["created"] == date(2001, 2, 3)


def test_parse_whois_missing_fields_are_none():
    assert set(solution.parse_whois("nothing here").values()) == {None}


@pytest.mark.parametrize("text", [
    "2020-03-05", "2020-03-05T10:20:30Z", "2020-03-05 10:20:30",
    "05-Mar-2020", "2020/03/05", "2020.03.05", "05.03.2020",
])
def test_parse_date_formats(text):
    assert solution.parse_date(text) == date(2020, 3, 5)


def test_parse_date_converts_to_utc():
    assert solution.parse_date("2020-03-05T01:00:00+03:00") == date(2020, 3, 4)


@pytest.mark.parametrize("text", [
    "", "unknown", "03/05/2020", "2020-02-30", "0001-01-01T00:00:00+03:00",
])
def test_parse_date_rejects_bad_input(text):
    assert solution.parse_date(text) is None


@pytest.mark.parametrize(("today", "years"), [
    (date(2020, 6, 15), 0),
    (date(2021, 6, 14), 0),
    (date(2021, 6, 15), 1),
])
def test_domain_age_years(today, years):
    created = date(2020, 6, 15)
    assert solution.domain_age(created, today) == ((today - created).days, years)


def test_domain_age_rejects_future_date():
    with pytest.raises(ValueError):
        solution.domain_age(date(2030, 1, 1), date(2020, 1, 1))


def test_main_reports_age(tmp_path, capsys):
    path = tmp_path / "whois.txt"
    path.write_text(SAMPLE, encoding="utf-8-sig")
    assert solution.main([str(path), "--today", "1995-08-24"]) == 0
    out = capsys.readouterr().out
    assert "Registrar: 'Example Registrar, Inc.'" in out
    assert "Created:   1995-08-14" in out
    assert "10 days (0 full years)" in out


@pytest.mark.parametrize(("text", "expected"), [
    ("Registrar: \x1b[2Jevil", "Age:       unknown"),
    ("Creation Date: 2030-01-01", "creation date is in the future"),
])
def test_main_reads_stdin_safely(monkeypatch, capsys, text, expected):
    monkeypatch.setattr("sys.stdin", io.StringIO(text))
    assert solution.main(["-", "--today", "2026-01-01"]) == 0
    out = capsys.readouterr().out
    assert expected in out
    assert "\x1b" not in out


def test_main_errors(tmp_path, capsys):
    assert solution.main([str(tmp_path / "missing.txt")]) == 1
    empty = tmp_path / "empty.txt"
    empty.write_text("")
    assert solution.main([str(empty)]) == 1
    err = capsys.readouterr().err
    assert "cannot read input" in err
    assert "no known WHOIS fields" in err
