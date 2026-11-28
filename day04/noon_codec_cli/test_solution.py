"""Tests for the Base64/hex/URL codec CLI (sample strings only, no network)."""

import io

import pytest
import solution


@pytest.mark.parametrize("fmt, encoded", [
    ("base64", "aGVsbG8gd29ybGQ="),
    ("hex", "68656c6c6f20776f726c64"),
    ("url", "hello%20world"),
])
def test_encode_known_values(fmt, encoded):
    assert solution.encode("hello world", fmt) == encoded


@pytest.mark.parametrize("fmt", solution.FORMATS)
def test_round_trip_with_unicode_and_symbols(fmt):
    text = "admin' OR 1=1 -- /?&=ü€"
    assert solution.decode(solution.encode(text, fmt), fmt) == text


def test_url_encode_escapes_slash_and_ampersand():
    assert solution.encode("a/b&c=d", "url") == "a%2Fb%26c%3Dd"


def test_base64_decode_accepts_missing_padding():
    assert solution.decode("aGVsbG8", "base64") == "hello"


def test_hex_decode_accepts_separators_and_prefix():
    assert solution.decode("0x68:65 6c:6c 6f", "hex") == "hello"


def test_invalid_input_raises_value_error():
    with pytest.raises(ValueError):
        solution.decode("not*base64!", "base64")
    with pytest.raises(ValueError):
        solution.decode("zz", "hex")
    with pytest.raises(ValueError):
        solution.encode("x", "rot13")


def test_binary_data_does_not_crash():
    assert solution.decode("ff", "hex") == "�"


def test_main_prints_result(capsys):
    assert solution.main(["encode", "base64", "hi"]) == 0
    assert capsys.readouterr().out.strip() == "aGk="


def test_main_reads_stdin(monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin", io.StringIO("6869\n"))
    assert solution.main(["decode", "hex"]) == 0
    assert capsys.readouterr().out.strip() == "hi"


def test_main_reports_errors(capsys):
    assert solution.main(["decode", "hex", "xyz"]) == 1
    assert "invalid hex" in capsys.readouterr().err
