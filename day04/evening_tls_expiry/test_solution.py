"""Tests for the TLS expiry checker. No real network access is used."""

import socket
import ssl
import threading

import pytest
import solution

# Fixed "now" so tests do not depend on the current date.
NOW = ssl.cert_time_to_seconds("Jan  1 00:00:00 2030 GMT")

SAMPLE_CERT = {
    "subject": ((("countryName", "US"),), (("commonName", "example.com"),)),
    "notAfter": "Jan 31 00:00:00 2030 GMT",
}


def test_days_remaining_future():
    assert solution.days_remaining(SAMPLE_CERT, now=NOW) == 30


def test_days_remaining_partial_day_rounds_down():
    cert = {"notAfter": "Jan  1 12:00:00 2030 GMT"}
    assert solution.days_remaining(cert, now=NOW) == 0


def test_days_remaining_expired_is_negative():
    cert = {"notAfter": "Dec 25 00:00:00 2029 GMT"}
    assert solution.days_remaining(cert, now=NOW) == -7


def test_missing_not_after_raises():
    with pytest.raises(ValueError):
        solution.expiry_timestamp({})


@pytest.mark.parametrize(
    "days, expected",
    [(-1, "EXPIRED"), (0, "WARNING"), (14, "WARNING"), (15, "OK"), (365, "OK")],
)
def test_classify(days, expected):
    assert solution.classify(days, warn_days=14) == expected


def test_subject_common_name():
    assert solution.subject_common_name(SAMPLE_CERT) == "example.com"
    assert solution.subject_common_name({}) == "(no CN)"


def test_main_ok(monkeypatch, capsys):
    cert = {"subject": SAMPLE_CERT["subject"], "notAfter": "Jan  1 00:00:00 2999 GMT"}
    monkeypatch.setattr(solution, "fetch_certificate", lambda h, p, t: cert)
    assert solution.main(["example.com"]) == 0
    out = capsys.readouterr().out
    assert "Status:    OK" in out
    assert "example.com" in out


def test_main_expired(monkeypatch, capsys):
    cert = {"notAfter": "Jan  1 00:00:00 2000 GMT"}
    monkeypatch.setattr(solution, "fetch_certificate", lambda h, p, t: cert)
    assert solution.main(["old.example"]) == 1
    assert "EXPIRED" in capsys.readouterr().out


def test_main_connection_error(monkeypatch, capsys):
    def boom(host, port, timeout):
        raise ConnectionRefusedError("refused")

    monkeypatch.setattr(solution, "fetch_certificate", boom)
    assert solution.main(["localhost", "--port", "1"]) == 2
    assert "Error connecting" in capsys.readouterr().err


def test_fetch_certificate_non_tls_server_fails():
    """A plain TCP server on localhost that closes immediately is not TLS."""
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    port = server.getsockname()[1]

    def accept_and_close():
        conn, _ = server.accept()
        conn.close()

    thread = threading.Thread(target=accept_and_close, daemon=True)
    thread.start()
    try:
        with pytest.raises((ssl.SSLError, OSError)):
            solution.fetch_certificate("127.0.0.1", port, timeout=2)
    finally:
        thread.join(timeout=2)
        server.close()
