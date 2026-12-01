"""Tests for the week-1 toolkit menu. Uses sample strings only, no network."""

import pytest
import solution


def fake_input(*answers):
    """Return an input() stand-in that gives the answers one at a time."""
    remaining = iter(answers)

    def ask(_prompt):
        try:
            return next(remaining)
        except StopIteration:
            raise EOFError from None

    return ask


def test_check_password_reports_weakness_without_echo():
    report = solution.check_password("letmein")
    assert "Entropy:" in report
    assert "very common password" in report
    assert "letmein" not in report


def test_check_url_hints_and_masks_password():
    report = solution.check_url("http://bob:hunter2@example.com/?token=abc")
    assert "Plain HTTP" in report
    assert "'token' may expose a secret" in report
    assert "hunter2" not in report


def test_check_url_invalid():
    assert solution.check_url("http://[oops").startswith("Invalid URL:")


def test_check_patterns():
    assert "Flagged XSS: script tag" in solution.check_patterns("<script>")
    assert "No pattern matched" in solution.check_patterns("hello")


def test_make_safe_escapes_control_characters():
    assert solution.make_safe("a\x1b[2J\r\nb") == "a\\x1b[2J\\r\nb"


def test_run_tool_uses_hidden_prompt_for_password(capsys):
    def visible(_prompt):
        pytest.fail("password must not use the visible prompt")

    solution.run_tool("password", ask=visible, ask_secret=fake_input("abc123"))
    assert "Entropy:" in capsys.readouterr().out


def test_run_tool_empty_value(capsys):
    solution.run_tool("url", ask=fake_input(""))
    assert "Nothing entered." in capsys.readouterr().out


def test_menu_runs_each_tool_then_quits(capsys):
    ask = fake_input("2", "https://example.com", "3", "1 or 1=1", "1", "9", "Q")
    solution.menu(ask=ask, ask_secret=fake_input("password"))
    out = capsys.readouterr().out
    assert "example.com" in out
    assert "Flagged SQLi: always-true condition" in out
    assert "very common password" in out
    assert "Unknown choice" in out
    assert "Goodbye." in out


@pytest.mark.parametrize("error", [EOFError, KeyboardInterrupt])
def test_menu_exits_cleanly_on_interrupt(error, capsys):
    def ask(_prompt):
        raise error

    solution.menu(ask=ask)
    assert "Goodbye." in capsys.readouterr().out


def test_main_single_tool(capsys):
    assert solution.main(["--tool", "patterns", "<script>"]) == 0
    assert "script tag" in capsys.readouterr().out


@pytest.mark.parametrize("argv", [["stray"], ["--tool", "nope"]])
def test_main_rejects_bad_arguments(argv):
    with pytest.raises(SystemExit) as info:
        solution.main(argv)
    assert info.value.code == 2
