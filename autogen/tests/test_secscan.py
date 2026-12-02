import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import secscan  # noqa: E402


def test_clean_text():
    assert secscan.scan_text("def f():\n    return 1\n") == []


def test_detects_github_token():
    assert ("github-token", 1) in secscan.scan_text("t = 'ghp_" + "a" * 36 + "'")


def test_detects_aws_key():
    assert secscan.scan_text("AKIA" + "A" * 16)[0][0] == "aws-access-key"


def test_detects_email_but_allows_noreply():
    assert secscan.scan_text("someone@gmail.com")[0][0] == "email"
    assert secscan.scan_text("1+x@users.noreply.github.com") == []


def test_detects_generic_secret():
    assert secscan.scan_text('password = "hunter2hunter2hunter2"')[0][0] == "generic-secret"


def test_blocked_file_names(tmp_path):
    (tmp_path / ".env").write_text("A=1")
    (tmp_path / "x.db").write_text("")
    out = secscan.scan_paths([tmp_path])
    assert len(out) == 2 and all("blocked file name" in o for o in out)


def test_report_never_contains_value(tmp_path):
    f = tmp_path / "a.py"
    f.write_text("k = 'ghp_" + "b" * 36 + "'")
    assert "ghp_" not in "".join(secscan.scan_paths([f]))
