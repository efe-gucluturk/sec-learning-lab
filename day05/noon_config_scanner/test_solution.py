"""Tests for the config keyword scanner. Uses sample strings and tmp files only."""

import solution

SAMPLE_ENV = """\
# database settings
DB_HOST=localhost
DB_PASSWORD=hunter2isweak
export API_KEY="abcdef123456"
GITHUB_TOKEN=
DEBUG=true
"""


def test_is_sensitive_key():
    assert solution.is_sensitive_key("DB_PASSWORD")
    assert solution.is_sensitive_key("client-secret")
    assert solution.is_sensitive_key("aws.access_key.id")
    assert not solution.is_sensitive_key("DB_HOST")


def test_mask_hides_value():
    assert solution.mask("hunter2isweak") == "hu***********"
    assert solution.mask("abc") == "***"
    assert solution.mask("") == ""


def test_scan_env_text():
    findings = solution.scan_text(SAMPLE_ENV)
    assert [(n, k) for n, k, _ in findings] == [(3, "DB_PASSWORD"), (4, "API_KEY")]
    # The raw secret must never appear in the output.
    assert all("hunter2isweak" not in v for _, _, v in findings)


def test_show_empty_includes_blank_values():
    keys = [k for _, k, _ in solution.scan_text(SAMPLE_ENV, show_empty=True)]
    assert "GITHUB_TOKEN" in keys


def test_scan_yaml_and_json_styles():
    text = 'db:\n  password: "s3cretvalue"\n  "auth_token": "xyz12345",\n'
    keys = [k for _, k, _ in solution.scan_text(text)]
    assert keys == ["password", "auth_token"]


def test_comments_are_skipped():
    assert solution.scan_text("# PASSWORD=oops\n; secret=x\n") == []


def test_main_scans_directory(tmp_path, capsys):
    (tmp_path / ".env").write_text(SAMPLE_ENV)
    (tmp_path / "notes.txt").write_text("password=ignored\n")
    assert solution.main([str(tmp_path)]) == 1
    out = capsys.readouterr().out
    assert "DB_PASSWORD" in out
    assert "notes.txt" not in out
    assert "2 potential secret(s) found." in out


def test_main_clean_file_returns_zero(tmp_path, capsys):
    clean = tmp_path / "app.ini"
    clean.write_text("[app]\nname=demo\n")
    assert solution.main([str(clean)]) == 0
    assert "0 potential secret(s)" in capsys.readouterr().out
