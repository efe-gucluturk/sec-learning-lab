"""Tests for the permission auditor. Uses fake modes so they pass on any OS."""

import os
import stat
from types import SimpleNamespace

import solution

REG = stat.S_IFREG
DIR = stat.S_IFDIR


def test_normal_file_is_clean():
    assert solution.classify_mode(REG | 0o644) == []


def test_suid_binary():
    assert solution.classify_mode(REG | 0o4755) == ["suid"]


def test_sgid_binary():
    assert solution.classify_mode(REG | 0o2755) == ["sgid"]


def test_world_writable_file():
    assert solution.classify_mode(REG | 0o666) == ["world-writable"]


def test_multiple_findings():
    assert solution.classify_mode(REG | 0o6777) == ["sgid", "suid", "world-writable"]


def test_sticky_tmp_dir_is_ok():
    assert solution.classify_mode(DIR | 0o1777) == []


def test_world_writable_dir_without_sticky():
    assert solution.classify_mode(DIR | 0o777) == ["world-writable"]


def test_symlink_ignored():
    assert solution.classify_mode(stat.S_IFLNK | 0o777) == []


def make_tree(tmp_path):
    (tmp_path / "sub").mkdir()
    (tmp_path / "safe.txt").write_text("x")
    (tmp_path / "sub" / "passwd_helper").write_text("x")
    return tmp_path


def fake_stat(path):
    """Pretend passwd_helper is SUID root and everything else is normal."""
    if path.endswith("passwd_helper"):
        mode = REG | 0o4755
    elif os.path.isdir(path):
        mode = DIR | 0o755
    else:
        mode = REG | 0o644
    return SimpleNamespace(st_mode=mode)


def test_audit_finds_suid_file(tmp_path):
    results = solution.audit(str(make_tree(tmp_path)), stat_func=fake_stat)
    assert len(results) == 1
    path, perms, findings = results[0]
    assert path.endswith("passwd_helper")
    assert perms == "4755"
    assert findings == ["suid"]


def test_audit_skips_unreadable(tmp_path):
    def broken_stat(path):
        raise PermissionError(path)

    assert solution.audit(str(make_tree(tmp_path)), stat_func=broken_stat) == []


def test_format_report_empty():
    assert solution.format_report([]) == "No risky permissions found."


def test_format_report_lists_items():
    text = solution.format_report([("/bin/su", "4755", ["suid"])])
    assert "/bin/su" in text and "4755" in text and "1 risky item" in text


def test_main_rejects_missing_dir(tmp_path, capsys):
    assert solution.main([str(tmp_path / "nope")]) == 2
    assert "not a directory" in capsys.readouterr().err


def test_main_only_filter(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(solution, "audit", lambda root: [
        ("/a", "4755", ["suid"]), ("/b", "0666", ["world-writable"])])
    assert solution.main([str(tmp_path), "--only", "suid"]) == 1
    out = capsys.readouterr().out
    assert "/a" in out and "/b" not in out
