"""Tests for the directory wordlist simulator. Uses temporary local folders only."""

import pytest
import solution


@pytest.fixture
def webroot(tmp_path):
    """Make a small fake website, with one file placed outside of it."""
    root = tmp_path / "webroot"
    (root / "admin").mkdir(parents=True)
    (root / "admin" / "login.php").write_text("demo")
    (root / "index.html").write_text("demo")
    (root / "notes.txt").write_text("demo")
    (tmp_path / "outside.txt").write_text("not part of the site")
    return root


def test_load_words_cleans_lines():
    lines = ["admin", "  /admin/  ", "", "# comment", "/", "images\n"]
    assert solution.load_words(lines) == ["admin", "images"]


def test_build_candidates():
    result = solution.build_candidates("notes", ["txt", ".bak", "."])
    assert result == ["notes", "notes.txt", "notes.bak"]


@pytest.mark.parametrize(("candidate", "status"), [
    ("index.html", 200),
    ("admin", 301),
    ("admin/login.php", 200),
    ("missing", None),
])
def test_check_path(webroot, candidate, status):
    assert solution.check_path(webroot, candidate) == status


@pytest.mark.parametrize("candidate", [
    "../outside.txt",
    "admin/../../outside.txt",
    "..\\outside.txt",
    "C:/Windows",
    "bad\0name",
    ".",
    "",
])
def test_check_path_blocks_unsafe_entries(webroot, candidate):
    assert solution.check_path(webroot, candidate) is None


def test_check_path_blocks_absolute_path(webroot):
    outside = (webroot.parent / "outside.txt").as_posix()
    assert solution.check_path(webroot, outside) is None


def test_check_path_blocks_symlink_escape(webroot):
    link = webroot / "shortcut.txt"
    try:
        link.symlink_to(webroot.parent / "outside.txt")
    except OSError:
        pytest.skip("symlinks are not allowed on this system")
    assert solution.check_path(webroot, "shortcut.txt") is None


def test_scan_with_extensions_has_no_duplicates(webroot):
    words = ["admin", "notes", "notes.txt", "nothing"]
    assert solution.scan(webroot, words, ["txt"]) == [
        (301, "/admin"),
        (200, "/notes.txt"),
    ]


def test_main_prints_results(webroot, tmp_path, capsys):
    wordlist = tmp_path / "words.txt"
    wordlist.write_text("admin\nindex\nmissing\n", encoding="utf-8-sig")
    assert solution.main([str(webroot), str(wordlist), "-x", "html"]) == 0
    out = capsys.readouterr().out
    assert "301  /admin" in out
    assert "200  /index.html" in out
    assert "3 words checked, 2 paths found" in out


def test_main_rejects_missing_root(tmp_path, capsys):
    assert solution.main([str(tmp_path / "nope"), "words.txt"]) == 1
    assert "not a folder" in capsys.readouterr().err


def test_main_rejects_missing_wordlist(webroot, tmp_path, capsys):
    assert solution.main([str(webroot), str(tmp_path / "nope.txt")]) == 1
    assert "cannot read wordlist" in capsys.readouterr().err
