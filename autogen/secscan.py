"""Pre-push secret / personal-data scanner for generated modules.

Usage: python secscan.py PATH [PATH ...]
Exit code 0 = clean, 2 = findings (push must be blocked).
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

BLOCKED_NAMES = re.compile(r"(^\.env($|\.)|\.db$|\.sqlite3?$|\.pem$|\.key$|\.pfx$|id_rsa|credentials.*\.json$)", re.I)

PATTERNS = {
    "github-token": re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    "github-pat": re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    "aws-access-key": re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"),
    "private-key": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----"),
    "slack-token": re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"),
    "openai-style-key": re.compile(r"\bsk-[A-Za-z0-9]{32,}\b"),
    "generic-secret": re.compile(
        r"(?i)\b(api[_-]?key|secret|passwd|password|token)\b\s*[:=]\s*['\"][^'\"\s]{12,}['\"]"
    ),
    "email": re.compile(r"\b[A-Za-z0-9._%+-]+@(?!users\.noreply\.github\.com|example\.(?:com|org|net)\b)[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    "windows-user-path": re.compile(r"(?i)C:\\Users\\(?!<|\{|%|username|user\b)[A-Za-z0-9_.-]+"),
}


def scan_text(text: str) -> list[tuple[str, int]]:
    """Return (rule, line_number) findings for a text blob."""
    findings = []
    for lineno, line in enumerate(text.splitlines(), 1):
        for rule, rx in PATTERNS.items():
            if rx.search(line):
                findings.append((rule, lineno))
    return findings


def scan_paths(paths: list[Path]) -> list[str]:
    report = []
    files = []
    for p in paths:
        files.extend(f for f in p.rglob("*") if f.is_file()) if p.is_dir() else files.append(p)
    for f in files:
        if "__pycache__" in f.parts or ".pytest_cache" in f.parts:
            continue
        if BLOCKED_NAMES.search(f.name):
            report.append(f"{f}: blocked file name")
            continue
        try:
            text = f.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            report.append(f"{f}: unreadable/binary file")
            continue
        for rule, lineno in scan_text(text):
            report.append(f"{f}:{lineno}: {rule}")  # never print the matched value
    return report


def main(argv: list[str]) -> int:
    if not argv:
        print(__doc__)
        return 1
    report = scan_paths([Path(a) for a in argv])
    for line in report:
        print("FINDING", line)
    return 2 if report else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
