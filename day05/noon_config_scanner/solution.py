"""Config & .env Keyword Scanner.

Scans configuration files (.env, .ini, .yaml, .json, ...) for keys whose
names suggest they hold credentials, e.g. PASSWORD, SECRET, TOKEN, API_KEY.
Values are masked in the output so the scanner never leaks the secrets it finds.

Usage:
    python solution.py path/to/.env config/ --show-empty
"""

import argparse
import re
import sys
from pathlib import Path

# Words that commonly appear in the names of credential-holding keys.
SENSITIVE_WORDS = ("password", "passwd", "pwd", "secret", "token",
                   "api_key", "apikey", "private_key", "access_key", "credential")

# Matches "key = value", "key: value", "export KEY=value" and "\"key\": \"value\"".
LINE_RE = re.compile(
    r"""^\s*(?:export\s+)?["']?(?P<key>[A-Za-z0-9_.\-]+)["']?\s*[:=]\s*(?P<value>.*?)\s*,?\s*$"""
)

# File names / extensions worth scanning when a directory is given.
CONFIG_SUFFIXES = {".env", ".ini", ".cfg", ".conf", ".yaml", ".yml", ".json", ".toml", ".properties"}


def is_sensitive_key(key):
    """Return True if the key name contains a sensitive word (case-insensitive)."""
    normalized = key.lower().replace("-", "_").replace(".", "_")
    return any(word in normalized for word in SENSITIVE_WORDS)


def mask(value):
    """Hide most of a secret value, keeping only the first 2 characters."""
    if len(value) <= 4:
        return "*" * len(value)
    return value[:2] + "*" * (len(value) - 2)


def scan_text(text, show_empty=False):
    """Scan text and return a list of (line_number, key, masked_value) tuples."""
    findings = []
    for number, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", ";", "//")):
            continue  # skip blank lines and comments
        match = LINE_RE.match(line)
        if not match or not is_sensitive_key(match.group("key")):
            continue
        value = match.group("value").strip("\"'")
        if not value and not show_empty:
            continue  # an empty value holds no credential
        findings.append((number, match.group("key"), mask(value)))
    return findings


def looks_like_config(path):
    """Return True for files that look like config files (including .env.local)."""
    return path.suffix.lower() in CONFIG_SUFFIXES or path.name.lower().startswith(".env")


def iter_files(paths):
    """Yield files from the given paths, walking directories recursively."""
    for raw in paths:
        path = Path(raw)
        if path.is_dir():
            yield from sorted(p for p in path.rglob("*") if p.is_file() and looks_like_config(p))
        elif path.is_file():
            yield path


def main(argv=None):
    """Command-line entry point. Returns 1 if anything was found, else 0."""
    parser = argparse.ArgumentParser(description="Find credential-like keys in config files.")
    parser.add_argument("paths", nargs="+", help="files or directories to scan")
    parser.add_argument("--show-empty", action="store_true", help="also report keys with empty values")
    args = parser.parse_args(argv)

    total = 0
    for path in iter_files(args.paths):
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            print(f"[!] Could not read {path}: {exc}", file=sys.stderr)
            continue
        for number, key, masked in scan_text(text, args.show_empty):
            print(f"{path}:{number}: {key} = {masked}")
            total += 1

    print(f"\n{total} potential secret(s) found.")
    return 1 if total else 0


if __name__ == "__main__":
    sys.exit(main())
