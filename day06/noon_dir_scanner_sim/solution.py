"""Local Directory Wordlist Simulator.

Web directory scanners try each word in a list against a website and note
which paths exist. This script simulates that idea on a LOCAL folder only.
It sends no network requests: a folder on disk plays the role of the web root.

The status codes are pretend values:
    200 = a file was found
    301 = a folder was found (many web servers redirect to "folder/")
Paths that do not exist (a real server would say 404) are not listed.
Name matching follows your filesystem (Windows usually ignores upper/lower case).

Usage:
    python solution.py path/to/webroot path/to/wordlist.txt
    python solution.py path/to/webroot path/to/wordlist.txt -x txt -x bak
"""

import argparse
import sys
from pathlib import Path


def load_words(lines):
    """Clean wordlist lines: skip blanks, # comments and repeated words."""
    words = []
    for line in lines:
        word = line.strip().strip("/")  # "/admin/" and "admin" are the same
        if word and not line.lstrip().startswith("#") and word not in words:
            words.append(word)
    return words


def build_candidates(word, extensions):
    """Return the word itself, plus one copy for each extension."""
    candidates = [word]
    for extension in extensions:
        extension = extension.lstrip(".")  # accept both "txt" and ".txt"
        if extension:
            candidates.append(f"{word}.{extension}")
    return candidates


def check_path(root, candidate):
    """Return 200, 301 or None (not found or not allowed) for one candidate.

    A wordlist is untrusted input. An entry such as "../secret" must not let
    us look outside the root folder (this is called path traversal).
    """
    # Reject "..", Windows separators, drive letters and null bytes.
    if ".." in candidate.split("/") or any(char in candidate for char in "\\:\0"):
        return None
    try:
        root = Path(root).resolve()
        # resolve() follows symlinks, so we see where the path really leads.
        target = (root / candidate).resolve()
        if target == root or not target.is_relative_to(root):
            return None
        if target.is_dir():
            return 301
        if target.is_file():
            return 200
    except OSError:  # for example: name too long or permission denied
        return None
    return None


def scan(root, words, extensions=()):
    """Try every candidate and return a list of (status, path) for the hits."""
    found = []
    seen = set()  # different words and extensions can make the same candidate
    for word in words:
        for candidate in build_candidates(word, extensions):
            if candidate in seen:
                continue
            seen.add(candidate)
            status = check_path(root, candidate)
            if status is not None:
                found.append((status, "/" + candidate))
    return found


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Simulate directory discovery on a local folder."
    )
    parser.add_argument("root", type=Path, help="folder acting as the web root")
    parser.add_argument("wordlist", type=Path, help="text file with one word per line")
    parser.add_argument(
        "-x", "--extension", action="append", default=[],
        help="also try this file extension (can be repeated)",
    )
    args = parser.parse_args(argv)

    if not args.root.is_dir():
        print(f"error: not a folder: {args.root}", file=sys.stderr)
        return 1
    try:
        # utf-8-sig also removes the invisible BOM some Windows editors add.
        text = args.wordlist.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError) as err:
        print(f"error: cannot read wordlist: {err}", file=sys.stderr)
        return 1

    words = load_words(text.splitlines())
    results = scan(args.root, words, args.extension)
    for status, path in results:
        print(f"{status}  {path}")
    print(f"Done: {len(words)} words checked, {len(results)} paths found.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
