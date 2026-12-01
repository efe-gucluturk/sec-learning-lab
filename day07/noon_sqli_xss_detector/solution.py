"""Basic SQLi & XSS pattern detector.

This is a learning exercise, NOT a security filter. Simple patterns miss many
attacks and sometimes flag harmless text. To protect a real application, use
parameterized SQL queries and escape output for the place where it is shown.
"""

import argparse
import html
import re
import sys
from urllib.parse import unquote_plus

# Each rule is (category, name, regular expression).
RULES = [
    # "or 1=1" or "' OR 'a'='a": both sides of the "=" are the same.
    # \1 repeats the optional quote and \2 repeats the value.
    ("SQLi", "always-true condition",
     r"""\b(?:or|and)\b\s*(['"]?)(\w+)\1\s*=\s*\1\2(?!\w)"""),
    ("SQLi", "UNION SELECT", r"\bunion\s+(?:all\s+)?select\b"),
    # A semicolon followed by a second statement that changes data.
    ("SQLi", "stacked query",
     (r";\s*(?:drop\s+(?:table|database)|delete\s+from|insert\s+into"
      r"|update\s+\w+\s+set|alter\s+table|truncate\s+table)\b")),
    # A closing quote and then a comment that hides the rest of the query.
    ("SQLi", "quote then comment", r"""['"]\s*(?:\)\s*)?(?:--(?:\s|$)|#\s*$)"""),
    ("SQLi", "time delay",
     r"\b(?:sleep|pg_sleep|benchmark)\s*\(\s*\d|\bwaitfor\s+delay\b"),
    ("XSS", "script tag", r"<\s*/?\s*script\b"),
    # An attribute such as onerror= or onload= inside an HTML tag.
    ("XSS", "event handler", r"""<[a-z][^<>]*[\s/'"]on[a-z]+\s*="""),
    ("XSS", "javascript: URL", r"\bjavascript:(?=\S)"),
    ("XSS", "embedding tag", r"<\s*(?:iframe|object|embed)\b"),
]


def normalize(text):
    """Undo one layer of URL encoding, then HTML entities (%3C or &lt; -> <)."""
    return html.unescape(unquote_plus(text))


def scan(text):
    """Return a list of (category, rule name) pairs that match the text."""
    cleaned = normalize(text)
    return [
        (category, name)
        for category, name, pattern in RULES
        if re.search(pattern, cleaned, re.IGNORECASE)
    ]


def main(argv=None):
    """Run the CLI. Exit code: 0 = no match, 1 = flagged, 2 = error."""
    parser = argparse.ArgumentParser(
        description="Flag strings that match simple SQLi and XSS patterns.",
        epilog='Put "--" before a string that starts with a dash.',
    )
    parser.add_argument("strings", nargs="*", help="strings to check")
    parser.add_argument("-f", "--file", help="check each line of a text file")
    args = parser.parse_args(argv)

    inputs = list(args.strings)
    if args.file:
        try:
            with open(args.file, encoding="utf-8-sig", errors="replace") as handle:
                inputs += handle.read().splitlines()
        except OSError as err:
            print(f"error: cannot read file: {err}", file=sys.stderr)
            return 2
    if not inputs:
        print("error: give at least one string or a non-empty --file", file=sys.stderr)
        return 2

    flagged = 0
    for number, text in enumerate(inputs, start=1):
        matches = scan(text)
        flagged += bool(matches)
        label = ", ".join(f"{category}: {name}" for category, name in matches)
        verdict = f"FLAGGED [{label}]" if matches else "no match"
        # Input is untrusted: !a escapes hidden terminal control codes.
        print(f"{number}. {verdict} {text!a}")
    print(f"{flagged} of {len(inputs)} input(s) flagged.")
    return 1 if flagged else 0


if __name__ == "__main__":
    sys.exit(main())
