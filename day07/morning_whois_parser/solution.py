"""WHOIS & Domain Age Parser.

Reads WHOIS text that you have already saved, finds the registrar and the
important dates, and works out how old the domain is. No network is used.

WHOIS layouts differ between registries. This script only knows some common
"Label: value" lines, so a field it cannot read is shown as "unknown".

Usage:
    python solution.py whois.txt
    python solution.py whois.txt --today 2026-01-31
    python solution.py - < whois.txt
"""

import argparse
import sys
from datetime import UTC, date, datetime
from pathlib import Path

# Labels used by different registries (compared in lowercase).
LABELS = {
    "registrar": ("registrar", "sponsoring registrar", "registrar name"),
    "created": ("creation date", "created", "created on", "registered on"),
    "updated": ("updated date", "last updated", "last-update", "changed"),
    "expires": ("registry expiry date", "registrar registration expiration date",
                "expiry date", "expiration date", "paid-till"),
}
# Date layouts tried after ISO format. %b is an English month name like "Jan"
# (in Python's default locale). Ambiguous styles like 01/02/2020 are left out.
DATE_FORMATS = ("%d-%b-%Y", "%Y/%m/%d", "%Y.%m.%d", "%d.%m.%Y")


def parse_date(text):
    """Turn a WHOIS date string into a date, or None if it is not recognised."""
    text = text.strip()
    try:
        moment = datetime.fromisoformat(text)  # Python 3.11+ accepts "Z"
        if moment.tzinfo:  # compare all timestamps in UTC
            moment = moment.astimezone(UTC)
        return moment.date()
    except (ValueError, OverflowError):
        pass
    for layout in DATE_FORMATS:
        try:
            return datetime.strptime(text, layout).date()
        except ValueError:
            continue
    return None


def parse_whois(text):
    """Return a dict with registrar, created, updated and expires.

    The first usable value wins. Missing fields are None.
    """
    result = dict.fromkeys(LABELS)
    for line in text.splitlines():
        # Split at the first colon only, because times contain colons too.
        label, _, value = line.partition(":")
        label, value = label.strip().lower(), value.strip()
        if not value:
            continue
        for field, names in LABELS.items():
            if label in names and result[field] is None:
                result[field] = value if field == "registrar" else parse_date(value)
    return result


def domain_age(created, today):
    """Return (total_days, full_years) between the creation date and today."""
    if created > today:
        raise ValueError("creation date is in the future")
    # Subtract one year if this year's anniversary has not happened yet.
    before_anniversary = (today.month, today.day) < (created.month, created.day)
    return (today - created).days, today.year - created.year - before_anniversary


def main(argv=None):
    parser = argparse.ArgumentParser(description="Parse saved WHOIS text.")
    parser.add_argument("file", help="WHOIS text file, or - for standard input")
    parser.add_argument(
        "--today", type=date.fromisoformat,
        help="date used for the age, YYYY-MM-DD (default: today in UTC)",
    )
    args = parser.parse_args(argv)
    try:
        if args.file == "-":
            text = sys.stdin.read()
        else:
            text = Path(args.file).read_text(encoding="utf-8-sig", errors="replace")
    except (OSError, UnicodeError) as err:
        print(f"error: cannot read input: {err}", file=sys.stderr)
        return 1

    info = parse_whois(text)
    if not any(info.values()):
        print("error: no known WHOIS fields found", file=sys.stderr)
        return 1
    # WHOIS text is untrusted: ascii() escapes hidden terminal control codes.
    registrar = ascii(info["registrar"]) if info["registrar"] else "unknown"
    print(f"Registrar: {registrar}")
    for field in ("created", "updated", "expires"):
        print(f"{field.title() + ':':11}{info[field] or 'unknown'}")

    today = args.today or datetime.now(UTC).date()
    if info["created"] is None:
        print("Age:       unknown")
    elif info["created"] > today:
        print("Age:       unknown (creation date is in the future)")
    else:
        days, years = domain_age(info["created"], today)
        print(f"Age:       {days} days ({years} full years)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
