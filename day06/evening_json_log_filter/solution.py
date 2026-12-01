"""JSON Log Filter & Anomaly Counter.

A JSON-lines log has one JSON object per line. This script keeps the events
that match your filters, then counts the unusual ones for each source.

An event counts as unusual (an "anomaly") if either of these is true:
    - its "level" is error or critical
    - its "status" is a number of 400 or higher (an HTTP error)
These are simple teaching rules. An anomaly is not proof of an attack.

Usage:
    python solution.py app.log
    python solution.py app.log -f user=alice -f status=401
    python solution.py app.log --source-field ip
"""

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

BAD_LEVELS = {"error", "critical"}


def parse_lines(lines):
    """Return (events, number_of_bad_lines). Blank lines are ignored."""
    events = []
    bad = 0
    for line in lines:
        if not line.strip():
            continue
        try:
            event = json.loads(line)
        except (ValueError, RecursionError):  # broken or very deeply nested
            bad += 1
            continue
        if isinstance(event, dict):
            events.append(event)
        else:  # valid JSON, but a list or number is not a log event
            bad += 1
    return events, bad


def parse_filter(text):
    """Turn "field=value" into a (field, value) pair, for argparse."""
    field, separator, value = text.partition("=")
    if not separator or not field:
        raise argparse.ArgumentTypeError(f"expected field=value, got {text!r}")
    return field, value


def as_text(value):
    """Keep strings as they are; write other values the way JSON does."""
    return value if isinstance(value, str) else json.dumps(value)


def matches(event, filters):
    """True if the event passes ALL filters (exact, case-sensitive match)."""
    return all(
        field in event and as_text(event[field]) == value
        for field, value in filters
    )


def is_anomaly(event):
    """Apply the two rules described at the top of this file."""
    if str(event.get("level", "")).lower() in BAD_LEVELS:
        return True
    try:
        return int(event.get("status")) >= 400
    except (TypeError, ValueError, OverflowError):  # missing or not a number
        return False


def count_anomalies(events, source_field="source"):
    """Count unusual events for each source."""
    return Counter(
        as_text(event.get(source_field, "(unknown)"))
        for event in events
        if is_anomaly(event)
    )


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Filter a JSON-lines log and count unusual events per source."
    )
    parser.add_argument("logfile", type=Path, help="JSON-lines log file")
    parser.add_argument(
        "-f", "--filter", action="append", default=[], type=parse_filter,
        help="keep only events where field=value (can be repeated)",
    )
    parser.add_argument(
        "--source-field", default="source", help="field that names the source"
    )
    args = parser.parse_args(argv)

    try:
        # utf-8-sig also removes the invisible BOM some Windows editors add.
        with args.logfile.open(encoding="utf-8-sig") as handle:
            events, bad = parse_lines(handle)
    except (OSError, UnicodeDecodeError) as err:
        print(f"error: cannot read log file: {err}", file=sys.stderr)
        return 1

    selected = [event for event in events if matches(event, args.filter)]
    counts = count_anomalies(selected, args.source_field)
    print(f"Events: {len(events)} read, {len(selected)} matched, {bad} bad lines")
    print(f"Anomalies: {sum(counts.values())}")
    for source, count in counts.most_common():
        # Logs are untrusted: !a (ascii) escapes hidden terminal control codes.
        print(f"{count:5}  {source!a}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
