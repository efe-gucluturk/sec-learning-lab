"""HTTP Cookie Security Flag Checker.

Reads Set-Cookie header lines and reports missing security flags:
  * Secure   - cookie is only sent over HTTPS
  * HttpOnly - JavaScript (document.cookie) cannot read the cookie
  * SameSite - limits cross-site sending (helps against CSRF)

Usage:
    python solution.py headers.txt          # one header per line
    python solution.py -                     # read from stdin
    python solution.py -H "Set-Cookie: sid=abc; Secure"
"""

import argparse
import sys

VALID_SAMESITE = {"strict", "lax", "none"}


def parse_set_cookie(header):
    """Split a Set-Cookie header into (name, attributes dict).

    Attribute names are lower-cased. Flags without a value (Secure,
    HttpOnly) are stored with the value True.
    """
    # Allow the full "Set-Cookie: ..." line as well as just the value.
    if header.lower().startswith("set-cookie:"):
        header = header.split(":", 1)[1]
    parts = [p.strip() for p in header.split(";") if p.strip()]
    if not parts or "=" not in parts[0]:
        raise ValueError(f"not a valid cookie: {header.strip()!r}")
    name = parts[0].split("=", 1)[0].strip()
    attrs = {}
    for part in parts[1:]:
        if "=" in part:
            key, value = part.split("=", 1)
            attrs[key.strip().lower()] = value.strip()
        else:
            attrs[part.lower()] = True
    return name, attrs


def audit_cookie(header):
    """Return (cookie name, list of problem strings) for one header."""
    name, attrs = parse_set_cookie(header)
    problems = []
    if "secure" not in attrs:
        problems.append("missing Secure")
    if "httponly" not in attrs:
        problems.append("missing HttpOnly")

    samesite = attrs.get("samesite")
    if samesite is None or samesite is True:
        problems.append("missing SameSite")
    elif samesite.lower() not in VALID_SAMESITE:
        problems.append(f"invalid SameSite value {samesite!r}")
    elif samesite.lower() == "none" and "secure" not in attrs:
        # Browsers reject SameSite=None cookies that are not Secure.
        problems.append("SameSite=None requires Secure")

    # Cookies named __Secure-/__Host- have extra rules browsers enforce.
    if name.startswith(("__Secure-", "__Host-")) and "secure" not in attrs:
        problems.append("prefixed cookie must be Secure")
    if name.startswith("__Host-") and (attrs.get("path") != "/" or "domain" in attrs):
        problems.append("__Host- cookie needs Path=/ and no Domain")
    return name, problems


def audit_lines(lines):
    """Audit many header lines, skipping blanks and '#' comments."""
    results = []
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            results.append(audit_cookie(line))
        except ValueError as err:
            results.append(("?", [str(err)]))
    return results


def main(argv=None):
    parser = argparse.ArgumentParser(description="Check Set-Cookie security flags.")
    parser.add_argument("file", nargs="?", help="file with one header per line, or '-'")
    parser.add_argument("-H", "--header", action="append", default=[],
                        help="a Set-Cookie header to check (repeatable)")
    args = parser.parse_args(argv)

    lines = list(args.header)
    if args.file == "-":
        lines += sys.stdin.read().splitlines()
    elif args.file:
        with open(args.file, encoding="utf-8") as handle:
            lines += handle.read().splitlines()
    if not lines:
        parser.error("give a file or at least one -H header")

    bad = 0
    for name, problems in audit_lines(lines):
        if problems:
            bad += 1
            print(f"[WARN] {name}: {', '.join(problems)}")
        else:
            print(f"[ OK ] {name}")
    print(f"{bad} cookie(s) with problems.")
    # Non-zero exit code makes this easy to use in scripts / CI.
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
