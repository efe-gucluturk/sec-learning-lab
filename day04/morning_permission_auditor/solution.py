"""Linux File Permission & SUID Auditor.

Walks a directory tree and flags files whose permission bits are risky:

* world-writable  - any user on the system can modify the file
* SUID            - the program runs with the *owner's* privileges (often root)
* SGID            - the program runs with the *group's* privileges

Attackers hunt for exactly these during privilege escalation, e.g. with
`find / -perm -4000`. This script does the same job in plain Python.

The checks work on the numeric "mode" returned by os.stat, so the core
logic can be tested on any OS (even Windows) using made-up mode values.

Usage:
    python solution.py /usr/bin
    python solution.py /tmp --only world-writable
"""

import argparse
import os
import stat
import sys

# Human-readable names for each finding, keyed by the mode bit that causes it.
CHECKS = {
    "suid": stat.S_ISUID,
    "sgid": stat.S_ISGID,
    "world-writable": stat.S_IWOTH,
}


def classify_mode(mode):
    """Return a sorted list of finding names for a numeric file mode.

    Only regular files and directories are checked; symlinks always show
    0o777 on Linux, so flagging them would just be noise.
    """
    if not (stat.S_ISREG(mode) or stat.S_ISDIR(mode)):
        return []
    findings = [name for name, bit in CHECKS.items() if mode & bit]
    # A world-writable directory with the sticky bit (like /tmp) is normal:
    # users can create files there but cannot delete each other's files.
    if stat.S_ISDIR(mode) and mode & stat.S_ISVTX and "world-writable" in findings:
        findings.remove("world-writable")
    return sorted(findings)


def audit(root, stat_func=os.lstat):
    """Walk `root` and return a list of (path, octal_perms, findings) tuples.

    `stat_func` can be swapped out in tests to fake permission bits.
    lstat is the default so we never follow symlinks out of the tree.
    """
    results = []
    for dirpath, dirnames, filenames in os.walk(root):
        for name in sorted(dirnames) + sorted(filenames):
            path = os.path.join(dirpath, name)
            try:
                mode = stat_func(path).st_mode
            except OSError:
                continue  # file vanished or permission denied: skip it
            findings = classify_mode(mode)
            if findings:
                # S_IMODE strips the file-type bits, leaving e.g. 0o4755.
                results.append((path, format(stat.S_IMODE(mode), "04o"), findings))
    return results


def format_report(results):
    """Turn audit results into printable text lines."""
    if not results:
        return "No risky permissions found."
    lines = [f"{perms}  {', '.join(findings):<28} {path}"
             for path, perms, findings in results]
    lines.append(f"\n{len(results)} risky item(s) found.")
    return "\n".join(lines)


def main(argv=None):
    """Command-line entry point. Returns an exit code (1 if anything flagged)."""
    parser = argparse.ArgumentParser(description="Flag world-writable and SUID/SGID files.")
    parser.add_argument("directory", help="directory to scan recursively")
    parser.add_argument("--only", choices=sorted(CHECKS), help="show just one kind of finding")
    args = parser.parse_args(argv)

    if not os.path.isdir(args.directory):
        print(f"Error: {args.directory} is not a directory", file=sys.stderr)
        return 2

    results = audit(args.directory)
    if args.only:
        results = [r for r in results if args.only in r[2]]
    print(format_report(results))
    return 1 if results else 0


if __name__ == "__main__":
    sys.exit(main())
