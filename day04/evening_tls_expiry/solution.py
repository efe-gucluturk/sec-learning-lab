"""TLS Certificate Expiry Checker.

Expired certificates break websites and APIs, and they are an easy thing
to forget. This tool connects to a host over TLS, reads the certificate
the server presents, and reports how many days are left before it expires.

Usage:
    python solution.py example.com
    python solution.py example.com --port 8443 --warn-days 30

Exit codes: 0 = OK, 1 = expiring soon or expired, 2 = connection error.
"""

import argparse
import socket
import ssl
import sys
import time

SECONDS_PER_DAY = 86400


def fetch_certificate(host, port=443, timeout=5.0):
    """Connect to host:port over TLS and return the peer certificate dict.

    The default context verifies the certificate chain and hostname, so an
    untrusted or mismatched certificate raises ssl.SSLError here.
    """
    context = ssl.create_default_context()
    # server_hostname enables SNI and hostname checking.
    with (
        socket.create_connection((host, port), timeout=timeout) as sock,
        context.wrap_socket(sock, server_hostname=host) as tls_sock,
    ):
        return tls_sock.getpeercert()


def expiry_timestamp(cert):
    """Return the certificate's 'notAfter' date as a Unix timestamp.

    getpeercert() gives dates as strings like 'Jun  1 12:00:00 2030 GMT';
    ssl.cert_time_to_seconds converts that format for us.
    """
    not_after = cert.get("notAfter")
    if not not_after:
        raise ValueError("certificate has no notAfter field")
    return ssl.cert_time_to_seconds(not_after)


def days_remaining(cert, now=None):
    """Return whole days until the certificate expires (negative if expired)."""
    if now is None:
        now = time.time()
    seconds_left = expiry_timestamp(cert) - now
    # Floor division rounds down, so 0.5 days left counts as 0, and any
    # amount past the expiry counts as at least -1.
    return int(seconds_left // SECONDS_PER_DAY)


def classify(days, warn_days=14):
    """Turn a day count into a simple status word."""
    if days < 0:
        return "EXPIRED"
    if days <= warn_days:
        return "WARNING"
    return "OK"


def subject_common_name(cert):
    """Pull the Common Name (CN) out of the certificate subject, if any."""
    # The subject is a tuple of RDNs, each a tuple of (key, value) pairs.
    for rdn in cert.get("subject", ()):
        for key, value in rdn:
            if key == "commonName":
                return value
    return "(no CN)"


def build_parser():
    parser = argparse.ArgumentParser(description="Check TLS certificate expiry.")
    parser.add_argument("host", help="hostname to check, e.g. example.com")
    parser.add_argument("--port", type=int, default=443, help="TLS port (default 443)")
    parser.add_argument("--timeout", type=float, default=5.0, help="seconds to wait")
    parser.add_argument(
        "--warn-days", type=int, default=14, help="warn if this few days remain"
    )
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        cert = fetch_certificate(args.host, args.port, args.timeout)
    except (OSError, ssl.SSLError) as exc:  # DNS, refused, timeout, bad cert
        print(f"Error connecting to {args.host}:{args.port}: {exc}", file=sys.stderr)
        return 2

    days = days_remaining(cert)
    status = classify(days, args.warn_days)
    print(f"Host:      {args.host}:{args.port}")
    print(f"Subject:   {subject_common_name(cert)}")
    print(f"Expires:   {cert['notAfter']}")
    print(f"Days left: {days}")
    print(f"Status:    {status}")
    return 0 if status == "OK" else 1


if __name__ == "__main__":
    sys.exit(main())
