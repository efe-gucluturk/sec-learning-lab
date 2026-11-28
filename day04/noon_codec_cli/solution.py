"""Base64 / Hex / URL Encoder-Decoder CLI.

Security work constantly involves encoded data: Base64 blobs in HTTP
headers and JWTs, hex dumps of packets, percent-encoded payloads in URLs.
This small tool converts text to and from those three encodings.

Usage:
    python solution.py encode base64 "hello world"
    python solution.py decode hex 68656c6c6f
    echo "a b&c" | python solution.py encode url

Remember: encoding is NOT encryption. Anyone can decode these formats.
"""

import argparse
import base64
import binascii
import sys
from urllib.parse import quote, unquote

FORMATS = ("base64", "hex", "url")


def encode(text, fmt):
    """Encode a text string in the chosen format and return a string."""
    data = text.encode("utf-8")  # encodings work on bytes, not characters
    if fmt == "base64":
        return base64.b64encode(data).decode("ascii")
    if fmt == "hex":
        return data.hex()
    if fmt == "url":
        # safe="" means even "/" gets encoded, useful for query values.
        return quote(text, safe="")
    raise ValueError(f"unknown format: {fmt}")


def decode(text, fmt):
    """Decode a string in the chosen format back to readable text.

    Raises ValueError if the input is not valid for that format.
    """
    text = text.strip()
    if fmt == "base64":
        # Accept missing "=" padding, which is common in JWTs and URLs.
        padded = text + "=" * (-len(text) % 4)
        try:
            data = base64.b64decode(padded, validate=True)
        except binascii.Error as exc:
            raise ValueError(f"invalid base64: {exc}") from exc
    elif fmt == "hex":
        # Allow common separators such as "de ad be ef" or "de:ad:be:ef".
        cleaned = text.replace(" ", "").replace(":", "")
        if cleaned.lower().startswith("0x"):
            cleaned = cleaned[2:]
        try:
            data = bytes.fromhex(cleaned)
        except ValueError as exc:
            raise ValueError(f"invalid hex: {exc}") from exc
    elif fmt == "url":
        return unquote(text)
    else:
        raise ValueError(f"unknown format: {fmt}")
    # errors="replace" shows binary bytes as U+FFFD instead of crashing.
    return data.decode("utf-8", errors="replace")


def build_parser():
    """Create the argument parser for the command-line interface."""
    parser = argparse.ArgumentParser(
        description="Encode or decode text as Base64, hex or URL-encoding.")
    parser.add_argument("action", choices=("encode", "decode"))
    parser.add_argument("format", choices=FORMATS)
    parser.add_argument("text", nargs="?",
                        help="text to convert (read from stdin if omitted)")
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    text = args.text
    if text is None:
        # Read from stdin and drop the trailing newline added by echo.
        text = sys.stdin.read().rstrip("\r\n")
    try:
        if args.action == "encode":
            result = encode(text, args.format)
        else:
            result = decode(text, args.format)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    print(result)
    return 0


if __name__ == "__main__":
    sys.exit(main())
