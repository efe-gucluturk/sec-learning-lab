"""Raw IPv4 Header Bitwise Unpacker.

Parses the fixed 20-byte part of an IPv4 header using ``struct`` for the
byte layout and bit operations (shifts and masks) for the packed fields.

Example:
    python solution.py 4500003c1c4640004006b1e6c0a80001c0a800c7
"""

import argparse
import ipaddress
import struct

# Network byte order (!), then: B=1 byte, H=2 bytes, 4s=4 raw bytes.
HEADER_FORMAT = "!BBHHHBBH4s4s"
HEADER_LENGTH = struct.calcsize(HEADER_FORMAT)  # 20 bytes

PROTOCOLS = {1: "ICMP", 6: "TCP", 17: "UDP"}


def checksum(data: bytes) -> int:
    """Compute the 16-bit one's complement Internet checksum (RFC 1071)."""
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for (word,) in struct.iter_unpack("!H", data):
        total += word
        total = (total & 0xFFFF) + (total >> 16)  # fold the carry back in
    return ~total & 0xFFFF


def parse_header(data: bytes) -> dict:
    """Unpack a raw IPv4 header into a dictionary of named fields."""
    if len(data) < HEADER_LENGTH:
        raise ValueError(f"need at least {HEADER_LENGTH} bytes, got {len(data)}")

    (ver_ihl, tos, total_length, ident, flags_frag,
     ttl, proto, csum, src, dst) = struct.unpack(HEADER_FORMAT, data[:HEADER_LENGTH])

    version = ver_ihl >> 4  # high 4 bits
    ihl = ver_ihl & 0x0F  # low 4 bits, counted in 32-bit words
    if version != 4:
        raise ValueError(f"not an IPv4 header (version={version})")

    return {
        "version": version,
        "ihl": ihl,
        "header_bytes": ihl * 4,
        "dscp": tos >> 2,  # top 6 bits of the TOS byte
        "ecn": tos & 0x03,  # bottom 2 bits
        "total_length": total_length,
        "identification": ident,
        "reserved_flag": bool(flags_frag & 0x8000),
        "dont_fragment": bool(flags_frag & 0x4000),
        "more_fragments": bool(flags_frag & 0x2000),
        "fragment_offset": flags_frag & 0x1FFF,  # low 13 bits
        "ttl": ttl,
        "protocol": proto,
        "protocol_name": PROTOCOLS.get(proto, "OTHER"),
        "checksum": csum,
        # A correct header sums (including its checksum) to zero.
        "checksum_valid": checksum(data[:HEADER_LENGTH]) == 0,
        "source": str(ipaddress.IPv4Address(src)),
        "destination": str(ipaddress.IPv4Address(dst)),
    }


def format_header(fields: dict) -> str:
    """Return a readable multi-line report for the parsed fields."""
    lines = []
    for key, value in fields.items():
        if key == "checksum":
            value = f"0x{value:04x}"
        lines.append(f"{key:16}: {value}")
    return "\n".join(lines)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Unpack a raw IPv4 header.")
    parser.add_argument("hex", help="header bytes as hex (spaces/colons allowed)")
    args = parser.parse_args(argv)

    cleaned = args.hex.replace(" ", "").replace(":", "")
    try:
        data = bytes.fromhex(cleaned)
        fields = parse_header(data)
    except ValueError as exc:
        print(f"error: {exc}")
        return 1

    print(format_header(fields))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
