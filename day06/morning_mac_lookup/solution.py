"""MAC Address & Vendor Prefix Lookup.

A MAC address is 6 bytes. The first 3 bytes are often the OUI
(Organizationally Unique Identifier), which points to the vendor.

The table below is a tiny sample for practice, not the full IEEE registry.
MAC addresses are easy to spoof, so a vendor match is only a hint.

Usage:
    python solution.py 08:00:27:12:34:56
    python solution.py B8-27-EB-AA-BB-CC 0050.56ab.cdef
"""

import argparse
import re
import sys

# Keys are the first 6 hex digits, upper-case, with no separators.
VENDORS = {
    "00000C": "Cisco",
    "000C29": "VMware",
    "005056": "VMware",
    "00155D": "Microsoft (Hyper-V)",
    "00163E": "Xen virtual machine",
    "080027": "Oracle VirtualBox",
    "525400": "QEMU/KVM (common default)",
    "B827EB": "Raspberry Pi",
    "DCA632": "Raspberry Pi",
}

# Accepted layouts. "\1" means "repeat the same separator as the first one",
# so mixed styles such as aa:bb-cc:... are rejected.
HEX2 = "[0-9A-Fa-f]{2}"
HEX4 = "[0-9A-Fa-f]{4}"
PATTERNS = [
    re.compile(rf"{HEX2}([:-]){HEX2}(?:\1{HEX2}){{4}}"),  # aa:bb:cc:dd:ee:ff
    re.compile(rf"{HEX4}\.{HEX4}\.{HEX4}"),               # aabb.ccdd.eeff
    re.compile(r"[0-9A-Fa-f]{12}"),                       # aabbccddeeff
]


def normalize_mac(text):
    """Validate a MAC address and return it as AA:BB:CC:DD:EE:FF.

    Raises ValueError if the text is not in an accepted format.
    """
    text = text.strip()
    if not any(pattern.fullmatch(text) for pattern in PATTERNS):
        raise ValueError(f"invalid MAC address: {text!r}")
    digits = re.sub(r"[:.-]", "", text).upper()
    return ":".join(digits[i:i + 2] for i in range(0, 12, 2))


def describe_flags(mac):
    """Read the two special bits in the first byte of a normalized MAC."""
    first_byte = int(mac[:2], 16)
    return {
        # Lowest bit: 1 = group (multicast), 0 = single device (unicast).
        "multicast": bool(first_byte & 0b01),
        # Second bit: 1 = set locally (by software), not a global address.
        "local": bool(first_byte & 0b10),
    }


def lookup(text):
    """Return a dictionary of details about one MAC address."""
    mac = normalize_mac(text)
    prefix = mac.replace(":", "")[:6]
    result = {"mac": mac, "prefix": mac[:8], "vendor": VENDORS.get(prefix)}
    result.update(describe_flags(mac))
    return result


def format_result(info):
    """Turn the lookup dictionary into a readable one-line report."""
    if info["mac"] == "FF:FF:FF:FF:FF:FF":
        return f"{info['mac']}  broadcast address"
    cast = "multicast" if info["multicast"] else "unicast"
    scope = "locally administered" if info["local"] else "globally unique"
    vendor = info["vendor"] or "unknown (not in local table)"
    return f"{info['mac']}  prefix={info['prefix']}  vendor={vendor}  [{cast}, {scope}]"


def main(argv=None):
    parser = argparse.ArgumentParser(description="Validate and look up MAC addresses.")
    parser.add_argument("mac", nargs="+", help="one or more MAC addresses")
    args = parser.parse_args(argv)

    exit_code = 0
    for text in args.mac:
        try:
            print(format_result(lookup(text)))
        except ValueError as err:
            print(f"error: {err}", file=sys.stderr)
            exit_code = 1  # keep going, but report failure at the end
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
