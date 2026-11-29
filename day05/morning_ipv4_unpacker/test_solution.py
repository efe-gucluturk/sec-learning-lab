"""Tests for the IPv4 header unpacker. Uses only sample bytes, no network."""

import struct

import pytest
import solution

# Wikipedia sample header: UDP, DF set, 192.168.0.1 -> 192.168.0.199.
SAMPLE_HEX = "45000073000040004011b861c0a80001c0a800c7"
SAMPLE = bytes.fromhex(SAMPLE_HEX)


def build_header(tos=0, flags_frag=0, ttl=64, proto=17):
    """Build a header with a correct checksum for testing."""
    src = bytes([10, 0, 0, 1])
    dst = bytes([10, 0, 0, 2])
    raw = struct.pack("!BBHHHBBH4s4s", 0x45, tos, 20, 1, flags_frag, ttl, proto, 0, src, dst)
    csum = solution.checksum(raw)
    return raw[:10] + struct.pack("!H", csum) + raw[12:]


def test_sample_header_fields():
    f = solution.parse_header(SAMPLE)
    assert f["version"] == 4
    assert f["ihl"] == 5
    assert f["header_bytes"] == 20
    assert f["total_length"] == 115
    assert f["identification"] == 0
    assert f["ttl"] == 64
    assert f["protocol_name"] == "UDP"
    assert f["source"] == "192.168.0.1"
    assert f["destination"] == "192.168.0.199"


def test_sample_flags_and_checksum():
    f = solution.parse_header(SAMPLE)
    assert f["dont_fragment"] is True
    assert f["more_fragments"] is False
    assert f["fragment_offset"] == 0
    assert f["checksum"] == 0xB861
    assert f["checksum_valid"] is True


def test_bad_checksum_detected():
    corrupted = bytearray(SAMPLE)
    corrupted[8] = 1  # change TTL without fixing checksum
    assert solution.parse_header(bytes(corrupted))["checksum_valid"] is False


def test_dscp_ecn_and_fragment_bits():
    header = build_header(tos=0b10111001, flags_frag=0x2000 | 185)
    f = solution.parse_header(header)
    assert f["dscp"] == 0b101110  # 46 = Expedited Forwarding
    assert f["ecn"] == 0b01
    assert f["more_fragments"] is True
    assert f["dont_fragment"] is False
    assert f["fragment_offset"] == 185
    assert f["protocol_name"] == "UDP"
    assert f["checksum_valid"] is True


def test_unknown_protocol():
    assert solution.parse_header(build_header(proto=99))["protocol_name"] == "OTHER"


def test_too_short_raises():
    with pytest.raises(ValueError):
        solution.parse_header(SAMPLE[:19])


def test_wrong_version_raises():
    with pytest.raises(ValueError):
        solution.parse_header(b"\x65" + SAMPLE[1:])


def test_cli_success(capsys):
    spaced = " ".join(SAMPLE_HEX[i:i + 2] for i in range(0, 40, 2))
    assert solution.main([spaced]) == 0
    out = capsys.readouterr().out
    assert "192.168.0.199" in out
    assert "0xb861" in out


def test_cli_bad_input(capsys):
    assert solution.main(["zz"]) == 1
    assert "error" in capsys.readouterr().out
