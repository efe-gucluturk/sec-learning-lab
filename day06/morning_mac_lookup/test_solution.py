"""Tests for the MAC address lookup. Uses sample strings only."""

import pytest
import solution


@pytest.mark.parametrize("text", [
    "08:00:27:ab:cd:ef",
    "08-00-27-AB-CD-EF",
    "0800.27ab.cdef",
    "080027abcdef",
    "  08:00:27:AB:CD:EF  ",
])
def test_normalize_accepted_formats(text):
    assert solution.normalize_mac(text) == "08:00:27:AB:CD:EF"


@pytest.mark.parametrize("text", [
    "",
    "08:00:27:ab:cd",
    "08:00:27:ab:cd:ef:00",
    "08:00:27:ab:cd:eg",
    "08:00-27:ab:cd:ef",
    "0800:27ab:cdef",
    "08.00.27.ab.cd.ef",
    "08002:7abcdef",
])
def test_normalize_rejects_invalid(text):
    with pytest.raises(ValueError):
        solution.normalize_mac(text)


def test_lookup_known_vendor():
    info = solution.lookup("b8:27:eb:01:02:03")
    assert info["vendor"] == "Raspberry Pi"
    assert info["prefix"] == "B8:27:EB"
    assert info["multicast"] is False
    assert info["local"] is False


def test_lookup_unknown_vendor():
    info = solution.lookup("00:11:22:33:44:55")
    assert info["vendor"] is None
    assert "unknown" in solution.format_result(info)


def test_multicast_bit():
    flags = solution.describe_flags("01:00:5E:00:00:01")
    assert flags == {"multicast": True, "local": False}


def test_locally_administered_bit():
    flags = solution.describe_flags("02:00:00:00:00:01")
    assert flags == {"multicast": False, "local": True}


def test_broadcast_is_labelled():
    report = solution.format_result(solution.lookup("ff:ff:ff:ff:ff:ff"))
    assert "broadcast" in report


def test_main_success(capsys):
    assert solution.main(["0050.56ab.cdef"]) == 0
    out = capsys.readouterr().out
    assert "vendor=VMware" in out
    assert "unicast" in out


def test_main_continues_after_invalid_input(capsys):
    assert solution.main(["nope", "00:00:0c:00:00:01"]) == 1
    captured = capsys.readouterr()
    assert "invalid MAC address" in captured.err
    assert "vendor=Cisco" in captured.out
