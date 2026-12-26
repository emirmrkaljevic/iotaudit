"""Tests for POP3 AUTH PLAIN and AUTH LOGIN commands on port 110."""

import base64
import json

import pytest
from scapy.all import IP, TCP, Ether, IPv6, Raw, wrpcap

from iotaudit.analyze import build_devices, to_dict
from iotaudit.capture import Collector, from_pcap, parse_pop3_auth

SECRET = "pop3-sasl-secret-3184"
S = SECRET.encode()
PLAIN = base64.b64encode(bytes([0]) + b"alerts" + bytes([0]) + S)
PASS_B64 = base64.b64encode(S)

def _findings(tmp_path, segments, *, v6=False, inbound=False, dport=110, name="pop3auth", gap=False):
    pkts = []
    seq = 1000
    for i, seg in enumerate(segments):
        if v6:
            src, dst = ("2001:db8::20", "fd00::50") if inbound else ("fd00::50", "2001:db8::20")
            ip = IPv6(src=src, dst=dst)
        else:
            src, dst = ("192.0.2.20", "192.168.0.50") if inbound else ("192.168.0.50", "192.0.2.20")
            ip = IP(src=src, dst=dst)
        if gap and i == len(segments) - 1:
            seq += 7
        pkts.append(
            Ether(
                src="02:00:00:00:00:02" if inbound else "02:00:00:00:00:01",
                dst="02:00:00:00:00:01" if inbound else "02:00:00:00:00:02",
            )
            / ip
            / TCP(sport=54200, dport=dport, seq=seq, flags="PA")
            / Raw(load=seg)
        )
        seq += len(seg)
    device = "192.168.0.50"
    if v6:
        # IPv6 addresses are attributed to the device through its MAC address.
        pkts.insert(
            0,
            Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
            / IP(src="192.168.0.50", dst="192.0.2.20")
            / TCP(sport=54100, dport=443, seq=1, flags="S"),
        )
    pcap = tmp_path / f"{name}.pcap"
    wrpcap(str(pcap), pkts)
    col = from_pcap(str(pcap), Collector(device_ips=[device]))
    dev = next(d for d in build_devices(col) if d.ip == device)
    return dev, json.dumps(to_dict(dev))


def _flagged(dev):
    return any("POP3 AUTH PLAIN" in f["detail"] or "POP3 AUTH LOGIN" in f["detail"] for f in dev.findings)


def _assert_no_secret(raw):
    assert SECRET not in raw
    assert PLAIN.decode() not in raw
    assert PASS_B64.decode() not in raw


@pytest.mark.parametrize(
    "segments",
    [
        # Two-step SASL: the AUTH command, then the base64 response on the next client line.
        [b"AUTH PLAIN\r\n", PLAIN + b"\r\n"],
        [b"AUTH LOGIN\r\n", b"YWxlcnRz\r\n", PASS_B64 + b"\r\n"],
        # Initial response on the AUTH line, split inside the response.
        [b"CAPA\r\nAUTH PLAIN " + PLAIN[:5], PLAIN[5:] + b"\r\n"],
        # Command split inside the mechanism name, after CAPA.
        [b"CAPA\r\nAUTH LOG", b"IN\r\n"],
        [b"auth plain\r\n", PLAIN + b"\r\n"],
        [b"AUTH LOGIN " + b"YWxlcn", b"Rz\r\n"],
    ],
)
@pytest.mark.parametrize("v6", [False, True])
def test_pop3_sasl_auth_detected(tmp_path, segments, v6):
    dev, raw = _findings(tmp_path, segments, v6=v6)
    assert _flagged(dev)
    _assert_no_secret(raw)


def test_pop3_sasl_auth_inbound_to_device_server(tmp_path):
    dev, raw = _findings(tmp_path, [b"AUTH PLA", b"IN\r\n", PLAIN + b"\r\n"], inbound=True)
    assert _flagged(dev)
    _assert_no_secret(raw)


def test_pop3_sasl_auth_with_sequence_gap_not_joined(tmp_path):
    dev, raw = _findings(tmp_path, [b"AUTH PLA", b"IN\r\n"], gap=True)
    assert not _flagged(dev)
    _assert_no_secret(raw)


@pytest.mark.parametrize(
    "segments",
    [
        [b"AUTH\r\n"],
        [b"CAPA\r\nAUTH\r\n"],
        [b"AUTH CRAM-MD5\r\n", b"dGltIDEyMzQ\r\n"],
        [b"AUTH PLAINTEXT\r\n"],
        [b"AUTH LOG", b"OUT\r\n"],
        [b"USER alerts\r\n", b"STAT\r\n"],
        [b"\x16\x03\x01\x00\x2a\x01\x00\x00", b"\x26\x03\x03AUTH PLAIN\r\n"],
    ],
)
def test_pop3_without_sasl_login_not_flagged(tmp_path, segments):
    dev, raw = _findings(tmp_path, segments)
    assert not _flagged(dev)
    _assert_no_secret(raw)


def test_pop3_sasl_auth_on_pop3s_port_not_flagged(tmp_path):
    dev, _ = _findings(tmp_path, [b"AUTH PLAIN\r\n", PLAIN + b"\r\n"], dport=995)
    assert not _flagged(dev)


def test_pop3_pass_still_flagged_as_pop3_password(tmp_path):
    dev, raw = _findings(tmp_path, [b"USER alerts\r\n", b"PASS " + S + b"\r\n"])
    assert any("POP3 password" in f["detail"] for f in dev.findings)
    assert not _flagged(dev)
    _assert_no_secret(raw)


def test_parse_pop3_sasl_unit():
    assert parse_pop3_auth(b"AUTH PLAIN\r\n", 110) == "POP3 AUTH PLAIN"
    assert parse_pop3_auth(b"AUTH LOGIN\r\n", 110) == "POP3 AUTH LOGIN"
    assert parse_pop3_auth(b"AUTH\r\n", 110) is None
    assert parse_pop3_auth(b"AUTH CRAM-MD5\r\n", 110) is None
    assert parse_pop3_auth(b"AUTH PLAIN\r\n", 995) is None
    assert parse_pop3_auth(b"PASS " + S + b"\r\n", 110) == "POP3 password"
