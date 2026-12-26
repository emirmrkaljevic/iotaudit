"""Tests for IMAP AUTHENTICATE LOGIN, the SASL LOGIN exchange on port 143."""

import base64
import json

import pytest
from scapy.all import IP, TCP, Ether, IPv6, Raw, wrpcap

from iotaudit.analyze import build_devices, to_dict
from iotaudit.capture import Collector, from_pcap, parse_imap_auth

SECRET = "imap-sasl-login-secret-6620"
S = SECRET.encode()


def _findings(tmp_path, segments, *, v6=False, inbound=False, dport=143, name="imapauthlogin", gap=False):
    pkts = []
    seq = 1000
    for i, seg in enumerate(segments):
        if v6:
            src, dst = ("2001:db8::20", "fd00::50") if inbound else ("fd00::50", "2001:db8::20")
            ip = IPv6(src=src, dst=dst)
        else:
            src, dst = ("192.0.2.20", "192.168.0.50") if inbound else ("192.168.0.50", "192.0.2.20")
            ip = IP(src=src, dst=dst)
        sport, dpt = 54200, dport
        if gap and i == len(segments) - 1:
            seq += 7
        pkts.append(
            Ether(
                src="02:00:00:00:00:02" if inbound else "02:00:00:00:00:01",
                dst="02:00:00:00:00:01" if inbound else "02:00:00:00:00:02",
            )
            / ip
            / TCP(sport=sport, dport=dpt, seq=seq, flags="PA")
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
USER_B64 = base64.b64encode(b"alerts")
PASS_B64 = base64.b64encode(S)


def _flagged(dev):
    return any("IMAP AUTHENTICATE LOGIN" in f["detail"] for f in dev.findings)


def _assert_no_secret(raw):
    assert SECRET not in raw
    assert PASS_B64.decode() not in raw
    assert USER_B64.decode() not in raw


@pytest.mark.parametrize(
    "segments",
    [
        # Two-step SASL LOGIN: the command, then the base64 user name and password.
        [b"a1 AUTHENTICATE LOGIN\r\n", USER_B64 + b"\r\n", PASS_B64 + b"\r\n"],
        # Command split inside the mechanism name.
        [b"a0 CAPABILITY\r\na1 AUTHENTICATE LOG", b"IN\r\n", PASS_B64 + b"\r\n"],
        # Command split right before the line end.
        [b"a1 AUTHENTICATE LOGIN", b"\r\n"],
        # Lower-case command and mechanism, with an initial response.
        [b"a1 authenticate login " + USER_B64[:4], USER_B64[4:] + b"\r\n"],
        [b"a1 AUTHENTICATE LOGIN\r\n"],
    ],
)
@pytest.mark.parametrize("v6", [False, True])
def test_imap_authenticate_login_detected(tmp_path, segments, v6):
    dev, raw = _findings(tmp_path, segments, v6=v6)
    assert _flagged(dev)
    _assert_no_secret(raw)


def test_imap_authenticate_login_inbound_to_device_server(tmp_path):
    dev, raw = _findings(
        tmp_path, [b"a1 AUTHENTICATE LOG", b"IN\r\n", PASS_B64 + b"\r\n"], inbound=True
    )
    assert _flagged(dev)
    _assert_no_secret(raw)


def test_imap_authenticate_login_with_sequence_gap_not_joined(tmp_path):
    dev, raw = _findings(tmp_path, [b"a1 AUTHENTICATE LOG", b"IN\r\n"], gap=True)
    assert not _flagged(dev)
    _assert_no_secret(raw)


@pytest.mark.parametrize(
    "segments",
    [
        [b"a1 AUTHENTICATE XOAUTH2 ", b"dXNlcj1hbGVydHMB\r\n"],
        [b"a1 AUTHENTICATE SCRAM-SHA-256\r\n", b"biwsbj1hbGVydHM\r\n"],
        [b"a1 AUTHENTICATE LOGINEXTRA\r\n"],
        [b"a1 AUTHENTICATE\r\n"],
        [b"\x16\x03\x01\x00\x2a\x01\x00\x00", b"\x26\x03\x03AUTHENTICATE LOGIN\r\n"],
    ],
)
def test_imap_other_authenticate_mechanisms_not_flagged(tmp_path, segments):
    dev, raw = _findings(tmp_path, segments)
    assert not _flagged(dev)
    assert not any("IMAP AUTHENTICATE PLAIN" in f["detail"] for f in dev.findings)
    _assert_no_secret(raw)


def test_imap_authenticate_login_on_imaps_port_not_flagged(tmp_path):
    dev, _ = _findings(tmp_path, [b"a1 AUTHENTICATE LOGIN\r\n"], dport=993)
    assert not _flagged(dev)


def test_parse_imap_authenticate_login_unit():
    assert parse_imap_auth(b"A001 AUTHENTICATE LOGIN\r\n", 143) == "IMAP AUTHENTICATE LOGIN"
    assert parse_imap_auth(b"A001 AUTHENTICATE LOGIN\r\n", 993) is None
    assert parse_imap_auth(b"A002 AUTHENTICATE PLAIN\r\n", 143) == "IMAP AUTHENTICATE PLAIN"
