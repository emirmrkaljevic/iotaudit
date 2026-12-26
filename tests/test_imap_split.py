"""Tests for IMAP LOGIN commands split across TCP segments."""

import base64
import json

import pytest
from scapy.all import IP, TCP, Ether, IPv6, Raw, wrpcap

from iotaudit.analyze import build_devices, to_dict
from iotaudit.capture import Collector, from_pcap

SECRET = "imap-split-secret-7731"
PLAIN = base64.b64encode(b"\x00alerts\x00" + SECRET.encode())


def _findings(tmp_path, segments, *, v6=False, inbound=False, dport=143, name="imap", gap=False):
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


def _imap_flagged(dev):
    return any("IMAP LOGIN" in f["detail"] or "IMAP AUTHENTICATE PLAIN" in f["detail"] for f in dev.findings)


@pytest.mark.parametrize(
    "segments",
    [
        [b"a1 LOGIN alerts ", SECRET.encode() + b"\r\n"],
        [b"a1 LOG", b"IN alerts " + SECRET.encode() + b"\r\n"],
        [b"a0 CAPABILITY\r\na1 LOGIN alerts ", SECRET.encode() + b"\r\n"],
        [b"a1 LOGIN alerts " + SECRET.encode()[:4], SECRET.encode()[4:] + b"\r\n"],
        [b"a1 LOGIN alerts ", SECRET.encode()[:3], SECRET.encode()[3:] + b"\r\n"],
        [b'a1 LOGIN "alerts" "', SECRET.encode() + b'"\r\n'],
        [b"a2 AUTHENTICATE PLAIN " + PLAIN[:5], PLAIN[5:] + b"\r\n"],
        [b"a0 CAPABILITY\r\na2 AUTHENTICATE PL", b"AIN " + PLAIN + b"\r\n"],
    ],
)
@pytest.mark.parametrize("v6", [False, True])
def test_imap_login_split_across_segments(tmp_path, segments, v6):
    dev, raw = _findings(tmp_path, segments, v6=v6)
    assert _imap_flagged(dev)
    assert SECRET not in raw
    assert PLAIN.decode() not in raw


def test_imap_login_split_inbound_to_device_server(tmp_path):
    dev, raw = _findings(tmp_path, [b"a1 LOGIN phone ", SECRET.encode() + b"\r\n"], inbound=True)
    assert _imap_flagged(dev)
    assert SECRET not in raw


def test_imap_login_with_sequence_gap_not_joined(tmp_path):
    dev, raw = _findings(tmp_path, [b"a1 LOGIN alerts ", SECRET.encode() + b"\r\n"], gap=True)
    assert not _imap_flagged(dev)
    assert SECRET not in raw


@pytest.mark.parametrize(
    "segments",
    [
        [b"a1 LOGIN ", b"alerts\r\n"],
        [b"a0 CAPABILITY\r\n", b"a1 SELECT INBOX\r\n"],
        [b"a2 AUTHENTICATE XOAUTH2 ", b"dXNlcj1hbGVydHMB\r\n"],
    ],
)
def test_imap_split_without_plaintext_password_not_flagged(tmp_path, segments):
    dev, raw = _findings(tmp_path, segments)
    assert not _imap_flagged(dev)
    assert SECRET not in raw


def test_imap_split_on_imaps_port_not_flagged(tmp_path):
    dev, _ = _findings(tmp_path, [b"a1 LOGIN alerts ", SECRET.encode() + b"\r\n"], dport=993)
    assert not _imap_flagged(dev)
