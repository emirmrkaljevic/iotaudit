"""Tests for SMTP AUTH commands split across TCP segments."""

import base64
import json

import pytest
from scapy.all import IP, TCP, Ether, IPv6, Raw, wrpcap

from iotaudit.analyze import build_devices, to_dict
from iotaudit.capture import Collector, from_pcap

SECRET = "smtp-split-secret-9043"
PLAIN = base64.b64encode(b"\x00alerts\x00" + SECRET.encode())


def _findings(tmp_path, segments, *, v6=False, inbound=False, dport=587, name="smtp", gap=False):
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


def _smtp_flagged(dev):
    return any("SMTP AUTH PLAIN" in f["detail"] or "SMTP AUTH LOGIN" in f["detail"] for f in dev.findings)


@pytest.mark.parametrize(
    "segments",
    [
        [b"EHLO nas\r\nAUTH PLA", b"IN " + PLAIN + b"\r\n"],
        [b"EHLO nas\r\nAU", b"TH LOGIN\r\n"],
        [b"EHLO nas\r\nAUTH LOGIN ", b"AGFsZXJ0cw==\r\n"],
        [b"EHLO nas\r\nAUTH PL", b"AIN\r\n"],
        [b"EHLO nas\r\nAUTH PLAIN ", PLAIN[:6], PLAIN[6:] + b"\r\n"],
    ],
)
@pytest.mark.parametrize("v6", [False, True])
def test_smtp_auth_split_across_segments(tmp_path, segments, v6):
    dev, raw = _findings(tmp_path, segments, v6=v6)
    assert _smtp_flagged(dev)
    assert SECRET not in raw
    assert PLAIN.decode() not in raw


@pytest.mark.parametrize("dport", [25, 2525])
def test_smtp_auth_split_on_other_smtp_ports(tmp_path, dport):
    dev, raw = _findings(tmp_path, [b"EHLO nas\r\nAUTH LOG", b"IN\r\n"], dport=dport)
    assert _smtp_flagged(dev)
    assert SECRET not in raw


def test_smtp_auth_split_inbound_to_device_server(tmp_path):
    dev, raw = _findings(tmp_path, [b"EHLO phone\r\nAUTH PLA", b"IN " + PLAIN + b"\r\n"], inbound=True)
    assert _smtp_flagged(dev)
    assert PLAIN.decode() not in raw


def test_smtp_auth_with_sequence_gap_not_joined(tmp_path):
    dev, raw = _findings(tmp_path, [b"EHLO nas\r\nAUTH PLA", b"IN " + PLAIN + b"\r\n"], gap=True)
    assert not _smtp_flagged(dev)
    assert PLAIN.decode() not in raw


@pytest.mark.parametrize(
    "segments",
    [
        [b"EHLO nas\r\nAUTH CRAM", b"-MD5\r\n"],
        [b"EHLO nas\r\nMAIL FROM:<alerts@example.net>\r\n", b"RCPT TO:<me@example.net>\r\n"],
        [b"EHLO nas\r\nAUTH PLA", b"INTEXT\r\n"],
    ],
)
def test_smtp_split_without_plain_or_login_not_flagged(tmp_path, segments):
    dev, raw = _findings(tmp_path, segments)
    assert not _smtp_flagged(dev)


def test_smtp_split_on_smtps_port_not_flagged(tmp_path):
    dev, _ = _findings(tmp_path, [b"EHLO nas\r\nAUTH PLA", b"IN " + PLAIN + b"\r\n"], dport=465)
    assert not _smtp_flagged(dev)
