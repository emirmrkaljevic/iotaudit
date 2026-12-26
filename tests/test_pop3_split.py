"""Tests for POP3 PASS commands split across TCP segments."""

import json

import pytest
from scapy.all import IP, TCP, Ether, IPv6, Raw, wrpcap

from iotaudit.analyze import build_devices, to_dict
from iotaudit.capture import Collector, from_pcap

SECRET = "pop3-split-secret-5512"


def _findings(tmp_path, segments, *, v6=False, inbound=False, dport=110, name="pop3", gap=False):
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


def _pop3_flagged(dev):
    return any("POP3 password" in f["detail"] for f in dev.findings)


@pytest.mark.parametrize(
    "segments",
    [
        [b"USER printer\r\nPASS ", SECRET.encode() + b"\r\n"],
        [b"USER printer\r\nPA", b"SS " + SECRET.encode() + b"\r\n"],
        [b"USER printer\r\nPASS " + SECRET.encode()[:3], SECRET.encode()[3:] + b"\r\n"],
        [b"CAPA\r\nUSER printer\r\nPASS ", SECRET.encode()[:6], SECRET.encode()[6:] + b"\r\n"],
        [b"PASS ", SECRET.encode() + b"\r\n"],
    ],
)
@pytest.mark.parametrize("v6", [False, True])
def test_pop3_pass_split_across_segments(tmp_path, segments, v6):
    dev, raw = _findings(tmp_path, segments, v6=v6)
    assert _pop3_flagged(dev)
    assert SECRET not in raw


def test_pop3_pass_split_inbound_to_device_server(tmp_path):
    dev, raw = _findings(tmp_path, [b"USER phone\r\nPASS ", SECRET.encode() + b"\r\n"], inbound=True)
    assert _pop3_flagged(dev)
    assert SECRET not in raw


def test_pop3_pass_with_sequence_gap_not_joined(tmp_path):
    dev, raw = _findings(tmp_path, [b"USER printer\r\nPASS ", SECRET.encode() + b"\r\n"], gap=True)
    assert not _pop3_flagged(dev)
    assert SECRET not in raw


@pytest.mark.parametrize(
    "segments",
    [
        [b"USER printer\r\nPASS", b" \r\nQUIT\r\n"],
        [b"USER printer\r\nSTAT\r\n", b"LIST\r\n"],
        [b"USER printer\r\nAPOP printer ", b"c4c9334bac560ecc979e58001b3e22fb\r\n"],
        [b"\x16\x03\x01\x00\x2a\x01\x00\x00", b"\x26\x03\x03PASS " + SECRET.encode() + b"\r\n"],
    ],
)
def test_pop3_split_without_password_not_flagged(tmp_path, segments):
    dev, raw = _findings(tmp_path, segments)
    assert not _pop3_flagged(dev)
    assert SECRET not in raw


def test_pop3_split_on_other_port_not_flagged(tmp_path):
    dev, _ = _findings(tmp_path, [b"USER printer\r\nPASS ", SECRET.encode() + b"\r\n"], dport=1110)
    assert not _pop3_flagged(dev)


def test_pop3_split_not_labeled_as_ftp(tmp_path):
    dev, _ = _findings(tmp_path, [b"USER printer\r\nPASS ", SECRET.encode() + b"\r\n"])
    assert _pop3_flagged(dev)
    assert not any("FTP password" in f["detail"] for f in dev.findings)
