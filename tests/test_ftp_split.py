"""Tests for FTP PASS commands split across TCP segments."""

import json

import pytest
from scapy.all import IP, TCP, Ether, IPv6, Raw, wrpcap

from iotaudit.analyze import build_devices, to_dict
from iotaudit.capture import Collector, from_pcap

SECRET = "ftp-split-secret-2081"


def _findings(tmp_path, segments, *, v6=False, inbound=False, dport=21, name="ftp", gap=False):
    pkts = []
    seq = 1000
    for i, seg in enumerate(segments):
        if v6:
            src, dst = ("2001:db8::20", "fd00::50") if inbound else ("fd00::50", "2001:db8::20")
            ip = IPv6(src=src, dst=dst)
        else:
            src, dst = ("192.0.2.20", "192.168.0.50") if inbound else ("192.168.0.50", "192.0.2.20")
            ip = IP(src=src, dst=dst)
        sport, dpt = (dport, 54200) if inbound else (54200, dport)
        if inbound:
            sport, dpt = (54200, dport)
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


def _ftp_flagged(dev):
    return any("FTP password" in f["detail"] for f in dev.findings if "FTP password" in f["detail"])


@pytest.mark.parametrize(
    "segments",
    [
        [b"USER cam\r\nPASS ", SECRET.encode() + b"\r\n"],
        [b"USER cam\r\nPA", b"SS " + SECRET.encode() + b"\r\n"],
        [b"USER cam\r\nPASS " + SECRET.encode()[:4], SECRET.encode()[4:] + b"\r\n"],
        [b"USER cam\r\nPASS ", SECRET.encode()[:5], SECRET.encode()[5:] + b"\r\n"],
        [b"USER nas\r\nSYST\r\nFEAT\r\nPASS", b" " + SECRET.encode() + b"\r\n"],
        [b"PASS ", SECRET.encode() + b"\r\n"],
    ],
)
@pytest.mark.parametrize("v6", [False, True])
def test_ftp_pass_split_across_segments(tmp_path, segments, v6):
    dev, raw = _findings(tmp_path, segments, v6=v6)
    assert _ftp_flagged(dev)
    assert SECRET not in raw


def test_ftp_pass_split_on_port_2121(tmp_path):
    dev, raw = _findings(tmp_path, [b"USER cam\r\nPASS ", SECRET.encode() + b"\r\n"], dport=2121)
    assert _ftp_flagged(dev)
    assert SECRET not in raw


def test_ftp_pass_split_inbound_to_device_server(tmp_path):
    dev, raw = _findings(tmp_path, [b"USER phone\r\nPASS ", SECRET.encode() + b"\r\n"], inbound=True)
    assert _ftp_flagged(dev)
    assert SECRET not in raw


def test_ftp_pass_with_sequence_gap_not_joined(tmp_path):
    dev, raw = _findings(tmp_path, [b"USER cam\r\nPASS ", SECRET.encode() + b"\r\n"], gap=True)
    assert not _ftp_flagged(dev)
    assert SECRET not in raw


@pytest.mark.parametrize(
    "segments",
    [
        [b"USER cam\r\nPASS", b" \r\nQUIT\r\n"],
        [b"USER cam\r\nSYST\r\nPWD\r\n", b"LIST\r\n"],
        [b"\x16\x03\x01\x00\x2a\x01\x00\x00", b"\x26\x03\x03PASS " + SECRET.encode() + b"\r\n"],
    ],
)
def test_ftp_split_without_password_not_flagged(tmp_path, segments):
    dev, raw = _findings(tmp_path, segments)
    assert not _ftp_flagged(dev)
    assert SECRET not in raw


def test_ftp_split_on_other_port_not_flagged(tmp_path):
    dev, _ = _findings(tmp_path, [b"USER cam\r\nPASS ", SECRET.encode() + b"\r\n"], dport=2100)
    assert not _ftp_flagged(dev)
