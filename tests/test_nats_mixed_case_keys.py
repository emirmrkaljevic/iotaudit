"""Tests for NATS CONNECT credentials whose JSON keys are not lowercase."""

import json

import pytest
from scapy.all import IP, TCP, Ether, IPv6, Raw, wrpcap

from iotaudit.analyze import build_devices, to_dict
from iotaudit.capture import Collector, from_pcap, parse_nats_auth

SECRET = "nats-mixed-secret-7731"


@pytest.mark.parametrize(
    "frame",
    [
        b'CONNECT {"verbose":false,"User":"sensor","Pass":"' + SECRET.encode() + b'"}\r\n',
        b'CONNECT {"AUTH_TOKEN":"' + SECRET.encode() + b'"}\r\n',
        b'connect {"Jwt":"eyJhbGciOiJFZDI1NTE5In0.payload.sig"}\r\n',
        b'CONNECT {"PaSs":"' + SECRET.encode() + b'"}\r\n',
        # Keys that differ only by case: the last one wins, as in encoding/json.
        b'CONNECT {"pass":"","PASS":"' + SECRET.encode() + b'"}\r\n',
    ],
)
def test_mixed_case_keys_detected(frame):
    assert parse_nats_auth(frame, 4222) == "NATS CONNECT"
    assert parse_nats_auth(frame, 4223) is None


@pytest.mark.parametrize(
    "frame",
    [
        b'CONNECT {"User":"sensor","Pass":""}\r\n',
        b'CONNECT {"Auth_Token":"   "}\r\n',
        b'CONNECT {"pass":"' + SECRET.encode() + b'","Pass":""}\r\n',
        b'CONNECT {"Username":"sensor"}\r\n',
        # A leading CR LF is a protocol error for the NATS server, so it is not a login.
        b'\r\nCONNECT {"pass":"' + SECRET.encode() + b'"}\r\n',
    ],
)
def test_mixed_case_keys_without_secret_ignored(frame):
    assert parse_nats_auth(frame, 4222) is None


def _pcap(tmp_path, segments, *, v6=False, name="nats_mixed"):
    pkts = []
    seq = 1
    for seg in segments:
        if v6:
            ip = IPv6(src="2001:db8::50", dst="2001:db8::20")
        else:
            ip = IP(src="192.0.2.50", dst="192.0.2.20")
        pkts.append(
            Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
            / ip
            / TCP(sport=54000, dport=4222, seq=seq, flags="PA")
            / Raw(load=seg)
        )
        seq += len(seg)
    pcap = tmp_path / f"{name}.pcap"
    wrpcap(str(pcap), pkts)
    device = "192.0.2.50"
    if v6:
        # IPv6 addresses are attributed to the device through its MAC address.
        pkts.insert(
            0,
            Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
            / IP(src="192.0.2.50", dst="192.0.2.20")
            / TCP(sport=54100, dport=443, seq=1, flags="S"),
        )
        wrpcap(str(pcap), pkts)
    col = from_pcap(str(pcap), Collector(device_ips=[device]))
    dev = next(d for d in build_devices(col) if d.ip == device)
    return dev, json.dumps(to_dict(dev))


def _flagged(dev):
    return any("NATS CONNECT" in f["detail"] for f in dev.findings if f["severity"] == "high")


def test_pcap_mixed_case_split_ipv4_and_ipv6_no_secret_stored(tmp_path):
    part1 = b'CONNECT {"verbose":false,"name":"edge-hub",'
    part2 = b'"Auth_Token":"' + SECRET.encode() + b'"}\r\n'
    dev, raw = _pcap(tmp_path, [part1, part2])
    assert _flagged(dev)
    assert SECRET not in raw

    dev6, raw6 = _pcap(tmp_path, [part1 + part2], v6=True, name="nats_mixed6")
    assert _flagged(dev6)
    assert SECRET not in raw6
