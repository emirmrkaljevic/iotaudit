"""Tests for plaintext STOMP CONNECT/STOMP passcode detection."""

import json

from scapy.all import IP, TCP, Ether, IPv6, Raw, wrpcap

from iotaudit.analyze import build_devices, to_dict
from iotaudit.capture import Collector, from_pcap, parse_stomp_auth


def test_parse_stomp_auth():
    frame = b"CONNECT\naccept-version:1.2\nlogin:bridge\npasscode:secret99\n\n\x00"
    assert parse_stomp_auth(frame, 61613) == "STOMP passcode"
    assert parse_stomp_auth(frame, 8080) is None

    frame2 = b"STOMP\r\naccept-version:1.2\r\npasscode:bridge-tok\r\n\r\n\x00"
    assert parse_stomp_auth(frame2, 61613) == "STOMP passcode"


def test_stomp_empty_or_missing_passcode_ignored():
    anon = b"CONNECT\naccept-version:1.2\nhost:/\n\n\x00"
    assert parse_stomp_auth(anon, 61613) is None

    empty = b"CONNECT\naccept-version:1.2\nlogin:guest\npasscode:\n\n\x00"
    assert parse_stomp_auth(empty, 61613) is None

    send_frame = b"SEND\ndestination:/queue/test\npasscode:not-a-connect\n\nhello\x00"
    assert parse_stomp_auth(send_frame, 61613) is None


def test_pcap_stomp_ipv4_ipv6_split_and_no_secret_stored(tmp_path):
    secret = "stomp-bridge-secret-5522"
    part1 = b"CONNECT\naccept-version:1.2\nlogin:hub-bridge\n"
    part2 = b"passcode:" + secret.encode() + b"\n\n\x00"
    pkts = [
        # IPv4 split across two TCP segments
        Ether(src="d8:1f:12:00:00:01", dst="00:03:93:00:00:01")
        / IP(src="192.168.0.50", dst="192.168.0.20")
        / TCP(sport=53000, dport=61613, seq=1, flags="PA")
        / Raw(load=part1),
        Ether(src="d8:1f:12:00:00:01", dst="00:03:93:00:00:01")
        / IP(src="192.168.0.50", dst="192.168.0.20")
        / TCP(sport=53000, dport=61613, seq=1 + len(part1), flags="PA")
        / Raw(load=part2),
        # IPv6 single segment
        Ether(src="d8:1f:12:00:00:01", dst="00:03:93:00:00:01")
        / IPv6(src="fd00::50", dst="2001:db8::20")
        / TCP(sport=53001, dport=61613, seq=10, flags="PA")
        / Raw(load=part1 + part2),
    ]
    pcap = tmp_path / "stomp_auth.pcap"
    wrpcap(str(pcap), pkts)

    col = from_pcap(str(pcap), Collector(device_ips=["192.168.0.50"]))
    devices = build_devices(col)
    dev = next(d for d in devices if d.ip == "192.168.0.50")
    raw_json = json.dumps(to_dict(dev))
    assert secret not in raw_json
    assert any("STOMP passcode" in f["detail"] for f in dev.findings if f["severity"] == "high")
