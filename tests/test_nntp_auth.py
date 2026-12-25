"""Tests for plaintext NNTP AUTHINFO PASS and SASL PLAIN detection."""

import base64
import json

from scapy.all import IP, TCP, Ether, IPv6, Raw, wrpcap

from iotaudit.analyze import build_devices, to_dict
from iotaudit.capture import Collector, from_pcap, parse_nntp_auth


def test_parse_nntp_auth():
    assert parse_nntp_auth(b"AUTHINFO PASS secret42\r\n", 119) == "NNTP AUTHINFO"
    assert parse_nntp_auth(b"authinfo pass mypass\r\n", 119) == "NNTP AUTHINFO"
    assert parse_nntp_auth(b"AUTHINFO PASS secret42\r\n", 563) is None

    b64 = base64.b64encode(b"\x00nasuser\x00naspass99")
    assert parse_nntp_auth(b"AUTHINFO SASL PLAIN " + b64 + b"\r\n", 119) == "NNTP AUTHINFO"


def test_nntp_user_only_or_empty_ignored():
    assert parse_nntp_auth(b"AUTHINFO USER nasuser\r\n", 119) is None
    assert parse_nntp_auth(b"AUTHINFO PASS \r\n", 119) is None
    assert parse_nntp_auth(b"GROUP comp.lang.python\r\n", 119) is None

    empty_pw = base64.b64encode(b"\x00nasuser\x00")
    assert parse_nntp_auth(b"AUTHINFO SASL PLAIN " + empty_pw + b"\r\n", 119) is None
    assert parse_nntp_auth(b"AUTHINFO SASL EXTERNAL =\r\n", 119) is None


def test_pcap_nntp_ipv4_ipv6_split_and_no_secret_stored(tmp_path):
    secret = "nntp-nas-secret-6620"
    part1 = b"AUTHINFO PASS "
    part2 = secret.encode() + b"\r\n"
    pkts = [
        # IPv4 split across two TCP segments
        Ether(src="d8:1f:12:00:00:01", dst="00:03:93:00:00:01")
        / IP(src="192.168.0.50", dst="192.168.0.20")
        / TCP(sport=54300, dport=119, seq=1, flags="PA")
        / Raw(load=part1),
        Ether(src="d8:1f:12:00:00:01", dst="00:03:93:00:00:01")
        / IP(src="192.168.0.50", dst="192.168.0.20")
        / TCP(sport=54300, dport=119, seq=1 + len(part1), flags="PA")
        / Raw(load=part2),
        # IPv6 single segment
        Ether(src="d8:1f:12:00:00:01", dst="00:03:93:00:00:01")
        / IPv6(src="fd00::50", dst="2001:db8::20")
        / TCP(sport=54301, dport=119, seq=10, flags="PA")
        / Raw(load=part1 + part2),
    ]
    pcap = tmp_path / "nntp_auth.pcap"
    wrpcap(str(pcap), pkts)

    col = from_pcap(str(pcap), Collector(device_ips=["192.168.0.50"]))
    devices = build_devices(col)
    dev = next(d for d in devices if d.ip == "192.168.0.50")
    raw_json = json.dumps(to_dict(dev))
    assert secret not in raw_json
    assert any("NNTP AUTHINFO" in f["detail"] for f in dev.findings if f["severity"] == "high")
