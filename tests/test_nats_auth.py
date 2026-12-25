"""Tests for plaintext NATS CONNECT credential detection."""

import json

from scapy.all import IP, TCP, Ether, IPv6, Raw, wrpcap

from iotaudit.analyze import build_devices, to_dict
from iotaudit.capture import Collector, from_pcap, parse_nats_auth


def test_parse_nats_auth():
    token_frame = b'CONNECT {"verbose":false,"auth_token":"nats-tok-123"}\r\n'
    assert parse_nats_auth(token_frame, 4222) == "NATS CONNECT"
    assert parse_nats_auth(token_frame, 8080) is None

    pass_frame = b'CONNECT {"user":"sensor","pass":"s3cr3t"}\r\n'
    assert parse_nats_auth(pass_frame, 4222) == "NATS CONNECT"

    jwt_frame = b'connect {"jwt":"eyJhbGciOiJFZDI1NTE5In0.payload.sig"}\r\n'
    assert parse_nats_auth(jwt_frame, 4222) == "NATS CONNECT"


def test_nats_anonymous_or_empty_ignored():
    assert parse_nats_auth(b'CONNECT {"verbose":false,"pedantic":false}\r\n', 4222) is None
    assert parse_nats_auth(b'CONNECT {"user":"sensor","pass":""}\r\n', 4222) is None
    assert parse_nats_auth(b'CONNECT {"auth_token":"   "}\r\n', 4222) is None
    assert parse_nats_auth(b'PUB home.temp 4\r\n21.5\r\n', 4222) is None
    assert parse_nats_auth(b'CONNECT {not-json}\r\n', 4222) is None


def test_pcap_nats_ipv4_ipv6_split_and_no_secret_stored(tmp_path):
    secret = "nats-gateway-token-8811"
    part1 = b'CONNECT {"verbose":false,"name":"edge-hub",'
    part2 = b'"auth_token":"' + secret.encode() + b'"}\r\n'
    pkts = [
        # IPv4 split across two TCP segments
        Ether(src="d8:1f:12:00:00:01", dst="00:03:93:00:00:01")
        / IP(src="192.168.0.50", dst="192.168.0.20")
        / TCP(sport=54000, dport=4222, seq=1, flags="PA")
        / Raw(load=part1),
        Ether(src="d8:1f:12:00:00:01", dst="00:03:93:00:00:01")
        / IP(src="192.168.0.50", dst="192.168.0.20")
        / TCP(sport=54000, dport=4222, seq=1 + len(part1), flags="PA")
        / Raw(load=part2),
        # IPv6 single segment
        Ether(src="d8:1f:12:00:00:01", dst="00:03:93:00:00:01")
        / IPv6(src="fd00::50", dst="2001:db8::20")
        / TCP(sport=54001, dport=4222, seq=10, flags="PA")
        / Raw(load=part1 + part2),
    ]
    pcap = tmp_path / "nats_auth.pcap"
    wrpcap(str(pcap), pkts)

    col = from_pcap(str(pcap), Collector(device_ips=["192.168.0.50"]))
    devices = build_devices(col)
    dev = next(d for d in devices if d.ip == "192.168.0.50")
    raw_json = json.dumps(to_dict(dev))
    assert secret not in raw_json
    assert any("NATS CONNECT" in f["detail"] for f in dev.findings if f["severity"] == "high")
