"""Tests for plaintext Redis AUTH detection."""

import json

from scapy.all import IP, TCP, Ether, IPv6, Raw, wrpcap

from iotaudit.analyze import build_devices, to_dict
from iotaudit.capture import Collector, from_pcap, parse_redis_auth


def test_parse_redis_auth_resp_and_inline():
    resp2 = b"*2\r\n$4\r\nAUTH\r\n$10\r\nmysecretpw\r\n"
    assert parse_redis_auth(resp2, 6379) == "Redis AUTH"

    resp3 = b"*3\r\n$4\r\nauth\r\n$7\r\ndefault\r\n$10\r\nmysecretpw\r\n"
    assert parse_redis_auth(resp3, 6379) == "Redis AUTH"

    inline = b"AUTH mysecretpw\r\n"
    assert parse_redis_auth(inline, 6379) == "Redis AUTH"


def test_redis_empty_non_auth_or_other_port_ignored():
    empty_resp = b"*2\r\n$4\r\nAUTH\r\n$0\r\n\r\n"
    assert parse_redis_auth(empty_resp, 6379) is None
    assert parse_redis_auth(b"*2\r\n$3\r\nGET\r\n$3\r\nfoo\r\n", 6379) is None
    assert parse_redis_auth(b"AUTH secret\r\n", 6380) is None


def test_pcap_redis_auth_ipv4_ipv6_never_stores_secret(tmp_path):
    secret = "redis-super-secret-4455"
    payload = f"*2\r\n$4\r\nAUTH\r\n${len(secret)}\r\n{secret}\r\n".encode()
    pkts = [
        Ether(src="d8:1f:12:00:00:01", dst="00:03:93:00:00:01")
        / IP(src="192.168.0.50", dst="192.168.0.10")
        / TCP(sport=50300, dport=6379, flags="PA")
        / Raw(load=payload),
        Ether(src="d8:1f:12:00:00:01", dst="00:03:93:00:00:01")
        / IPv6(src="fd00::50", dst="2001:db8::30")
        / TCP(sport=50301, dport=6379, flags="PA")
        / Raw(load=payload),
    ]
    pcap = tmp_path / "redis.pcap"
    wrpcap(str(pcap), pkts)

    col = from_pcap(str(pcap), Collector())
    devices = build_devices(col)
    dev = next(d for d in devices if d.ip == "192.168.0.50")
    raw_json = json.dumps(to_dict(dev))
    assert secret not in raw_json
    assert any("Redis AUTH" in f["detail"] for f in dev.findings if f["severity"] == "high")
