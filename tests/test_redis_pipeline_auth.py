"""Redis AUTH sent after pipelined commands or inside HELLO ... AUTH."""

from __future__ import annotations

import json

from scapy.all import IP, TCP, Ether, IPv6, Raw, wrpcap

from iotaudit.analyze import build_devices, to_dict
from iotaudit.capture import Collector, from_pcap, parse_redis_auth

SECRET = "redis-pipeline-secret-3188"
USER = "hubuser"


def _bulk(x: bytes) -> bytes:
    return b"$" + str(len(x)).encode() + b"\r\n" + x + b"\r\n"


def _cmd(*args: bytes) -> bytes:
    return b"*" + str(len(args)).encode() + b"\r\n" + b"".join(_bulk(a) for a in args)


HELLO = _cmd(b"HELLO", b"3")
AUTH = _cmd(b"AUTH", SECRET.encode())
AUTH_USER = _cmd(b"auth", USER.encode(), SECRET.encode())
HELLO_AUTH = _cmd(b"HELLO", b"3", b"AUTH", USER.encode(), SECRET.encode())
PING = _cmd(b"PING")


def _flow(parts: list[bytes], *, sport: int, v6: bool = False, src=None, dst=None, dport=6379) -> list:
    pkts = []
    seq = 3000
    for part in parts:
        eth = Ether(src="02:00:00:00:00:10", dst="02:00:00:00:00:01")
        if v6:
            ip = IPv6(src="2001:db8::10", dst="2001:db8::30")
        else:
            ip = IP(src=src or "192.0.2.10", dst=dst or "198.51.100.30")
        pkts.append(eth / ip / TCP(sport=sport, dport=dport, flags="PA", seq=seq) / Raw(load=part))
        seq += len(part)
    return pkts


def _split(payload: bytes, cuts: list[int]) -> list[bytes]:
    parts, prev = [], 0
    for c in cuts + [len(payload)]:
        parts.append(payload[prev:c])
        prev = c
    return parts


def _kinds(tmp_path, pkts, focus=None):
    pcap = tmp_path / "redis_pipeline.pcap"
    wrpcap(str(pcap), pkts)
    col = from_pcap(str(pcap), Collector(focus))
    dev = next(d for d in build_devices(col) if d.ip == "192.0.2.10")
    kinds = set()
    for dd in list(dev.destinations.values()) + list(dev.lan_peers.values()):
        kinds |= dd.plaintext_auth | dd.plaintext_auth_in
    return dev, kinds, json.dumps(to_dict(dev))


def test_parse_pipelined_and_hello_auth():
    assert parse_redis_auth(HELLO + AUTH, 6379) == "Redis AUTH"
    assert parse_redis_auth(PING + HELLO + AUTH_USER, 6379) == "Redis AUTH"
    assert parse_redis_auth(HELLO_AUTH, 6379) == "Redis AUTH"
    assert parse_redis_auth(
        _cmd(b"HELLO", b"3", b"AUTH", USER.encode(), SECRET.encode(), b"SETNAME", b"hub"), 6379
    ) == "Redis AUTH"
    assert parse_redis_auth(b"HELLO 3 AUTH hubuser " + SECRET.encode() + b"\r\n", 6379) == "Redis AUTH"


def test_parse_pipeline_without_password_ignored():
    assert parse_redis_auth(HELLO + PING, 6379) is None
    assert parse_redis_auth(HELLO + _cmd(b"AUTH", b""), 6379) is None
    assert parse_redis_auth(_cmd(b"HELLO", b"3", b"AUTH", USER.encode(), b""), 6379) is None
    assert parse_redis_auth(_cmd(b"HELLO", b"3", b"SETNAME", b"AUTH"), 6379) is None
    assert parse_redis_auth(b"HELLO 3 SETNAME AUTH\r\n", 6379) is None
    # A stored value that merely looks like AUTH is not a login.
    assert parse_redis_auth(_cmd(b"SET", b"k", AUTH), 6379) is None
    assert parse_redis_auth(_cmd(b"AUTH", b"a", b"b", b"c"), 6379) is None
    assert parse_redis_auth(HELLO + AUTH, 6380) is None


def test_pipelined_auth_ipv4_and_ipv6(tmp_path):
    pkts = _flow([HELLO + AUTH], sport=51100)
    pkts += _flow([PING + HELLO + AUTH_USER], sport=51101, v6=True)
    dev, kinds, raw = _kinds(tmp_path, pkts)
    assert "Redis AUTH" in kinds
    assert SECRET not in raw and USER not in raw
    assert any("Redis AUTH" in f["detail"] for f in dev.findings if f["severity"] == "high")


def test_hello_auth_ipv4(tmp_path):
    dev, kinds, raw = _kinds(tmp_path, _flow([HELLO_AUTH], sport=51102))
    assert "Redis AUTH" in kinds
    assert SECRET not in raw and USER not in raw


def test_pipelined_auth_split_across_segments(tmp_path):
    data = HELLO + AUTH
    for i, cuts in enumerate(([len(HELLO) + 1], [len(HELLO) + 6], [3, len(HELLO) + 9])):
        _dev, kinds, raw = _kinds(tmp_path, _flow(_split(data, cuts), sport=51110 + i))
        assert "Redis AUTH" in kinds, cuts
        assert SECRET not in raw


def test_hello_auth_split_across_segments(tmp_path):
    for i, cuts in enumerate(([2], [10], [len(HELLO_AUTH) - 3], [4, 14])):
        _dev, kinds, raw = _kinds(tmp_path, _flow(_split(HELLO_AUTH, cuts), sport=51120 + i))
        assert "Redis AUTH" in kinds, cuts
        assert SECRET not in raw
    pkts = _flow([AUTH], sport=51124) + _flow(_split(HELLO_AUTH, [9]), sport=51125, v6=True)
    _dev, kinds, raw = _kinds(tmp_path, pkts)
    assert "Redis AUTH" in kinds
    assert SECRET not in raw


def test_pipelined_auth_sent_to_device(tmp_path):
    pkts = _flow([HELLO + AUTH_USER], sport=51130, src="192.0.2.77", dst="192.0.2.10")
    dev, kinds, raw = _kinds(tmp_path, pkts, focus={"192.0.2.10"})
    assert "Redis AUTH" in kinds
    assert SECRET not in raw
    assert any(f["title"] == "Credentials received unencrypted" for f in dev.findings)


def test_pipeline_gap_drops_attempt(tmp_path):
    data = HELLO + AUTH
    parts = _split(data, [len(HELLO) + 2, len(HELLO) + 8])
    pkts = _flow(parts, sport=51140)
    _dev, kinds, _raw = _kinds(tmp_path, [pkts[0], pkts[2]])
    assert "Redis AUTH" not in kinds
