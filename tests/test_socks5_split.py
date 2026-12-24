"""SOCKS5 RFC 1929 username/password logins split across TCP segments."""

from __future__ import annotations

import json

from scapy.all import IP, TCP, Ether, IPv6, Raw, wrpcap
from test_socks5_auth import _socks5_auth

from iotaudit.analyze import build_devices, to_dict
from iotaudit.capture import Collector, from_pcap

USER = "socks-split-user-31"
SECRET = "socks-split-secret-8642"
KIND = "SOCKS5 username and password"


def _flow(parts: list[bytes], *, sport: int, v6: bool = False, src=None, dst=None, dport=1080,
          seqs: list[int] | None = None) -> list:
    pkts = []
    seq = 9000
    for i, part in enumerate(parts):
        eth = Ether(src="02:00:00:00:00:10", dst="02:00:00:00:00:01")
        if v6:
            ip = IPv6(src="2001:db8::10", dst="2001:db8::30")
        else:
            ip = IP(src=src or "192.0.2.10", dst=dst or "198.51.100.30")
        pkts.append(eth / ip / TCP(sport=sport, dport=dport, flags="PA",
                                  seq=seqs[i] if seqs else seq) / Raw(load=part))
        seq += len(part)
    return pkts


def _split(payload: bytes, cuts: list[int]) -> list[bytes]:
    parts, prev = [], 0
    for c in cuts + [len(payload)]:
        parts.append(payload[prev:c])
        prev = c
    return parts


def _kinds(tmp_path, pkts, focus=None, ip="192.0.2.10"):
    pcap = tmp_path / "socks5_split.pcap"
    wrpcap(str(pcap), pkts)
    col = from_pcap(str(pcap), Collector(focus))
    dev = next(d for d in build_devices(col) if d.ip == ip)
    kinds = set()
    for dd in list(dev.destinations.values()) + list(dev.lan_peers.values()):
        kinds |= dd.plaintext_auth | dd.plaintext_auth_in
    return dev, kinds, json.dumps(to_dict(dev))


def _login() -> bytes:
    return _socks5_auth(USER.encode(), SECRET.encode())


def test_socks5_split_ipv4(tmp_path):
    msg = _login()
    for i, cuts in enumerate(([1], [2], [4], [len(msg) - 1], [1, 3, 9])):
        dev, kinds, raw = _kinds(tmp_path, _flow(_split(msg, cuts), sport=50900 + i))
        assert KIND in kinds, cuts
        assert SECRET not in raw and USER not in raw
    assert any(KIND in f["detail"] for f in dev.findings if f["severity"] == "high")


def test_socks5_split_ipv6(tmp_path):
    msg = _login()
    pkts = _flow([msg], sport=50910)
    pkts += _flow(_split(msg, [3]), sport=50911, v6=True)
    _dev, kinds, raw = _kinds(tmp_path, pkts)
    assert KIND in kinds
    assert SECRET not in raw


def test_socks5_split_sent_to_device(tmp_path):
    msg = _login()
    pkts = _flow(_split(msg, [5]), sport=50912, src="192.0.2.77", dst="192.0.2.10")
    dev, kinds, raw = _kinds(tmp_path, pkts, focus={"192.0.2.10"})
    assert KIND in kinds
    assert SECRET not in raw
    assert any(f["title"] == "Credentials received unencrypted" for f in dev.findings)


def test_socks5_split_with_request_in_last_segment(tmp_path):
    # The SOCKS5 CONNECT request can share the last segment with the login.
    msg = _login()
    request = b"\x05\x01\x00\x01\xc0\x00\x02\x01\x00\x50"
    parts = [msg[:3], msg[3:] + request]
    _dev, kinds, raw = _kinds(tmp_path, _flow(parts, sport=50913))
    assert KIND in kinds
    assert SECRET not in raw


def test_socks5_split_after_greeting_segment(tmp_path):
    msg = _login()
    greeting = b"\x05\x02\x00\x02"
    pkts = _flow([greeting], sport=50914)
    pkts += _flow(_split(msg, [2]), sport=50914, seqs=[9000 + len(greeting), 9002 + len(greeting)])
    _dev, kinds, raw = _kinds(tmp_path, pkts)
    assert KIND in kinds
    assert SECRET not in raw


def test_socks5_split_retransmission_is_ignored(tmp_path):
    msg = _login()
    parts = _split(msg, [4])
    pkts = _flow([parts[0], parts[0], parts[1]], sport=50915,
                 seqs=[9000, 9000, 9004])
    _dev, kinds, raw = _kinds(tmp_path, pkts)
    assert KIND in kinds
    assert SECRET not in raw


def test_socks5_gap_empty_and_other_port_not_flagged(tmp_path):
    msg = _login()
    parts = _split(msg, [2, 6])
    _dev, kinds, _raw = _kinds(tmp_path, [parts_pkt for parts_pkt in
                                          (_flow(parts, sport=50916)[0], _flow(parts, sport=50916)[2])])
    assert KIND not in kinds
    empty = _socks5_auth(USER.encode(), b"")
    _dev, kinds, _raw = _kinds(tmp_path, _flow(_split(empty, [3]), sport=50917))
    assert KIND not in kinds
    _dev, kinds, _raw = _kinds(tmp_path, _flow(_split(msg, [3]), sport=50918, dport=1081))
    assert KIND not in kinds
    nouser = b"\x01\x00\x04pass"
    _dev, kinds, _raw = _kinds(tmp_path, _flow(_split(nouser, [1]), sport=50919))
    assert KIND not in kinds
