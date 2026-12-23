"""LDAP simple binds and Redis AUTH commands split across TCP segments."""

from __future__ import annotations

import json

from scapy.all import IP, TCP, Ether, IPv6, Raw, wrpcap
from test_ldap_auth import _ber_len, _ber_tlv, _ldap_bind

from iotaudit.analyze import build_devices, to_dict
from iotaudit.capture import Collector, from_pcap

LDAP_SECRET = "ldap-split-secret-6633"
REDIS_SECRET = "redis-split-secret-7744"


def _flow(parts: list[bytes], *, sport: int, dport: int, v6: bool = False, src=None, dst=None) -> list:
    pkts = []
    seq = 7000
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
    pcap = tmp_path / "split.pcap"
    wrpcap(str(pcap), pkts)
    col = from_pcap(str(pcap), Collector(focus))
    dev = next(d for d in build_devices(col) if d.ip == "192.0.2.10")
    kinds = set()
    for dd in list(dev.destinations.values()) + list(dev.lan_peers.values()):
        kinds |= dd.plaintext_auth | dd.plaintext_auth_in
    return dev, kinds, json.dumps(to_dict(dev))


def _ldap(dn: bytes = b"cn=scanner,dc=home,dc=arpa") -> bytes:
    return _ldap_bind(dn, LDAP_SECRET.encode())


def test_ldap_split_ipv4(tmp_path):
    msg = _ldap()
    for cuts in ([1], [3], [10], [len(msg) - 2], [2, 9, 15]):
        dev, kinds, raw = _kinds(tmp_path, _flow(_split(msg, cuts), sport=50700, dport=389))
        assert "LDAP simple bind" in kinds, cuts
        assert LDAP_SECRET not in raw and "cn=scanner" not in raw
    assert any("LDAP simple bind" in f["detail"] for f in dev.findings if f["severity"] == "high")


def test_ldap_split_long_form_length(tmp_path):
    # A long bind DN pushes the message length into BER long form.
    msg = _ldap(b"cn=" + b"p" * 200 + b",dc=home,dc=arpa")
    assert msg[1] & 0x80
    _dev, kinds, raw = _kinds(tmp_path, _flow(_split(msg, [2]), sport=50701, dport=389))
    assert "LDAP simple bind" in kinds
    assert LDAP_SECRET not in raw


def test_ldap_split_ipv6(tmp_path):
    msg = _ldap()
    pkts = _flow([msg], sport=50702, dport=389)
    pkts += _flow(_split(msg, [8]), sport=50703, dport=389, v6=True)
    _dev, kinds, raw = _kinds(tmp_path, pkts)
    assert "LDAP simple bind" in kinds
    assert LDAP_SECRET not in raw


def test_ldap_split_sent_to_device(tmp_path):
    msg = _ldap()
    pkts = _flow(_split(msg, [6]), sport=50704, dport=389, src="192.0.2.77", dst="192.0.2.10")
    _dev, kinds, raw = _kinds(tmp_path, pkts, focus={"192.0.2.10"})
    assert "LDAP simple bind" in kinds
    assert LDAP_SECRET not in raw


def test_ldap_split_anonymous_gap_and_other_port(tmp_path):
    anon = _ldap_bind(b"", b"")
    _dev, kinds, _raw = _kinds(tmp_path, _flow(_split(anon, [3]), sport=50705, dport=389))
    assert "LDAP simple bind" not in kinds
    msg = _ldap()
    parts = _flow(_split(msg, [4, 12]), sport=50706, dport=389)
    _dev, kinds, _raw = _kinds(tmp_path, [parts[0], parts[2]])
    assert "LDAP simple bind" not in kinds
    _dev, kinds, _raw = _kinds(tmp_path, _flow(_split(msg, [4]), sport=50707, dport=636))
    assert "LDAP simple bind" not in kinds


def _resp_auth(user: bytes | None = None) -> bytes:
    pw = REDIS_SECRET.encode()
    if user is None:
        return b"*2\r\n$4\r\nAUTH\r\n$" + str(len(pw)).encode() + b"\r\n" + pw + b"\r\n"
    return (b"*3\r\n$4\r\nauth\r\n$" + str(len(user)).encode() + b"\r\n" + user + b"\r\n$"
            + str(len(pw)).encode() + b"\r\n" + pw + b"\r\n")


def test_redis_resp_split_ipv4(tmp_path):
    cmd = _resp_auth()
    for cuts in ([1], [6], [12], [15], [3, 10]):
        dev, kinds, raw = _kinds(tmp_path, _flow(_split(cmd, cuts), sport=50800, dport=6379))
        assert "Redis AUTH" in kinds, cuts
        assert REDIS_SECRET not in raw
    assert any("Redis AUTH" in f["detail"] for f in dev.findings if f["severity"] == "high")


def test_redis_acl_user_split(tmp_path):
    cmd = _resp_auth(b"hubuser")
    _dev, kinds, raw = _kinds(tmp_path, _flow(_split(cmd, [20]), sport=50801, dport=6379))
    assert "Redis AUTH" in kinds
    assert REDIS_SECRET not in raw and "hubuser" not in raw


def test_redis_inline_split(tmp_path):
    cmd = b"AUTH " + REDIS_SECRET.encode() + b"\r\n"
    for cuts in ([2], [7]):
        _dev, kinds, raw = _kinds(tmp_path, _flow(_split(cmd, cuts), sport=50802, dport=6379))
        assert "Redis AUTH" in kinds, cuts
        assert REDIS_SECRET not in raw


def test_redis_split_ipv6_and_sent_to_device(tmp_path):
    cmd = _resp_auth()
    pkts = _flow([cmd], sport=50803, dport=6379)
    pkts += _flow(_split(cmd, [5]), sport=50804, dport=6379, v6=True)
    _dev, kinds, raw = _kinds(tmp_path, pkts)
    assert "Redis AUTH" in kinds
    inbound = _flow(_split(cmd, [9]), sport=50805, dport=6379, src="192.0.2.77", dst="192.0.2.10")
    _dev, kinds_in, raw_in = _kinds(tmp_path, inbound, focus={"192.0.2.10"})
    assert "Redis AUTH" in kinds_in
    assert REDIS_SECRET not in raw and REDIS_SECRET not in raw_in


def test_redis_other_commands_empty_password_and_gap(tmp_path):
    get = b"*2\r\n$3\r\nGET\r\n$3\r\nkey\r\n"
    _dev, kinds, _raw = _kinds(tmp_path, _flow(_split(get, [5]), sport=50806, dport=6379))
    assert "Redis AUTH" not in kinds
    empty = b"*2\r\n$4\r\nAUTH\r\n$0\r\n\r\n"
    _dev, kinds, _raw = _kinds(tmp_path, _flow(_split(empty, [6]), sport=50807, dport=6379))
    assert "Redis AUTH" not in kinds
    cmd = _resp_auth()
    parts = _flow(_split(cmd, [3, 9]), sport=50808, dport=6379)
    _dev, kinds, _raw = _kinds(tmp_path, [parts[0], parts[2]])
    assert "Redis AUTH" not in kinds
    _dev, kinds, _raw = _kinds(tmp_path, _flow(_split(cmd, [3]), sport=50809, dport=6380))
    assert "Redis AUTH" not in kinds


def test_ber_helpers_available():
    assert _ber_len(5) == b"\x05" and _ber_tlv(0x04, b"ab") == b"\x04\x02ab"
