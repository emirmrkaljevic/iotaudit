"""AMQP Start-Ok frames split across TCP segments or sent right after the protocol header."""

from __future__ import annotations

import json

from scapy.all import IP, TCP, Ether, IPv6, Raw, wrpcap
from test_amqp_auth import _start_ok

from iotaudit.analyze import build_devices, to_dict
from iotaudit.capture import Collector, from_pcap, parse_amqp_auth

SECRET = "amqp-split-secret-5522"
HEADER = b"AMQP\x00\x00\x09\x01"


def _plain() -> bytes:
    return _start_ok(b"PLAIN", b"\x00sensorhub\x00" + SECRET.encode())


def _flow(parts: list[bytes], *, sport: int, v6: bool = False, src=None, dst=None, dport=5672,
          seqs: list[int] | None = None) -> list:
    pkts = []
    seq = 5000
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


def _kinds(tmp_path, pkts, focus=None):
    pcap = tmp_path / "amqp.pcap"
    wrpcap(str(pcap), pkts)
    col = from_pcap(str(pcap), Collector(focus))
    dev = next(d for d in build_devices(col) if d.ip == "192.0.2.10")
    kinds = set()
    for dd in list(dev.destinations.values()) + list(dev.lan_peers.values()):
        kinds |= dd.plaintext_auth | dd.plaintext_auth_in
    return dev, kinds, json.dumps(to_dict(dev))


def test_parse_start_ok_after_protocol_header():
    assert parse_amqp_auth(HEADER + _plain(), 5672) == "AMQP PLAIN"
    assert parse_amqp_auth(HEADER, 5672) is None
    assert parse_amqp_auth(b"AMQP\x00\x01\x00\x00" + _plain(), 5672) is None


def test_header_and_start_ok_in_one_segment(tmp_path):
    dev, kinds, raw = _kinds(tmp_path, _flow([HEADER + _plain()], sport=50600))
    assert "AMQP PLAIN" in kinds
    assert SECRET not in raw and "sensorhub" not in raw
    assert any("AMQP PLAIN" in f["detail"] for f in dev.findings if f["severity"] == "high")


def test_start_ok_split_ipv4(tmp_path):
    frame = _plain()
    for cuts in ([2], [9], [16]):
        _dev, kinds, raw = _kinds(tmp_path, _flow([frame[:cuts[0]], frame[cuts[0]:]], sport=50601))
        assert "AMQP PLAIN" in kinds, cuts
        assert SECRET not in raw
    _dev, kinds, _raw = _kinds(tmp_path, _flow([frame[:3], frame[3:12], frame[12:]], sport=50602))
    assert "AMQP PLAIN" in kinds


def test_header_then_partial_start_ok(tmp_path):
    frame = _plain()
    _dev, kinds, raw = _kinds(tmp_path, _flow([HEADER + frame[:5], frame[5:]], sport=50603))
    assert "AMQP PLAIN" in kinds
    assert SECRET not in raw
    # Header alone in its own segment, then the Start-Ok frame later.
    _dev, kinds, _raw = _kinds(tmp_path, _flow([HEADER, frame], sport=50604))
    assert "AMQP PLAIN" in kinds


def test_amqplain_split(tmp_path):
    frame = _start_ok(b"AMQPLAIN", b"\x05LOGINS\x00\x00\x00\x04user\x08PASSWORDS\x00\x00\x00\x06" + SECRET.encode())
    _dev, kinds, raw = _kinds(tmp_path, _flow([frame[:10], frame[10:]], sport=50605))
    assert "AMQP AMQPLAIN" in kinds
    assert SECRET not in raw


def test_start_ok_split_ipv6(tmp_path):
    frame = _plain()
    pkts = _flow([frame], sport=50606)
    pkts += _flow([HEADER + frame[:6], frame[6:]], sport=50607, v6=True)
    _dev, kinds, raw = _kinds(tmp_path, pkts)
    assert "AMQP PLAIN" in kinds
    assert SECRET not in raw


def test_start_ok_split_sent_to_device_broker(tmp_path):
    frame = _plain()
    pkts = _flow([frame[:8], frame[8:]], sport=50608, src="192.0.2.77", dst="192.0.2.10")
    _dev, kinds, raw = _kinds(tmp_path, pkts, focus={"192.0.2.10"})
    assert "AMQP PLAIN" in kinds
    assert SECRET not in raw


def test_retransmission_gap_and_other_port(tmp_path):
    frame = _plain()
    first, second = _flow([frame[:9], frame[9:]], sport=50609)
    _dev, kinds, _raw = _kinds(tmp_path, [first, first.copy(), second])
    assert "AMQP PLAIN" in kinds
    parts = _flow([frame[:4], frame[4:9], frame[9:]], sport=50610)
    _dev, kinds, _raw = _kinds(tmp_path, [parts[0], parts[2]])
    assert "AMQP PLAIN" not in kinds
    _dev, kinds, _raw = _kinds(tmp_path, _flow([frame[:9], frame[9:]], sport=50611, dport=5673))
    assert not any(k.startswith("AMQP") for k in kinds)
