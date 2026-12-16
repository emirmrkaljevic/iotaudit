"""A TLS ClientHello that does not fit in one TCP segment.

Clients with a post-quantum key share (X25519MLKEM768) send a hello of
well over 1500 bytes, so the server name can arrive in the second segment.
"""

from __future__ import annotations

import ipaddress

import pytest
from scapy.all import IP, TCP, Ether, Raw
from scapy.utils import wrpcap

from iotaudit import capture
from iotaudit.analyze import build_devices, to_dict
from iotaudit.capture import Collector, from_pcap, parse_client_hello

DEV = "192.0.2.10"
MAC = "02:00:00:00:00:10"
CLOUD = "203.0.113.20"
SNI = "api.device.example.com"


@pytest.fixture(autouse=True)
def _cloud_is_public(monkeypatch):
    # 203.0.113.0/24 is a documentation range that Python counts as private;
    # here it stands in for a cloud server.
    real = capture.is_private
    test_net = ipaddress.ip_network("203.0.113.0/24")
    monkeypatch.setattr(capture, "is_private", lambda ip: real(ip) and ipaddress.ip_address(ip) not in test_net)


def _ext(etype: int, body: bytes) -> bytes:
    return etype.to_bytes(2, "big") + len(body).to_bytes(2, "big") + body


def client_hello(sni: str, key_share_len: int = 1216 + 32) -> bytes:
    name = sni.encode()
    exts = b"".join([
        _ext(43, b"\x02\x03\x04"),  # supported_versions: TLS 1.3
        _ext(51, b"\x00\x00" + b"\x11\xec" + key_share_len.to_bytes(2, "big") + b"\x00" * key_share_len),
        _ext(13, b"\x00" * 400),  # stands in for the other extensions of a real hello
        _ext(0, (len(name) + 3).to_bytes(2, "big") + b"\x00" + len(name).to_bytes(2, "big") + name),
    ])
    body = (b"\x03\x03" + b"\x11" * 32 + b"\x20" + b"\x22" * 32 + b"\x00\x02\x13\x01" + b"\x01\x00"
            + len(exts).to_bytes(2, "big") + exts)
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + len(hs).to_bytes(2, "big") + hs


def _segments(data: bytes, mss: int = 1448, seq: int = 1000, sport: int = 40000):
    out = []
    for off in range(0, len(data), mss):
        chunk = data[off:off + mss]
        out.append(Ether(src=MAC, dst="02:00:00:00:00:01") / IP(src=DEV, dst=CLOUD)
                   / TCP(sport=sport, dport=443, flags="PA", seq=seq + off) / Raw(chunk))
    return out


def _collect(tmp_path, pkts):
    path = tmp_path / "c.pcap"
    wrpcap(str(path), pkts)
    return from_pcap(str(path), Collector([DEV]))


def _dest(tmp_path, pkts):
    col = _collect(tmp_path, pkts)
    dev = next(to_dict(d) for d in build_devices(col, None) if d.ip == DEV)
    return {d["ip"]: d for d in dev["destinations"]}[CLOUD]


def test_cut_off_hello_gives_no_shortened_name():
    hello = client_hello(SNI)
    assert parse_client_hello(hello) == ("TLS1.3", SNI)
    assert parse_client_hello(hello[:len(hello) - 5]) == ("TLS1.3", None)


def test_name_in_second_segment_is_read(tmp_path):
    hello = client_hello(SNI)
    pkts = _segments(hello)
    assert len(pkts) == 2 and SNI.encode() not in bytes(pkts[0][Raw])
    dest = _dest(tmp_path, pkts)
    assert dest["domains"] == [SNI]
    flow = next(iter(_collect(tmp_path, pkts).flows.values()))
    assert (flow.tls, flow.tls_version, flow.sni) == (True, "TLS1.3", SNI)


def test_resent_first_segment_does_not_break_the_join(tmp_path):
    first, second = _segments(client_hello(SNI))
    dest = _dest(tmp_path, [first, first, second])
    assert dest["domains"] == [SNI]


def test_missing_segment_drops_the_join(tmp_path):
    hello = client_hello(SNI, key_share_len=3000)
    pkts = _segments(hello)
    assert len(pkts) == 3
    dest = _dest(tmp_path, [pkts[0], pkts[2]])
    assert dest["domains"] == []


def test_two_connections_are_joined_separately_and_both_names_kept(tmp_path):
    a = _segments(client_hello("a.device.example.com"), sport=40001, seq=5)
    b = _segments(client_hello("b.device.example.com"), sport=40002, seq=90000)
    dest = _dest(tmp_path, [a[0], b[0], b[1], a[1]])
    assert sorted(dest["domains"]) == ["a.device.example.com", "b.device.example.com"]


def test_pending_table_is_bounded():
    col = Collector([DEV])
    first = client_hello(SNI)[:1000]
    for port in range(capture.TLS_PENDING_MAX + 50):
        col._join_client_hello(DEV, 1024 + port, CLOUD, 443, 1, first)
    assert len(col._tls_pending) == capture.TLS_PENDING_MAX
