"""Fragmented IPv4 and IPv6 datagrams are joined before they are read."""

from __future__ import annotations

import ipaddress

import pytest
from scapy.all import IP, TCP, UDP, Ether, IPv6, Raw
from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import fragment
from scapy.layers.inet6 import fragment6
from scapy.layers.tls.all import TLS, ServerName, TLS_Ext_ServerName, TLSClientHello
from scapy.utils import wrpcap

from iotaudit import capture
from iotaudit.analyze import build_devices, to_dict
from iotaudit.capture import Collector, from_pcap
from iotaudit.defrag import Defragmenter, _join, _place

DEV = "192.0.2.10"
MAC = "02:00:00:00:00:10"
CLOUD = "203.0.113.50"
RESOLVER = "192.0.2.1"
DEV6 = "2001:db8::10"
CLOUD6 = "2001:db8:1::50"


@pytest.fixture(autouse=True)
def _cloud_is_public(monkeypatch):
    real = capture.is_private
    test_net = ipaddress.ip_network("203.0.113.0/24")
    monkeypatch.setattr(capture, "is_private", lambda ip: real(ip) and ipaddress.ip_address(ip) not in test_net)


def _hello(name: str = "cloud.example.com") -> bytes:
    hello = TLSClientHello(ext=[TLS_Ext_ServerName(servernames=[ServerName(servername=name.encode())])])
    return bytes(TLS(msg=[hello]))


def _tcp4(payload: bytes, dport: int = 443):
    return (Ether(src=MAC, dst="02:00:00:00:00:01") / IP(src=DEV, dst=CLOUD, id=77)
            / TCP(sport=40000, dport=dport, flags="PA", seq=1000) / Raw(payload))


def _read(tmp_path, packets) -> Collector:
    path = tmp_path / "c.pcap"
    wrpcap(str(path), [Ether(bytes(p)) for p in packets])
    return from_pcap(str(path), Collector([DEV]))


def _dest(col, ip=CLOUD) -> dict:
    dev = next(to_dict(d) for d in build_devices(col, None) if d.ip == DEV)
    return {d["ip"]: d for d in dev["destinations"]}[ip]


def _frags(pkt, size):
    return [Ether(bytes(f)) for f in fragment(pkt, fragsize=size)]


def test_unfragmented_packet_is_unchanged():
    pkt = Ether(bytes(_tcp4(_hello())))
    assert Defragmenter().feed(pkt) is pkt


class TestIPv4:
    def test_split_client_hello_keeps_its_server_name(self, tmp_path):
        whole = _tcp4(_hello())
        frags = _frags(whole, 40)
        assert len(frags) > 2
        dest = _dest(_read(tmp_path, frags))
        assert dest["domains"] == ["cloud.example.com"]
        assert dest["bytes_out"] == _dest(_read(tmp_path, [whole]))["bytes_out"]

    def test_fragments_arriving_out_of_order(self, tmp_path):
        frags = _frags(_tcp4(_hello()), 40)
        dest = _dest(_read(tmp_path, frags[::-1]))
        assert dest["domains"] == ["cloud.example.com"]

    def test_repeated_fragment_is_counted_once(self, tmp_path):
        whole = _tcp4(_hello())
        frags = _frags(whole, 40)
        dest = _dest(_read(tmp_path, [frags[1], *frags, frags[0]]))
        assert dest["domains"] == ["cloud.example.com"]
        assert dest["bytes_out"] == _dest(_read(tmp_path, [whole]))["bytes_out"]
        assert dest["packets"] == 1

    def test_missing_fragment_leaves_the_datagram_out(self, tmp_path):
        frags = _frags(_tcp4(_hello()), 40)
        col = _read(tmp_path, frags[:-1])
        assert not [f for f in col.flows.values() if f.sni]

    def test_split_http_request_keeps_its_host(self, tmp_path):
        req = b"GET /status HTTP/1.1\r\nHost: plain.example.com\r\nAccept: */*\r\n\r\n"
        dest = _dest(_read(tmp_path, _frags(_tcp4(req, dport=80), 32)))
        assert dest["domains"] == ["plain.example.com"]

    def test_fragmented_dns_answer_split_before_the_address(self, tmp_path):
        records = [DNSRR(rrname="cloud.example.com", type="TXT", rdata=b"x" * 80) for _ in range(6)]
        records.append(DNSRR(rrname="cloud.example.com", ttl=60, rdata="203.0.113.60"))
        answer = DNS(qr=1, qd=DNSQR(qname="cloud.example.com"), an=records)
        pkt = (Ether(dst=MAC, src="02:00:00:00:00:01") / IP(src=RESOLVER, dst=DEV, id=9)
               / UDP(sport=53, dport=40000) / answer)
        frags = _frags(pkt, 200)
        assert len(frags) > 1
        col = _read(tmp_path, frags)
        assert "cloud.example.com" in col.dns.get("203.0.113.60", set())

    def test_overlapping_fragment_does_not_overwrite_earlier_bytes(self, tmp_path):
        whole = _tcp4(_hello())
        frags = _frags(whole, 48)
        # A later fragment that starts inside the first one and carries other bytes.
        first_len = len(bytes(frags[0][IP].payload))
        overlap_off = (first_len - 8) // 8
        forged = (Ether(src=MAC, dst="02:00:00:00:00:01") / IP(src=DEV, dst=CLOUD, id=77, frag=overlap_off, flags="MF")
                  / Raw(b"\x00" * 16))
        dest = _dest(_read(tmp_path, [*frags, forged]))
        assert dest["domains"] == ["cloud.example.com"]


def test_ipv6_fragments_are_joined_into_one_flow():
    p6 = IPv6(src=DEV6, dst=CLOUD6) / TCP(sport=40000, dport=443, flags="PA") / Raw(_hello())
    frags = [Ether(src=MAC, dst="02:00:00:00:00:01") / f for f in fragment6(p6, fragSize=64)]
    assert len(frags) > 1
    col = Collector()
    for f in frags[::-1]:
        col.add(Ether(bytes(f)))
    flows = list(col.ipv6_flows.values())
    assert len(flows) == 1
    assert flows[0].dport == 443 and flows[0].packets == 1
    assert b"cloud.example.com" in flows[0].payload_samples[0]
    whole = Collector()
    whole.add(Ether(src=MAC, dst="02:00:00:00:00:01") / p6)
    assert flows[0].bytes == next(iter(whole.ipv6_flows.values())).bytes


def test_place_and_join_helpers():
    pieces: list[tuple[int, bytes]] = []
    _place(pieces, 4, b"efgh")
    assert _join(pieces, 8) is None
    _place(pieces, 0, b"abcd")
    assert _join(pieces, 8) == b"abcdefgh"
    _place(pieces, 2, b"ZZZZ")
    assert _join(pieces, 8) == b"abcdefgh"
