"""A DNS question cut short must not stop the audit."""

from __future__ import annotations

from scapy.all import DNS, DNSQR, IP, UDP, Ether
from scapy.packet import Raw
from scapy.utils import wrpcap

from iotaudit.analyze import build_devices, to_dict
from iotaudit.capture import Collector, from_pcap

DEV = "192.0.2.10"
ROUTER = "192.0.2.1"
MAC = "02:00:00:00:00:10"


def _udp53(payload: bytes):
    return (Ether(src=MAC, dst="02:00:00:00:00:01") / IP(src=DEV, dst=ROUTER)
            / UDP(sport=40000, dport=53) / Raw(payload))


def test_truncated_question_is_skipped(tmp_path):
    good = bytes(DNS(rd=1, qd=DNSQR(qname="api.vendor.example")))
    # Header says one question, but the name is cut off after two bytes.
    cut = bytes.fromhex("000001000001000000000000") + b"\x01a\x07\x84"
    path = tmp_path / "c.pcap"
    wrpcap(str(path), [_udp53(cut), _udp53(good), _udp53(good[:14])])
    col = from_pcap(str(path), Collector([DEV]))
    assert col.queries[DEV] == {"api.vendor.example"}
    dev = next(to_dict(d) for d in build_devices(col, None) if d.ip == DEV)
    assert dev["dns_queries"] == ["api.vendor.example"]


def test_trailing_dot_and_case_are_normalised():
    col = Collector([DEV])
    col.add(Ether(bytes(_udp53(bytes(DNS(rd=1, qd=DNSQR(qname="API.Vendor.Example.")))))))
    assert col.queries[DEV] == {"api.vendor.example"}
