"""DNS over TCP: messages split across segments and several messages per segment.

A resolver retries over TCP when the UDP answer has the truncated bit set,
which happens with large DNSSEC answers or many records. Such an answer is
often larger than one TCP segment.
"""

from __future__ import annotations

from scapy.all import IP, TCP, Ether, Raw
from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.utils import wrpcap

from iotaudit import capture
from iotaudit.analyze import build_devices, to_dict
from iotaudit.capture import Collector, from_pcap

DEV = "192.168.0.50"
MAC = "02:00:00:00:00:50"
RESOLVER = "192.168.0.1"


def _framed(msg: bytes) -> bytes:
    return len(msg).to_bytes(2, "big") + msg


def _query(name: str) -> bytes:
    return _framed(bytes(DNS(rd=1, qd=DNSQR(qname=name))))


def _answer(name: str, addrs: list[str]) -> bytes:
    return _framed(bytes(DNS(qr=1, qd=DNSQR(qname=name),
                             an=[DNSRR(rrname=name, ttl=60, rdata=a) for a in addrs])))


def _seg(data: bytes, seq: int, outbound: bool = True, flags: str = "PA"):
    if outbound:
        return (Ether(src=MAC, dst="02:00:00:00:00:01") / IP(src=DEV, dst=RESOLVER)
                / TCP(sport=40000, dport=53, flags=flags, seq=seq) / Raw(data))
    return (Ether(dst=MAC, src="02:00:00:00:00:01") / IP(src=RESOLVER, dst=DEV)
            / TCP(sport=53, dport=40000, flags=flags, seq=seq) / Raw(data))


def _split(data: bytes, cuts: list[int], seq: int = 100, outbound: bool = True):
    bounds = [0, *cuts, len(data)]
    return [_seg(data[a:b], seq + a, outbound) for a, b in zip(bounds, bounds[1:], strict=False)]


def _collect(tmp_path, pkts):
    path = tmp_path / "c.pcap"
    wrpcap(str(path), pkts)
    return from_pcap(str(path), Collector([DEV]))


def test_query_split_inside_the_length_prefix(tmp_path):
    col = _collect(tmp_path, _split(_query("tcp.example.com"), [1]))
    assert col.queries[DEV] == {"tcp.example.com"}


def test_query_split_inside_the_name(tmp_path):
    col = _collect(tmp_path, _split(_query("tcp.example.com"), [9]))
    assert col.queries[DEV] == {"tcp.example.com"}


def test_large_answer_split_over_segments_labels_addresses(tmp_path):
    addrs = [f"47.1.2.{i}" for i in range(1, 90)]
    data = _answer("big.example.com", addrs)
    assert len(data) > 1448
    col = _collect(tmp_path, _split(data, [1448], outbound=False))
    assert all(col.dns.get(a) == {"big.example.com"} for a in addrs)


def test_second_query_in_one_segment_is_read(tmp_path):
    data = _query("one.example.com") + _query("two.example.com")
    col = _collect(tmp_path, [_seg(data, 1)])
    assert col.queries[DEV] == {"one.example.com", "two.example.com"}


def test_message_split_over_three_segments(tmp_path):
    data = _answer("three.example.com", ["47.1.3.3"])
    col = _collect(tmp_path, _split(data, [2, 15], outbound=False))
    assert col.dns["47.1.3.3"] == {"three.example.com"}


def test_resent_segment_is_not_counted_twice(tmp_path):
    data = _query("again.example.com") + _query("later.example.com")
    first, second = _split(data, [12])
    col = _collect(tmp_path, [first, first, second, second])
    assert col.queries[DEV] == {"again.example.com", "later.example.com"}


def test_gap_does_not_invent_names(tmp_path):
    data = _query("gap.example.com")
    parts = _split(data, [6, 12])
    col = _collect(tmp_path, [parts[0], parts[2]])
    assert not col.queries.get(DEV)


def test_query_in_one_segment_still_works_and_shows_in_report(tmp_path):
    col = _collect(tmp_path, [_seg(_query("whole.example.com"), 1)])
    dev = next(to_dict(d) for d in build_devices(col, None) if d.ip == DEV)
    assert dev["dns_queries"] == ["whole.example.com"]


def test_udp_dns_is_unchanged(tmp_path):
    from scapy.layers.inet import UDP

    pkt = Ether(src=MAC) / IP(src=DEV, dst=RESOLVER) / UDP(sport=40000, dport=53) / DNS(
        rd=1, qd=DNSQR(qname="udp.example.com"))
    col = _collect(tmp_path, [pkt])
    assert col.queries[DEV] == {"udp.example.com"}


def test_stream_table_is_bounded():
    col = Collector([DEV])
    for port in range(capture.DNS_TCP_PENDING_MAX + 20):
        pkt = (Ether() / IP(src=DEV, dst=RESOLVER) / TCP(sport=1024 + port, dport=53, seq=1)
               / Raw(_query("x.example.com")[:1]))
        col._dns_over_tcp(pkt, pkt[IP])
    assert len(col._dns_tcp) == capture.DNS_TCP_PENDING_MAX
