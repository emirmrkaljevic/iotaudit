"""A plaintext HTTP request whose headers span two TCP segments.

Small IoT stacks and captures with a short snap length can cut a request
before or inside the Host line. The host must come from the whole header
block, and a cut-off Host value must not be stored in shortened form.
"""

from __future__ import annotations

from scapy.all import IP, TCP, Ether, Raw
from scapy.utils import wrpcap

from iotaudit import capture
from iotaudit.analyze import build_devices, to_dict
from iotaudit.capture import Collector, from_pcap, parse_http_host

DEV = "192.168.0.50"
MAC = "02:00:00:00:00:50"
CLOUD = "47.1.2.3"
HOST = "api.feeder.example.com"

REQUEST = (b"GET /v1/status HTTP/1.1\r\nUser-Agent: feeder-fw/2.1 (build 0042)\r\nAccept: */*\r\n"
           b"Host: " + HOST.encode() + b"\r\nConnection: keep-alive\r\n\r\n")


def _segments(data: bytes, cuts: list[int], seq: int = 5000, sport: int = 41000):
    bounds = [0, *cuts, len(data)]
    return [Ether(src=MAC, dst="02:00:00:00:00:01") / IP(src=DEV, dst=CLOUD)
            / TCP(sport=sport, dport=80, flags="PA", seq=seq + a) / Raw(data[a:b])
            for a, b in zip(bounds, bounds[1:], strict=False)]


def _collect(tmp_path, pkts):
    path = tmp_path / "c.pcap"
    wrpcap(str(path), pkts)
    return from_pcap(str(path), Collector([DEV]))


def _domains(tmp_path, pkts):
    col = _collect(tmp_path, pkts)
    dev = next(to_dict(d) for d in build_devices(col, None) if d.ip == DEV)
    return {d["ip"]: d for d in dev["destinations"]}[CLOUD]["domains"]


def test_cut_off_host_value_is_not_stored_shortened():
    cut = REQUEST.index(b"Host: ") + len(b"Host: api.feed")
    assert parse_http_host(REQUEST) == HOST
    assert parse_http_host(REQUEST[:cut]) == ""


def test_host_in_second_segment_is_read(tmp_path):
    pkts = _segments(REQUEST, [40])
    assert b"Host" not in bytes(pkts[0][Raw])
    assert _domains(tmp_path, pkts) == [HOST]
    flow = next(iter(_collect(tmp_path, pkts).flows.values()))
    assert flow.plaintext_http and flow.http_host == HOST


def test_host_split_inside_the_name_is_read_in_full(tmp_path):
    cut = REQUEST.index(HOST.encode()) + 8
    pkts = _segments(REQUEST, [cut])
    assert _domains(tmp_path, pkts) == [HOST]


def test_request_split_over_three_segments(tmp_path):
    pkts = _segments(REQUEST, [30, REQUEST.index(HOST.encode()) + 5])
    assert len(pkts) == 3
    assert _domains(tmp_path, pkts) == [HOST]


def test_resent_first_segment_does_not_break_the_join(tmp_path):
    first, second = _segments(REQUEST, [40])
    assert _domains(tmp_path, [first, first, second]) == [HOST]


def test_missing_segment_leaves_no_shortened_name(tmp_path):
    cut = REQUEST.index(HOST.encode()) + 8
    first, _, third = _segments(REQUEST, [40, cut])
    assert _domains(tmp_path, [first, third]) == []


def test_bare_lf_request_split_before_the_host(tmp_path):
    request = REQUEST.replace(b"\r\n", b"\n")
    assert _domains(tmp_path, _segments(request, [40])) == [HOST]


def test_complete_request_in_one_segment_still_works(tmp_path):
    assert _domains(tmp_path, _segments(REQUEST, [])) == [HOST]
    assert not _collect(tmp_path, _segments(REQUEST, []))._http_pending


def test_pending_table_is_bounded():
    col = Collector([DEV])
    for port in range(capture.HTTP_PENDING_MAX + 20):
        col._join_http_request(DEV, 1024 + port, CLOUD, 80, 1, REQUEST[:30])
    assert len(col._http_pending) == capture.HTTP_PENDING_MAX
