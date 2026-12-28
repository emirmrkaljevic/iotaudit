"""Finding text names ports in plain words and uses singular nouns for a count of one."""

from __future__ import annotations

from iotaudit.grading import _ports_phrase
from iotaudit.pcapcheck import _bytes


def test_ports_phrase():
    assert _ports_phrase([80]) == "port 80"
    assert _ports_phrase({443, 80}) == "ports 80 and 443"
    assert _ports_phrase([8080, 80, 443]) == "ports 80, 443 and 8080"
    assert _ports_phrase([]) == "no ports"


def test_bytes_phrase():
    assert _bytes(1) == "1 byte"
    assert _bytes(30) == "30 bytes"


def test_credential_finding_says_port(tmp_path):
    from scapy.all import IP, TCP, Ether
    from scapy.packet import Raw
    from scapy.utils import wrpcap

    from iotaudit.analyze import build_devices, to_dict
    from iotaudit.capture import Collector, from_pcap

    dev = "192.168.0.50"
    path = tmp_path / "c.pcap"
    wrpcap(str(path), [Ether() / IP(src=dev, dst="198.51.100.5") / TCP(sport=40000, dport=80, flags="PA")
                       / Raw(b"GET /login?user=bob&password=secret HTTP/1.1\r\nHost: example.com\r\n\r\n")])
    devices = [to_dict(d) for d in build_devices(from_pcap(str(path), Collector([dev])), None)]
    details = [f["detail"] for d in devices for f in d["findings"]]
    creds = [t for t in details if "without encryption" in t]
    assert creds and "(port 80)" in creds[0]
    assert not any("(ports [" in t for t in details)
    assert not any("(s)" in t for t in details)


def test_report_template_singular_counts():
    from iotaudit.report import render_html

    device = {
        "ip": "192.168.0.50", "grade": "B", "score": 80, "findings": [],
        "destination_countries": [{"country": "US", "destinations": 1, "bytes_out": 10, "bytes_in": 5}],
        "destinations": [{"ip": "198.51.100.5", "domains": [], "ports": [443]}],
        "destinations_without_country": 1,
        "ipv6": {"any_ipv6_seen": True, "flows": 1, "bytes": 10, "link_local_bytes": 0, "ndp": {}, "neighbors": 0},
    }
    html = render_html([device])
    assert "1 destination," in html
    assert "1 internet destination had" in html
    assert "1 flow," in html
    assert "destination(s)" not in html and "flow(s)" not in html
    device["destination_countries"][0]["destinations"] = 2
    device["ipv6"]["flows"] = 3
    html = render_html([device])
    assert "2 destinations," in html and "3 flows," in html
