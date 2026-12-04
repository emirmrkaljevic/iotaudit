"""Well-known public resolvers get an operator name even when the ASN table has no entry."""

from __future__ import annotations

from scapy.all import DNS, DNSQR, IP, UDP, Ether
from scapy.utils import wrpcap

from iotaudit.analyze import build_devices, to_dict
from iotaudit.capture import Collector, from_pcap
from iotaudit.enrich import PUBLIC_DNS, canon_ip, public_dns_org

DEV = "192.168.0.50"


def test_public_dns_org_names():
    assert public_dns_org("9.9.9.9") == "Quad9"
    assert public_dns_org("2620:00fe:0000:0000:0000:0000:0000:00fe") == "Quad9"
    assert public_dns_org("208.67.222.222") == "Cisco OpenDNS"
    assert public_dns_org("94.140.14.14") == "AdGuard DNS"
    assert public_dns_org("8.8.4.4") == "Google Public DNS"
    assert public_dns_org("1.1.1.1") == "Cloudflare"
    assert public_dns_org("192.168.0.1") is None
    assert public_dns_org(None) is None


def test_every_listed_public_resolver_has_an_operator():
    missing = [ip for ip in PUBLIC_DNS if public_dns_org(ip) is None]
    assert missing == []
    assert {canon_ip(ip) for ip in PUBLIC_DNS}  # sanity


def test_report_shows_resolver_operator_for_quad9(tmp_path):
    q = Ether() / IP(src=DEV, dst="9.9.9.9") / UDP(sport=40000, dport=53) / DNS(
        rd=1, qd=DNSQR(qname="time.example.org"))
    path = tmp_path / "c.pcap"
    wrpcap(str(path), [q] * 3)
    col = from_pcap(str(path), Collector([DEV]))
    dev = next(to_dict(d) for d in build_devices(col, None) if d.ip == DEV)
    dest = next(x for x in dev["destinations"] if x["ip"] == "9.9.9.9")
    assert dest["org"] == "Quad9"
