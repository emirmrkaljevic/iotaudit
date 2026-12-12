"""Resolvers that IoT firmware often hardcodes are recognised as public DNS."""

from __future__ import annotations

import time

import pytest
from scapy.all import DNS, DNSQR, IP, UDP, Ether
from scapy.utils import wrpcap

from iotaudit.analyze import build_devices, to_dict
from iotaudit.capture import Collector, from_pcap
from iotaudit.enrich import is_public_dns, public_dns_org

DEV = "192.168.0.50"


@pytest.mark.parametrize(
    ("ip", "org"),
    [
        ("114.114.114.114", "114DNS"),
        ("223.5.5.5", "AliDNS"),
        ("2400:3200:0:0:0:0:0:1", "AliDNS"),
        ("119.29.29.29", "DNSPod (Tencent)"),
        ("180.76.76.76", "Baidu DNS"),
        ("4.2.2.2", "Level 3 (Lumen) DNS"),
        ("77.88.8.8", "Yandex DNS"),
    ],
)
def test_known_resolver_and_operator(ip, org):
    assert is_public_dns(ip)
    assert public_dns_org(ip) == org


def test_neighbouring_addresses_are_not_resolvers():
    assert not is_public_dns("114.114.114.113")
    assert not is_public_dns("4.2.2.7")
    assert public_dns_org("223.5.5.4") is None


def _analyze(tmp_path, resolver):
    path = tmp_path / "c.pcap"
    t = time.time()
    pkts = []
    for i in range(3):
        p = Ether(bytes(Ether() / IP(src=DEV, dst=resolver)
                        / UDP(sport=40000 + i, dport=53)
                        / DNS(rd=1, qd=DNSQR(qname="api.vendor.example"))))
        p.time = t + i
        pkts.append(p)
    wrpcap(str(path), pkts)
    col = from_pcap(str(path), Collector([DEV]))
    return [to_dict(d) for d in build_devices(col, None) if d.ip == DEV]


def test_hardcoded_alidns_is_reported_with_its_operator(tmp_path):
    devices = _analyze(tmp_path, "223.5.5.5")
    assert devices
    finding = next(f for f in devices[0]["findings"]
                   if f["title"] == "Hardcoded public DNS (bypasses router)")
    assert "223.5.5.5 (AliDNS)" in finding["detail"]
