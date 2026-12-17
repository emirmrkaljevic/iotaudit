"""DNS-over-HTTPS is only reported when HTTPS (port 443) was actually seen."""

from __future__ import annotations

from scapy.all import DNS, DNSQR, DNSRR, IP, TCP, UDP, Ether
from scapy.packet import Raw
from scapy.utils import wrpcap

from iotaudit.analyze import build_devices, to_dict
from iotaudit.capture import Collector, from_pcap
from iotaudit.enrich import is_doh_hostname

DEV = "192.0.2.50"
ROUTER = "192.0.2.1"
MAC = "02:00:00:00:00:50"


def _answer(name: str, ip: str):
    return (Ether(src="02:00:00:00:00:01", dst=MAC) / IP(src=ROUTER, dst=DEV) / UDP(sport=53, dport=40000)
            / DNS(qr=1, qd=DNSQR(qname=name), an=DNSRR(rrname=name, type="A", rdata=ip)))


def _tcp(dst: str, port: int):
    return (Ether(src=MAC, dst="02:00:00:00:00:01") / IP(src=DEV, dst=dst) / TCP(sport=40001, dport=port)
            / Raw(b"\x16\x03\x01" + b"a" * 40))


def _device(tmp_path, packets):
    pcap = tmp_path / "c.pcap"
    wrpcap(str(pcap), [Ether(bytes(p)) for p in packets])
    col = from_pcap(str(pcap), Collector([DEV]))
    return next(to_dict(d) for d in build_devices(col, None) if d.ip == DEV)


def _titles(dev):
    return [f["title"] for f in dev["findings"]]


def test_private_dns_over_tls_is_not_also_called_doh(tmp_path):
    # Android Private DNS looks up dns.google, then talks DNS-over-TLS on 853.
    dev = _device(tmp_path, [_answer("dns.google", "8.8.8.8"), _tcp("8.8.8.8", 853)])
    rows = {r["ip"]: r for r in dev["dns_bypass"]}
    assert rows["8.8.8.8"]["methods"] == ["DNS-over-TLS"]
    assert "DNS-over-TLS (bypasses router)" in _titles(dev)
    assert "DNS-over-HTTPS (bypasses router)" not in _titles(dev)
    dest = {d["ip"]: d for d in dev["destinations"]}["8.8.8.8"]
    assert "DNS-over-HTTPS" not in dest["protocols"]
    assert "DNS-over-HTTPS" not in dev["summary"]


def test_doh_name_over_https_is_still_certain(tmp_path):
    dev = _device(tmp_path, [_answer("dns.google", "8.8.4.4"), _tcp("8.8.4.4", 443)])
    rows = {r["ip"]: r for r in dev["dns_bypass"]}
    assert rows["8.8.4.4"]["methods"] == ["DNS-over-HTTPS"]
    found = [f for f in dev["findings"] if f["title"] == "DNS-over-HTTPS (bypasses router)"]
    assert found and found[0]["confidence"] == "certain"


def test_more_known_doh_names():
    for name in ("doh.familyshield.opendns.com", "doh.umbrella.com", "private.canadianshield.cira.ca",
                 "wikimedia-dns.org", "doh.xfinity.com", "doh.dns.apple.com", "dns.twnic.tw",
                 "doh.360.cn", "common.dot.dns.yandex.net"):
        assert is_doh_hostname(name), name
    assert not is_doh_hostname("cira.ca")
    assert not is_doh_hostname("apple.com")
