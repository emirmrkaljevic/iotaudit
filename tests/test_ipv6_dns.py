"""DNS sent to a resolver over IPv6.

On a dual-stack home network a device can send its lookups to the router's
IPv6 address. Those queries and answers name destinations just like IPv4 DNS.
"""

from __future__ import annotations

from scapy.all import IP, TCP, UDP, Ether, IPv6, Raw
from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.utils import wrpcap

from iotaudit.analyze import build_devices, to_dict
from iotaudit.capture import Collector, from_pcap

DEV = "192.168.0.50"
MAC = "02:00:00:00:00:50"
OTHER_MAC = "02:00:00:00:00:60"
ROUTER = "192.168.0.1"
CLOUD = "47.1.2.3"
DEV6 = "2001:db8::50"
ROUTER6 = "2001:db8::1"


def _q6(name: str, mac: str = MAC, src6: str = DEV6):
    return (Ether(src=mac, dst="02:00:00:00:00:01") / IPv6(src=src6, dst=ROUTER6)
            / UDP(sport=40000, dport=53) / DNS(rd=1, qd=DNSQR(qname=name)))


def _r6(name: str, addr: str):
    return (Ether(dst=MAC, src="02:00:00:00:00:01") / IPv6(src=ROUTER6, dst=DEV6)
            / UDP(sport=53, dport=40000)
            / DNS(qr=1, qd=DNSQR(qname=name), an=DNSRR(rrname=name, ttl=60, rdata=addr)))


def _v4_flow(mac: str = MAC, src: str = DEV, dst: str = CLOUD):
    return (Ether(src=mac, dst="02:00:00:00:00:01") / IP(src=src, dst=dst)
            / TCP(sport=41000, dport=443, flags="S"))


def _devices(tmp_path, pkts):
    path = tmp_path / "c.pcap"
    wrpcap(str(path), pkts)
    col = from_pcap(str(path), Collector())
    return col, {d.ip: to_dict(d) for d in build_devices(col, None)}


def test_ipv6_dns_answer_labels_ipv4_destination(tmp_path):
    _, devs = _devices(tmp_path, [_v4_flow(), _q6("cloud.example.com"), _r6("cloud.example.com", CLOUD)])
    dest = {d["ip"]: d for d in devs[DEV]["destinations"]}[CLOUD]
    assert "cloud.example.com" in dest["domains"]


def test_ipv6_dns_query_is_listed_for_the_device(tmp_path):
    _, devs = _devices(tmp_path, [_v4_flow(), _q6("asked.example.com")])
    assert "asked.example.com" in devs[DEV]["dns_queries"]


def test_ipv6_dns_query_is_not_given_to_another_device(tmp_path):
    other = _v4_flow(OTHER_MAC, "192.168.0.60", "47.1.2.4")
    _, devs = _devices(tmp_path, [_v4_flow(), other, _q6("mine.example.com")])
    assert "mine.example.com" in devs[DEV]["dns_queries"]
    assert "mine.example.com" not in devs["192.168.0.60"]["dns_queries"]


def test_ipv6_dns_over_tcp_split_is_read(tmp_path):
    raw = bytes(DNS(rd=1, qd=DNSQR(qname="tcp6.example.com")))
    full = len(raw).to_bytes(2, "big") + raw
    base = Ether(src=MAC, dst="02:00:00:00:00:01") / IPv6(src=DEV6, dst=ROUTER6)
    a = base / TCP(sport=40002, dport=53, flags="PA", seq=1) / Raw(full[:7])
    b = base / TCP(sport=40002, dport=53, flags="PA", seq=8) / Raw(full[7:])
    _, devs = _devices(tmp_path, [_v4_flow(), a, b])
    assert "tcp6.example.com" in devs[DEV]["dns_queries"]


def test_ipv6_mdns_is_not_treated_as_a_resolver_query(tmp_path):
    mdns = (Ether(src=MAC, dst="33:33:00:00:00:fb") / IPv6(src=DEV6, dst="ff02::fb")
            / UDP(sport=5353, dport=5353) / DNS(rd=0, qd=DNSQR(qname="feeder.local")))
    col, devs = _devices(tmp_path, [_v4_flow(), mdns])
    assert "feeder.local" not in devs[DEV]["dns_queries"]


def test_ipv4_dns_still_listed(tmp_path):
    q4 = (Ether(src=MAC) / IP(src=DEV, dst=ROUTER) / UDP(sport=40000, dport=53)
          / DNS(rd=1, qd=DNSQR(qname="four.example.com")))
    _, devs = _devices(tmp_path, [_v4_flow(), q4])
    assert devs[DEV]["dns_queries"] == ["four.example.com"]
