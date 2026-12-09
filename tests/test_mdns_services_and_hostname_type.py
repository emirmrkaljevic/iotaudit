"""mDNS over IPv6 and advertised mDNS services feed the hostname and device type guess."""

from scapy.all import IP, TCP, UDP, Ether
from scapy.layers.dns import DNS, DNSRR, DNSRRSRV
from scapy.layers.inet6 import IPv6
from scapy.utils import wrpcap

from iotaudit.analyze import build_devices, to_dict
from iotaudit.capture import Collector, _mdns_service_type, from_pcap
from iotaudit.devicetype import type_from_report
from iotaudit.redact import redact_audit

DEV = "192.168.0.50"
MAC = "02:00:00:00:00:50"
OTHER = "192.168.0.77"
OTHER_MAC = "02:00:00:00:00:77"


def _traffic(mac=MAC, ip=DEV):
    return Ether(src=mac) / IP(src=ip, dst="203.0.113.10") / TCP(dport=443, flags="PA") / b"\x00\x01"


def _mdns_v4(rr, mac=MAC, ip=DEV):
    return Ether(src=mac) / IP(src=ip, dst="224.0.0.251") / UDP(sport=5353, dport=5353) / DNS(
        qr=1, aa=1, an=rr)


def _mdns_v6(rr, mac=MAC):
    return Ether(src=mac) / IPv6(src="fe80::1", dst="ff02::fb") / UDP(sport=5353, dport=5353) / DNS(
        qr=1, aa=1, an=rr)


def _device(tmp_path, packets, focus=(DEV,)):
    path = tmp_path / "c.pcap"
    wrpcap(str(path), [Ether(bytes(p)) for p in packets])
    col = from_pcap(str(path), Collector(list(focus)))
    devs = {d.ip: to_dict(d) for d in build_devices(col, None)}
    return devs, col


def test_service_type_parsing():
    assert _mdns_service_type("_googlecast._tcp.local") == "_googlecast._tcp"
    assert _mdns_service_type("Living Room._hap._tcp.local.") == "_hap._tcp"
    assert _mdns_service_type("_services._dns-sd._udp.local") is None
    assert _mdns_service_type("example.com") is None


def test_hostname_from_ipv6_mdns_is_found(tmp_path):
    aaaa = DNSRR(rrname="roborock-vacuum.local", type="AAAA", rdata="fe80::1")
    for packets in ([_mdns_v6(aaaa), _traffic()], [_traffic(), _mdns_v6(aaaa)]):
        devs, _ = _device(tmp_path, packets)
        assert devs[DEV]["hostname"] == "roborock-vacuum.local"


def test_capture_hostname_feeds_the_device_type_guess(tmp_path):
    a = DNSRR(rrname="roborock-vacuum.local", type="A", rdata=DEV)
    devs, _ = _device(tmp_path, [_mdns_v4(a), _traffic()])
    dt = devs[DEV]["device_type"]
    assert dt["type"] == "robot-vacuum"
    assert "hostname ~roborock -> robot-vacuum" in dt["evidence"]


def test_dhcp_hostname_feeds_the_device_type_guess():
    assert type_from_report({"hostname": "chromecast-1234"})["type"] == "tv"


def test_advertised_mdns_service_feeds_the_device_type_guess(tmp_path):
    ptr = DNSRR(rrname="_googlecast._tcp.local", type="PTR", rdata="Living._googlecast._tcp.local")
    devs, col = _device(tmp_path, [_mdns_v4(ptr), _traffic()])
    assert devs[DEV]["mdns_services"] == ["_googlecast._tcp"]
    assert "mDNS _googlecast -> tv" in devs[DEV]["device_type"]["evidence"]

    srv = DNSRRSRV(rrname="Bridge._hap._tcp.local", target="bridge.local", port=51826)
    devs, _ = _device(tmp_path, [_mdns_v6(srv), _traffic()])
    assert devs[DEV]["mdns_services"] == ["_hap._tcp"]
    assert devs[DEV]["device_type"]["type"] == "hub/bridge"


def test_other_devices_mdns_service_is_not_attributed(tmp_path):
    ptr = DNSRR(rrname="_ipp._tcp.local", type="PTR", rdata="Printer._ipp._tcp.local")
    devs, _ = _device(tmp_path, [_mdns_v4(ptr, mac=OTHER_MAC, ip=OTHER), _traffic()])
    assert "mdns_services" not in devs[DEV]


def test_ipv6_mdns_name_of_another_device_is_not_borrowed(tmp_path):
    aaaa = DNSRR(rrname="printer.local", type="AAAA", rdata="fe80::77")
    devs, _ = _device(tmp_path, [_mdns_v6(aaaa, mac=OTHER_MAC), _traffic()])
    assert devs[DEV]["hostname"] is None


def test_mdns_services_key_is_redacted_like_other_local_names(tmp_path):
    ptr = DNSRR(rrname="_googlecast._tcp.local", type="PTR", rdata="Living._googlecast._tcp.local")
    devs, _ = _device(tmp_path, [_mdns_v4(ptr), _traffic()])
    out = redact_audit([devs[DEV]])
    assert out[0]["mdns_services"] == ["_googlecast._tcp"]


def test_unicast_dns_replies_are_not_read_as_mdns(tmp_path):
    gw = "02:00:00:00:00:01"
    v4 = Ether(src=gw, dst=MAC) / IP(src="192.168.0.1", dst=DEV) / UDP(sport=53, dport=40000) / DNS(
        qr=1, an=DNSRR(rrname="x.local", type="PTR", rdata="p._ipp._tcp.local"))
    v6 = Ether(src=gw, dst=MAC) / IPv6(src="fe80::99", dst="fe80::1") / UDP(
        sport=53, dport=40000) / DNS(qr=1, an=DNSRR(rrname="printer.local", type="A", rdata=OTHER))
    devs, col = _device(tmp_path, [v4, v6, _traffic()])
    assert "mdns_services" not in devs[DEV]
    assert "02:00:00:00:00:01" not in col._mac_hostnames


def test_mdns_browse_query_is_not_an_advertised_service(tmp_path):
    from scapy.layers.dns import DNSQR

    q = Ether(src=MAC) / IP(src=DEV, dst="224.0.0.251") / UDP(sport=5353, dport=5353) / DNS(
        qr=0, qd=DNSQR(qname="_hap._tcp.local", qtype="PTR"))
    devs, _ = _device(tmp_path, [q, _traffic()])
    assert "mdns_services" not in devs[DEV]
