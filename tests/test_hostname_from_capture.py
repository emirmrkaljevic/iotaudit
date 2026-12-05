"""Hostnames advertised in the capture (mDNS or DHCP) show up on the device."""

from __future__ import annotations

from scapy.all import BOOTP, DHCP, DNS, DNSRR, IP, UDP, Ether
from scapy.utils import wrpcap

from iotaudit.analyze import build_devices, to_dict
from iotaudit.capture import Collector, _device_hostname, from_pcap

DEV = "192.168.0.50"
MAC = "02:00:00:00:00:50"


def _mdns_a(name: str, ip: str = DEV):
    return Ether(src=MAC) / IP(src=ip, dst="224.0.0.251") / UDP(sport=5353, dport=5353) / DNS(
        qr=1, aa=1, rd=0,
        an=DNSRR(rrname=name, type="A", rclass=0x8001, ttl=120, rdata=ip),
    )


def _traffic():
    return Ether(src=MAC) / IP(src=DEV, dst="8.8.4.4") / UDP(sport=40000, dport=443)


def _analyze(tmp_path, packets, known=None):
    path = tmp_path / "c.pcap"
    wrpcap(str(path), [Ether(bytes(p)) for p in packets])
    col = from_pcap(str(path), Collector([DEV]))
    dev = next(to_dict(d) for d in build_devices(col, None, known_devices=known) if d.ip == DEV)
    return dev, col


def test_device_hostname_helper_rejects_services_and_public_names():
    assert _device_hostname("Feeder.local.") == "feeder.local"
    assert _device_hostname("feeder") == "feeder"
    assert _device_hostname("_http._tcp.local") is None
    assert _device_hostname("www.example.com") is None
    assert _device_hostname("local") is None
    assert _device_hostname("") is None


def test_mdns_a_record_sets_the_device_hostname(tmp_path):
    dev, col = _analyze(tmp_path, [_mdns_a("feeder.local"), _traffic()])
    assert col.hostname_for(DEV) == "feeder.local"
    assert dev["hostname"] == "feeder.local"


def test_mdns_service_record_is_not_used_as_a_hostname(tmp_path):
    svc = Ether(src=MAC) / IP(src=DEV, dst="224.0.0.251") / UDP(sport=5353, dport=5353) / DNS(
        qr=1, aa=1, rd=0,
        an=DNSRR(rrname="_http._tcp.local", type="PTR", rclass=1, rdata="feeder._http._tcp.local"),
    )
    dev, _ = _analyze(tmp_path, [svc, _traffic()])
    assert dev["hostname"] is None


def test_dhcp_ack_hostname_is_used(tmp_path):
    ack = (
        Ether(src="02:00:00:00:00:01", dst=MAC)
        / IP(src="192.168.0.1", dst=DEV)
        / UDP(sport=67, dport=68)
        / BOOTP(op=2, yiaddr=DEV, chaddr=bytes.fromhex("020000000050") + b"\x00" * 10)
        / DHCP(options=[("message-type", "ack"), ("hostname", b"feeder"), "end"])
    )
    dev, _ = _analyze(tmp_path, [ack, _traffic()])
    assert dev["hostname"] == "feeder"


def test_dhcp_request_hostname_applies_once_the_mac_is_seen(tmp_path):
    req = (
        Ether(src=MAC, dst="ff:ff:ff:ff:ff:ff")
        / IP(src="0.0.0.0", dst="255.255.255.255")
        / UDP(sport=68, dport=67)
        / BOOTP(op=1, yiaddr="0.0.0.0", chaddr=bytes.fromhex("020000000050") + b"\x00" * 10)
        / DHCP(options=[("message-type", "request"), ("hostname", b"feeder"), "end"])
    )
    dev, _ = _analyze(tmp_path, [req, _traffic()])
    assert dev["hostname"] == "feeder"


def test_known_device_hostname_is_not_replaced(tmp_path):
    dev, _ = _analyze(
        tmp_path,
        [_mdns_a("feeder.local"), _traffic()],
        known=[{"ip": DEV, "hostname": "kitchen-feeder"}],
    )
    assert dev["hostname"] == "kitchen-feeder"
