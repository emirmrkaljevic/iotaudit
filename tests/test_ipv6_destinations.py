"""IPv6 connections of a device are listed as its destinations and LAN peers."""

from __future__ import annotations

from scapy.all import IP, TCP, UDP, Ether, IPv6, Raw
from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.tls.all import TLS, ServerName, TLS_Ext_ServerName, TLSClientHello
from scapy.utils import wrpcap

from iotaudit.analyze import _ipv6_scope, _same_ipv6_subnet, build_devices, to_dict
from iotaudit.capture import Collector, from_pcap

DEV = "192.0.2.10"
MAC = "02:00:00:00:00:10"
OTHER = "192.0.2.20"
OTHER_MAC = "02:00:00:00:00:20"
GW_MAC = "02:00:00:00:00:01"
DEV6 = "2001:db8:5:1::10"
ROUTER6 = "2001:db8:5:1::1"
CLOUD6 = "2001:db8:9::50"


def _hello(name: str) -> bytes:
    hello = TLSClientHello(ext=[TLS_Ext_ServerName(servernames=[ServerName(servername=name.encode())])])
    return bytes(TLS(msg=[hello]))


def _v4(mac=MAC, src=DEV):
    return Ether(src=mac, dst=GW_MAC) / IP(src=src, dst="203.0.113.9") / TCP(sport=41000, dport=8443, flags="S")


def _v6(dst=CLOUD6, payload=b"", sport=40000, dport=443, mac=MAC, src=DEV6, proto="tcp", seq=1):
    l4 = TCP(sport=sport, dport=dport, flags="PA", seq=seq) if proto == "tcp" else UDP(sport=sport, dport=dport)
    return Ether(src=mac, dst=GW_MAC) / IPv6(src=src, dst=dst) / l4 / Raw(payload)


def _reply(payload=b"y" * 100, sport=443, dport=40000, peer=CLOUD6, dev6=DEV6):
    return (Ether(src=GW_MAC, dst=MAC) / IPv6(src=peer, dst=dev6)
            / TCP(sport=sport, dport=dport, flags="PA") / Raw(payload))


def _devices(tmp_path, packets):
    path = tmp_path / "c.pcap"
    wrpcap(str(path), [Ether(bytes(p)) for p in packets])
    col = from_pcap(str(path), Collector())
    return {d.ip: to_dict(d) for d in build_devices(col, None)}


def _by_ip(rows):
    return {r["ip"]: r for r in rows}


def test_scope_classification():
    assert _ipv6_scope(CLOUD6) == "wan"
    assert _ipv6_scope("fe80::1") == "lan"
    assert _ipv6_scope("fd00::1") == "lan"
    assert _ipv6_scope("ff02::fb") is None
    assert _ipv6_scope("::1") is None
    assert _ipv6_scope("192.0.2.1") is None
    assert _same_ipv6_subnet(DEV6, ROUTER6)
    assert not _same_ipv6_subnet(DEV6, CLOUD6)


def test_ipv6_cloud_connection_is_a_destination_with_its_server_name(tmp_path):
    devs = _devices(tmp_path, [_v4(), _v6(payload=_hello("cloud.example.com")), _reply()])
    dest = _by_ip(devs[DEV]["destinations"])
    assert CLOUD6 in dest
    row = dest[CLOUD6]
    assert row["domains"] == ["cloud.example.com"]
    assert row["ports"] == [443]
    assert row["bytes_out"] > 0
    assert row["bytes_in"] > 0
    assert row["encrypted"] is True


def test_ipv6_plaintext_http_host_is_read(tmp_path):
    req = b"GET / HTTP/1.1\r\nHost: plain.example.com\r\n\r\n"
    devs = _devices(tmp_path, [_v4(), _v6(payload=req, dport=80)])
    row = _by_ip(devs[DEV]["destinations"])[CLOUD6]
    assert row["domains"] == ["plain.example.com"]
    assert row["encrypted"] is False


def test_aaaa_answer_labels_the_ipv6_destination(tmp_path):
    answer = (Ether(src=GW_MAC, dst=MAC) / IPv6(src=ROUTER6, dst=DEV6) / UDP(sport=53, dport=40000)
              / DNS(qr=1, qd=DNSQR(qname="v6.example.com", qtype="AAAA"),
                    an=DNSRR(rrname="v6.example.com", type="AAAA", ttl=60, rdata=CLOUD6)))
    devs = _devices(tmp_path, [_v4(), answer, _v6()])
    assert "v6.example.com" in _by_ip(devs[DEV]["destinations"])[CLOUD6]["domains"]


def test_router_in_the_same_64_and_link_local_peers_are_lan_peers(tmp_path):
    query = (Ether(src=MAC, dst=GW_MAC) / IPv6(src=DEV6, dst=ROUTER6) / UDP(sport=40000, dport=53)
             / DNS(rd=1, qd=DNSQR(qname="a.example.com")))
    link = Ether(src=MAC, dst=GW_MAC) / IPv6(src="fe80::10", dst="fe80::1") / TCP(sport=40000, dport=80, flags="S")
    devs = _devices(tmp_path, [_v4(), _v6(src="fe80::10"), query, link])
    lan = _by_ip(devs[DEV]["lan_peers"])
    dest = _by_ip(devs[DEV]["destinations"])
    assert ROUTER6 in lan and "fe80::1" in lan
    assert ROUTER6 not in dest and "fe80::1" not in dest
    assert CLOUD6 in dest


def test_ipv6_traffic_goes_to_the_device_with_the_same_mac(tmp_path):
    other6 = _v6(mac=OTHER_MAC, src="2001:db8:5:1::20", dst="2001:db8:9::60", dport=8883)
    devs = _devices(tmp_path, [_v4(), _v4(OTHER_MAC, OTHER), _v6(), other6])
    assert CLOUD6 in _by_ip(devs[DEV]["destinations"])
    assert "2001:db8:9::60" not in _by_ip(devs[DEV]["destinations"])
    assert "2001:db8:9::60" in _by_ip(devs[OTHER]["destinations"])
    assert CLOUD6 not in _by_ip(devs[OTHER]["destinations"])


def test_multicast_ipv6_is_not_a_destination(tmp_path):
    mdns = Ether(src=MAC, dst="33:33:00:00:00:fb") / IPv6(src="fe80::10", dst="ff02::fb") / UDP(sport=5353, dport=5353)
    devs = _devices(tmp_path, [_v4(), mdns])
    assert "ff02::fb" not in _by_ip(devs[DEV]["destinations"])
    assert "ff02::fb" not in _by_ip(devs[DEV]["lan_peers"])
