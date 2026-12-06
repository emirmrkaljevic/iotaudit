"""A device that ARP-sweeps or SYN-probes the LAN gets a lan-scan finding."""

from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import ARP, Ether
from scapy.layers.tls.extensions import ServerName, TLS_Ext_ServerName
from scapy.layers.tls.handshake import TLSClientHello
from scapy.layers.tls.record import TLS
from scapy.utils import wrpcap

from iotaudit.analyze import build_devices, to_dict
from iotaudit.capture import (
    ARP_SWEEP_MIN_TARGETS,
    TCP_PROBE_MIN_HOSTS,
    TCP_PROBE_MIN_PORTS,
    Collector,
    from_pcap,
    lan_scan_for,
)
from iotaudit.report import render_html

DEV, MAC = "192.168.0.50", "d8:1f:12:00:00:01"
GW_MAC = "02:00:00:00:00:01"
CLOUD = "203.0.113.10"


def client_hello(sni):
    hello = TLSClientHello(ext=[TLS_Ext_ServerName(servernames=[ServerName(servername=sni)])])
    return bytes(TLS(msg=[hello]))


def _ether():
    return Ether(src=MAC, dst=GW_MAC)


def _tls():
    return _ether() / IP(src=DEV, dst=CLOUD) / TCP(dport=443, flags="PA") / client_hello("api.example.com")


def _arp(target: str):
    return Ether(src=MAC, dst="ff:ff:ff:ff:ff:ff") / ARP(
        op="who-has", psrc=DEV, pdst=target, hwsrc=MAC,
    )


def _syn(dst: str, dport: int, flags: str = "S"):
    return _ether() / IP(src=DEV, dst=dst) / TCP(sport=40000 + dport, dport=dport, flags=flags)


def _device(tmp_path, pkts):
    path = tmp_path / "c.pcap"
    wrpcap(str(path), [Ether(bytes(p)) for p in pkts])
    col = from_pcap(str(path), Collector([DEV]))
    return next(to_dict(d) for d in build_devices(col, None) if d.ip == DEV), col


def test_a_few_arp_requests_are_not_a_sweep(tmp_path):
    pkts = [_tls()] + [_arp(f"192.168.0.{i}") for i in (1, 2, 3)]
    d, col = _device(tmp_path, pkts)
    assert lan_scan_for(DEV, col) is None
    assert "lan_scan" not in d
    titles = [f["title"] for f in d["findings"]]
    assert "ARP requests for many LAN addresses" not in titles
    assert "sent ARP requests" not in d["verdict"]


def test_many_arp_whohas_requests_are_reported(tmp_path):
    targets = [f"192.168.0.{i}" for i in range(1, 1 + ARP_SWEEP_MIN_TARGETS)]
    d, col = _device(tmp_path, [_tls()] + [_arp(ip) for ip in targets])
    scan = d["lan_scan"]
    assert scan["arp_sweep"] is True
    assert scan["arp_targets"] == ARP_SWEEP_MIN_TARGETS
    assert scan["arp_subnets"][0]["subnet"] == "192.168.0.0/24"
    assert scan["arp_subnets"][0]["count"] == ARP_SWEEP_MIN_TARGETS
    finding = next(f for f in d["findings"] if f["category"] == "lan-scan")
    assert finding["title"] == "ARP requests for many LAN addresses"
    assert finding["severity"] == "medium"
    assert finding["confidence"] == "high"
    assert "16 distinct addresses in 192.168.0.0/24" in finding["detail"]
    assert "indicator, not proof" in finding["detail"]
    assert "sent ARP requests for 16 addresses on the LAN" in d["verdict"]
    assert d["score"] == 90
    html = render_html([d])
    assert "ARP requests for many LAN addresses" in html
    assert col.arp_whohas[DEV] == set(targets)


def test_just_under_the_arp_floor_is_quiet(tmp_path):
    targets = [f"192.168.0.{i}" for i in range(1, ARP_SWEEP_MIN_TARGETS)]
    d, _ = _device(tmp_path, [_tls()] + [_arp(ip) for ip in targets])
    assert "lan_scan" not in d


def test_syn_probes_to_many_ports_on_one_host(tmp_path):
    peer = "192.168.0.20"
    pkts = [_tls()] + [_syn(peer, port) for port in range(1, 1 + TCP_PROBE_MIN_PORTS)]
    d, _ = _device(tmp_path, pkts)
    scan = d["lan_scan"]
    assert scan["port_probe"] is True
    assert scan["syn_max_ports"] == TCP_PROBE_MIN_PORTS
    assert scan["syn_hosts"] == 1
    finding = next(f for f in d["findings"] if f["category"] == "lan-scan")
    assert finding["title"] == "TCP port probes on the LAN"
    assert "12 distinct ports" in finding["detail"]
    assert "probed 12 ports on a LAN neighbour" in d["verdict"]
    assert d["score"] == 90


def test_syn_probes_to_many_lan_hosts(tmp_path):
    hosts = [f"192.168.0.{i}" for i in range(20, 20 + TCP_PROBE_MIN_HOSTS)]
    pkts = [_tls()] + [_syn(ip, 80) for ip in hosts]
    d, _ = _device(tmp_path, pkts)
    scan = d["lan_scan"]
    assert scan["host_probe"] is True
    assert scan["syn_hosts"] == TCP_PROBE_MIN_HOSTS
    finding = next(f for f in d["findings"] if f["category"] == "lan-scan")
    assert finding["title"] == "TCP port probes on the LAN"
    assert "10 distinct addresses on the LAN" in finding["detail"]
    assert "sent TCP probes to 10 addresses on the LAN" in d["verdict"]


def test_syn_and_arp_together_share_one_finding(tmp_path):
    targets = [f"192.168.0.{i}" for i in range(1, 1 + ARP_SWEEP_MIN_TARGETS)]
    pkts = [_tls()] + [_arp(ip) for ip in targets] + [
        _syn("192.168.0.20", port) for port in range(1, 1 + TCP_PROBE_MIN_PORTS)
    ]
    d, _ = _device(tmp_path, pkts)
    findings = [f for f in d["findings"] if f["category"] == "lan-scan"]
    assert len(findings) == 1
    assert findings[0]["title"] == "ARP requests and TCP port probes on the LAN"
    assert "sent ARP requests for 16 addresses on the LAN" in d["verdict"]
    assert "probed 12 ports on a LAN neighbour" in d["verdict"]
    # One medium finding, not two.
    assert d["score"] == 90


def test_established_tcp_and_syn_ack_are_not_probes(tmp_path):
    peer = "192.168.0.20"
    pkts = [_tls()] + [
        _syn(peer, port, flags="PA") for port in range(1, 1 + TCP_PROBE_MIN_PORTS)
    ] + [
        _syn(peer, 100 + port, flags="SA") for port in range(1, 1 + TCP_PROBE_MIN_PORTS)
    ]
    d, _ = _device(tmp_path, pkts)
    assert "lan_scan" not in d


def test_internet_and_special_use_syns_are_not_a_lan_scan(tmp_path):
    # 203.0.113.0/24 is documentation space that Python treats as private,
    # and 8.8.8.0/24 is public internet. Neither is a neighbour on the LAN.
    pkts = [_tls()] + [_syn(f"203.0.113.{i}", 80) for i in range(1, 20)]
    pkts += [_syn(f"8.8.8.{i}", 80) for i in range(1, 20)]
    d, _ = _device(tmp_path, pkts)
    assert "lan_scan" not in d


def test_arp_only_capture_still_creates_the_device(tmp_path):
    targets = [f"192.168.0.{i}" for i in range(1, 1 + ARP_SWEEP_MIN_TARGETS)]
    d, _ = _device(tmp_path, [_arp(ip) for ip in targets])
    assert d["lan_scan"]["arp_sweep"] is True
    assert next(f["category"] for f in d["findings"] if f["category"] == "lan-scan")
