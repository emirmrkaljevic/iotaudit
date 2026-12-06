"""NTP time sync is unencrypted by design and is not graded as app plaintext."""

import struct

from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import Ether
from scapy.layers.tls.extensions import ServerName, TLS_Ext_ServerName
from scapy.layers.tls.handshake import TLSClientHello
from scapy.layers.tls.record import TLS
from scapy.packet import Raw
from scapy.utils import wrpcap

from iotaudit.analyze import build_devices, to_dict
from iotaudit.capture import Collector, from_pcap
from iotaudit.diff import audit_from_devices, diff_audits
from iotaudit.report import render_html
from iotaudit.traffic import looks_like_ntp, ntp_verdict

DEV, MAC = "192.168.12.50", "d8:1f:12:00:00:01"
NTP_SERVER = "47.1.2.3"
CLOUD = "3.120.1.1"


def ntp_request(seq: int = 0) -> bytes:
    # LI 0, version 4, mode 3 (client), then zeros and a transmit timestamp.
    return bytes([0x23, 0, 6, 0x20]) + b"\x00" * 36 + struct.pack("!II", 3_900_000_000 + seq, seq)


def client_hello(sni):
    hello = TLSClientHello(ext=[TLS_Ext_ServerName(servernames=[ServerName(servername=sni)])])
    return bytes(TLS(msg=[hello]))


def _device(tmp_path, pkts):
    stamped = []
    for i, p in enumerate(pkts):
        p = Ether(bytes(p))
        p.time = 1_700_000_000 + i * 30
        stamped.append(p)
    path = tmp_path / "c.pcap"
    wrpcap(str(path), stamped)
    col = from_pcap(str(path), Collector([DEV]))
    return next(to_dict(d) for d in build_devices(col, None) if d.ip == DEV)


def _ntp_pkts(dst=NTP_SERVER, n=4, payload=None):
    e = Ether(src=MAC, dst="02:00:00:00:00:01")
    return [e / IP(src=DEV, dst=dst) / UDP(sport=123, dport=123) / Raw(payload or ntp_request(i))
            for i in range(n)]


def test_looks_like_ntp_header_checks():
    assert looks_like_ntp(ntp_request())
    server_reply = bytes([0x24, 2, 6, 0xE9]) + b"\x00" * 44
    assert looks_like_ntp(server_reply)
    assert not looks_like_ntp(ntp_request()[:40])
    assert not looks_like_ntp(bytes([0x03]) + b"\x00" * 47)  # version 0
    assert not looks_like_ntp(b"GET / HTTP/1.1\r\nHost: x\r\n" + b"a" * 30)
    assert ntp_verdict([ntp_request()])["kind"] == "ntp"
    assert ntp_verdict([]) is None
    assert ntp_verdict([ntp_request(), b"hello world"]) is None


def test_ntp_only_destination_is_not_unencrypted_traffic(tmp_path):
    d = _device(tmp_path, _ntp_pkts())
    dest = next(x for x in d["destinations"] if x["ip"] == NTP_SERVER)
    assert dest["encryption_kind"] == "ntp"
    assert dest["encrypted"] is None
    assert dest["traffic_class"] is None
    titles = [f["title"] for f in d["findings"]]
    assert "Unencrypted traffic to the internet" not in titles
    assert "Encryption not verified" not in titles
    assert not any(t.startswith("Traffic pattern") for t in titles)
    assert "plaintext" not in d["verdict"]
    assert "encryption not confirmed" not in d["verdict"]
    assert d["score"] >= 70


def test_text_on_port_123_is_still_flagged_as_plaintext(tmp_path):
    text = b"user=device42&status=online&battery=88&firmware=1.0.3&mode=auto&x=1"
    d = _device(tmp_path, _ntp_pkts(payload=text))
    dest = next(x for x in d["destinations"] if x["ip"] == NTP_SERVER)
    assert dest["encryption_kind"] == "plaintext"
    assert "Unencrypted traffic to the internet" in [f["title"] for f in d["findings"]]


def test_ntp_does_not_relabel_a_tls_destination(tmp_path):
    e = Ether(src=MAC, dst="02:00:00:00:00:01")
    pkts = _ntp_pkts(dst=CLOUD) + [
        e / IP(src=DEV, dst=CLOUD) / TCP(dport=443, flags="PA") / client_hello("api.example.com"),
    ]
    d = _device(tmp_path, pkts)
    dest = next(x for x in d["destinations"] if x["ip"] == CLOUD)
    assert dest["encryption_kind"] == "tls"
    assert dest["encrypted"] is True


def test_tls_cloud_plus_ntp_reads_as_encrypted_cloud_traffic(tmp_path):
    e = Ether(src=MAC, dst="02:00:00:00:00:01")
    pkts = _ntp_pkts() + [
        e / IP(src=DEV, dst=CLOUD) / TCP(dport=443, flags="PA") / client_hello("api.example.com"),
    ]
    d = _device(tmp_path, pkts)
    assert "encrypted cloud traffic" in d["verdict"]
    assert "not verified" not in d["verdict"]
    html = render_html([d])
    assert "NTP time sync" in html
    assert "unencrypted by design" in html


def test_ntp_is_not_reported_as_newly_unencrypted_in_diff(tmp_path):
    e = Ether(src=MAC, dst="02:00:00:00:00:01")
    tls = [e / IP(src=DEV, dst=CLOUD) / TCP(dport=443, flags="PA") / client_hello("api.example.com")]
    old_dir, new_dir = tmp_path / "old", tmp_path / "new"
    old_dir.mkdir()
    new_dir.mkdir()
    old = _device(old_dir, tls)
    new = _device(new_dir, tls + _ntp_pkts())
    result = diff_audits(audit_from_devices([old]), audit_from_devices([new]))
    assert result["devices"][0]["new_unencrypted"] == []
    assert "new_unencrypted" not in result["reasons"]
