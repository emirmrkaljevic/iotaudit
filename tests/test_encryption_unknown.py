"""Traffic with no TLS handshake and nothing to inspect is not called encrypted."""

from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether
from scapy.layers.tls.extensions import ServerName, TLS_Ext_ServerName
from scapy.layers.tls.handshake import TLSClientHello
from scapy.layers.tls.record import TLS
from scapy.utils import wrpcap

from iotaudit.analyze import _apply_flow, build_devices, to_dict
from iotaudit.capture import Collector, from_pcap
from iotaudit.grading import findings_for, grade, safety_verdict
from iotaudit.models import Destination, Device, Flow
from iotaudit.report import render_html

DEV, MAC = "192.168.12.50", "02:00:00:00:00:50"


def client_hello(sni):
    hello = TLSClientHello(ext=[TLS_Ext_ServerName(servernames=[ServerName(servername=sni)])])
    return bytes(TLS(msg=[hello]))


def _dest(kind_flow: Flow) -> Destination:
    d = Destination(ip=kind_flow.dst)
    _apply_flow(d, kind_flow)
    return d


def test_encrypted_flag_is_true_only_for_tls():
    tls = _dest(Flow(src=DEV, dst="3.4.5.6", dport=443, proto="tcp", tls=True))
    plain = _dest(Flow(src=DEV, dst="3.4.5.7", dport=80, proto="tcp", plaintext_http=True))
    empty = _dest(Flow(src=DEV, dst="3.4.5.8", dport=9000, proto="tcp"))
    custom = _dest(Flow(src=DEV, dst="3.4.5.9", dport=1443, proto="tcp",
                        payload_samples=[bytes(range(256)) * 8]))
    assert (tls.encryption_kind, tls.encrypted) == ("tls", True)
    assert (plain.encryption_kind, plain.encrypted) == ("plaintext", False)
    assert (empty.encryption_kind, empty.encrypted) == ("unknown", None)
    assert (custom.encryption_kind, custom.encrypted) == ("custom-encryption", None)


def _pipeline(tmp_path):
    e = Ether(src=MAC, dst="02:00:00:00:00:01")
    pkts = [
        e / IP(src=DEV, dst="3.120.1.1") / TCP(dport=443, flags="PA") / client_hello("a.example"),
        e / IP(src=DEV, dst="3.120.1.2") / TCP(dport=9000, flags="S"),
    ]
    pcap = tmp_path / "u.pcap"
    wrpcap(str(pcap), pkts)
    return [to_dict(d) for d in build_devices(from_pcap(str(pcap), Collector([DEV])))]


def test_unknown_encryption_in_json_report_and_verdict(tmp_path):
    devs = _pipeline(tmp_path)
    d = devs[0]
    dests = {x["ip"]: x for x in d["destinations"]}
    assert dests["3.120.1.1"]["encrypted"] is True
    assert dests["3.120.1.2"]["encryption_kind"] == "unknown"
    assert dests["3.120.1.2"]["encrypted"] is None
    assert "encrypted cloud traffic" not in d["verdict"]
    assert "encryption not verified" in d["verdict"]
    titles = [f["title"] for f in d["findings"]]
    assert "Encryption not verified" in titles
    html = render_html(devs, {"source": "test"})
    assert "TLS/encrypted" not in html
    assert "unknown (not verified)" in html


def test_unknown_encryption_is_labeled_and_not_penalized_as_plaintext():
    dev = Device(ip=DEV, grade="B")
    dev.destinations["3.4.5.6"] = Destination(ip="3.4.5.6", country="US", ports={443},
                                              encryption_kind="tls", bytes_out=5000)
    dev.destinations["3.4.5.8"] = Destination(ip="3.4.5.8", country="US", ports={9000},
                                              encryption_kind="unknown", bytes_out=100)
    found = findings_for(dev)
    unverified = [f for f in found if f["title"] == "Encryption not verified"]
    assert len(unverified) == 1
    assert unverified[0]["severity"] == "info"
    assert unverified[0]["category"] == "encryption"
    assert not any(f["title"].startswith("Unencrypted") for f in found)
    text = safety_verdict(dev)
    assert "TLS cloud traffic (US)" in text
    assert "some traffic with encryption not verified" in text
    assert grade(found)[1] in "ABCDEF"


def test_tls_only_still_reads_encrypted():
    dev = Device(ip=DEV, grade="A")
    dev.destinations["3.4.5.6"] = Destination(ip="3.4.5.6", country="DE", ports={443},
                                              encryption_kind="tls", bytes_out=5000)
    assert safety_verdict(dev) == "A: encrypted cloud traffic (DE)."
    assert not any(f["title"] == "Encryption not verified" for f in findings_for(dev))
