"""Tests for plaintext LDAP Simple Bind detection."""

import json

from scapy.all import IP, TCP, Ether, IPv6, Raw, wrpcap

from iotaudit.analyze import build_devices, to_dict
from iotaudit.capture import Collector, from_pcap, parse_ldap_simple_bind


def _ber_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _ber_tlv(tag: int, body: bytes) -> bytes:
    return bytes([tag]) + _ber_len(len(body)) + body


def _ldap_bind(dn: bytes, password: bytes, *, auth_tag: int = 0x80, version: int = 3) -> bytes:
    bind_body = (
        _ber_tlv(0x02, bytes([version]))
        + _ber_tlv(0x04, dn)
        + _ber_tlv(auth_tag, password)
    )
    msg_body = _ber_tlv(0x02, b"\x01") + _ber_tlv(0x60, bind_body)
    return _ber_tlv(0x30, msg_body)


def test_parse_ldap_simple_bind():
    pkt = _ldap_bind(b"cn=printer,dc=home,dc=arpa", b"printer-pw-99")
    assert parse_ldap_simple_bind(pkt, 389) == "LDAP simple bind"


def test_ldap_anonymous_sasl_and_other_ports_ignored():
    anon = _ldap_bind(b"", b"")
    assert parse_ldap_simple_bind(anon, 389) is None

    sasl = _ldap_bind(b"cn=printer,dc=home,dc=arpa", b"EXTERNAL", auth_tag=0xA3)
    assert parse_ldap_simple_bind(sasl, 389) is None

    pkt = _ldap_bind(b"cn=printer,dc=home,dc=arpa", b"secret")
    assert parse_ldap_simple_bind(pkt, 636) is None


def test_pcap_ldap_simple_bind_ipv4_ipv6_never_stores_secret(tmp_path):
    secret = "ldap-super-secret-7788"
    payload = _ldap_bind(b"cn=scanner,dc=home,dc=arpa", secret.encode())
    pkts = [
        Ether(src="d8:1f:12:00:00:01", dst="00:03:93:00:00:01")
        / IP(src="192.168.0.50", dst="192.168.0.10")
        / TCP(sport=50400, dport=389, flags="PA")
        / Raw(load=payload),
        Ether(src="d8:1f:12:00:00:01", dst="00:03:93:00:00:01")
        / IPv6(src="fd00::50", dst="2001:db8::30")
        / TCP(sport=50401, dport=389, flags="PA")
        / Raw(load=payload),
    ]
    pcap = tmp_path / "ldap.pcap"
    wrpcap(str(pcap), pkts)

    col = from_pcap(str(pcap), Collector())
    devices = build_devices(col)
    dev = next(d for d in devices if d.ip == "192.168.0.50")
    raw_json = json.dumps(to_dict(dev))
    assert secret not in raw_json
    assert "cn=scanner" not in raw_json
    assert any("LDAP simple bind" in f["detail"] for f in dev.findings if f["severity"] == "high")
