"""Tests for XMPP SASL PLAIN logins pipelined after the stream header or using prefixes."""

import base64
import json

import pytest
from scapy.all import IP, TCP, Ether, IPv6, Raw, wrpcap

from iotaudit.analyze import build_devices, to_dict
from iotaudit.capture import Collector, from_pcap, parse_xmpp_auth

SECRET = "xmpp-stream-secret-3184"
B64 = base64.b64encode(b"\x00hub\x00" + SECRET.encode())
EMPTY_B64 = base64.b64encode(b"\x00hub\x00")
HDR = (
    b"<?xml version='1.0'?><stream:stream to='chat.example.com' xmlns='jabber:client' "
    b"xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>"
)


def _findings(tmp_path, segments, *, v6=False, inbound=False, dport=5222, name="xmpp"):
    pkts = []
    seq = 1000
    for seg in segments:
        if v6:
            src, dst = ("2001:db8::20", "fd00::50") if inbound else ("fd00::50", "2001:db8::20")
            ip = IPv6(src=src, dst=dst)
            device = "fd00::50"
        else:
            src, dst = ("192.0.2.20", "192.168.0.50") if inbound else ("192.168.0.50", "192.0.2.20")
            ip = IP(src=src, dst=dst)
            device = "192.168.0.50"
        sport, dpt = (54200, dport)
        pkts.append(
            Ether(
                src="02:00:00:00:00:02" if inbound else "02:00:00:00:00:01",
                dst="02:00:00:00:00:01" if inbound else "02:00:00:00:00:02",
            )
            / ip
            / TCP(sport=sport, dport=dpt, seq=seq, flags="PA")
            / Raw(load=seg)
        )
        seq += len(seg)
    if v6:
        # IPv6 addresses are attributed to the device through its MAC address.
        pkts.insert(
            0,
            Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
            / IP(src="192.168.0.50", dst="192.0.2.20")
            / TCP(sport=54100, dport=443, seq=1, flags="S"),
        )
        device = "192.168.0.50"
    pcap = tmp_path / f"{name}.pcap"
    wrpcap(str(pcap), pkts)
    col = from_pcap(str(pcap), Collector(device_ips=[device]))
    dev = next(d for d in build_devices(col) if d.ip == device)
    return dev, json.dumps(to_dict(dev))



def _xmpp_flagged(dev):
    return any("XMPP SASL PLAIN" in f["detail"] for f in dev.findings if f["severity"] == "high")


SPLIT_LOGINS = [
    [HDR + b"<auth xmlns='urn:ietf:params:xml:ns:xmpp-sasl' mechanism='PLAIN'>" + B64[:4],
     B64[4:] + b"</auth>"],
    [HDR + b'<auth xmlns="urn:ietf:params:xml:ns:xmpp-sasl" mechanism="PLAIN">', B64, b"</auth>"],
    [HDR + b"<au", b"th mechanism='PLAIN'>" + B64[:5], B64[5:] + b"</auth>"],
    [HDR + b"<sasl:auth xmlns:sasl='urn:ietf:params:xml:ns:xmpp-sasl' mechanism='PLAIN'>" + B64[:3],
     B64[3:] + b"</sasl:auth>"],
    [HDR, b"<auth mechanism='PLAIN'>" + B64[:3], B64[3:] + b"</auth>"],
]


@pytest.mark.parametrize("segments", SPLIT_LOGINS)
@pytest.mark.parametrize("v6", [False, True])
def test_xmpp_auth_after_stream_header_split(tmp_path, segments, v6):
    dev, raw = _findings(tmp_path, segments, v6=v6)
    assert _xmpp_flagged(dev)
    assert SECRET not in raw
    assert B64.decode() not in raw


def test_xmpp_auth_after_stream_header_inbound(tmp_path):
    dev, raw = _findings(tmp_path, SPLIT_LOGINS[0], inbound=True)
    assert any("XMPP SASL PLAIN" in f["detail"] for f in dev.findings)
    assert SECRET not in raw


def test_parse_xmpp_prefixed_auth():
    stanza = (
        b"<sasl:auth xmlns:sasl='urn:ietf:params:xml:ns:xmpp-sasl' mechanism='PLAIN'>"
        + B64 + b"</sasl:auth>"
    )
    assert parse_xmpp_auth(stanza, 5222) == "XMPP SASL PLAIN"
    assert parse_xmpp_auth(HDR + stanza, 5222) == "XMPP SASL PLAIN"
    assert parse_xmpp_auth(stanza, 5223) is None
    scram = b"<sasl:auth mechanism='SCRAM-SHA-256'>biwsbj11c2VyLHI9MTIz</sasl:auth>"
    assert parse_xmpp_auth(scram, 5222) is None


@pytest.mark.parametrize(
    "segments",
    [
        [HDR + b"<auth mechanism='SCRAM-SHA-1'>bi", b"wsbj11c2Vy</auth>"],
        [HDR + b"<auth mechanism='PLAIN'>" + EMPTY_B64[:3], EMPTY_B64[3:] + b"</auth>"],
        [HDR + b"<auth mechanism='EXTERNAL'>=", b"</auth>"],
        [HDR, b"<message to='user@example.com'><body>hello</body></message>"],
        [HDR + b"<response xmlns='urn:ietf:params:xml:ns:xmpp-sasl'>", B64 + b"</response>"],
    ],
)
def test_xmpp_stream_split_without_plain_password_not_flagged(tmp_path, segments):
    dev, raw = _findings(tmp_path, segments)
    assert not _xmpp_flagged(dev)
    assert SECRET not in raw


def test_xmpp_stream_split_on_other_port_not_flagged(tmp_path):
    dev, _ = _findings(tmp_path, SPLIT_LOGINS[0], dport=5223)
    assert not _xmpp_flagged(dev)
