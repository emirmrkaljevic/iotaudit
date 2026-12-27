"""Tests for IRC SASL PLAIN logins on TCP port 6667."""

import base64
import json

import pytest
from scapy.all import IP, TCP, Ether, IPv6, Raw, wrpcap

from iotaudit.analyze import build_devices, to_dict
from iotaudit.capture import Collector, from_pcap, parse_irc_auth

SECRET = "irc-sasl-secret-5520"
RESPONSE = base64.b64encode(b"sensor\x00sensor\x00" + SECRET.encode())
EMPTY = base64.b64encode(b"sensor\x00sensor\x00")
START = b"CAP LS 302\r\nNICK sensor\r\nUSER sensor 0 * :sensor\r\nCAP REQ :sasl\r\n"


def test_sasl_plain_detected():
    data = START + b"AUTHENTICATE PLAIN\r\nAUTHENTICATE " + RESPONSE + b"\r\nCAP END\r\n"
    assert parse_irc_auth(data, 6667) == "IRC SASL PLAIN"
    assert parse_irc_auth(data, 6668) is None
    lower = START + b"authenticate plain\r\nauthenticate " + RESPONSE + b"\r\n"
    assert parse_irc_auth(lower, 6667) == "IRC SASL PLAIN"
    tagged = START + b"@label=abc AUTHENTICATE PLAIN\r\nAUTHENTICATE :" + RESPONSE + b"\r\n"
    assert parse_irc_auth(tagged, 6667) == "IRC SASL PLAIN"


def test_sasl_plain_chunked_response():
    # Responses longer than 400 bytes are split into 400-byte AUTHENTICATE chunks.
    big = base64.b64encode(b"a" * 300 + b"\x00sensor\x00" + SECRET.encode())
    assert len(big) > 400
    data = START + b"AUTHENTICATE PLAIN\r\nAUTHENTICATE " + big[:400] + b"\r\nAUTHENTICATE " + big[400:] + b"\r\n"
    assert parse_irc_auth(data, 6667) == "IRC SASL PLAIN"
    padded = base64.b64encode(b"b" * 276 + b"\x00s\x00" + SECRET.encode())
    assert len(padded) == 400
    # A final chunk of exactly 400 bytes is followed by AUTHENTICATE +.
    data = (START + b"AUTHENTICATE PLAIN\r\nAUTHENTICATE " + padded + b"\r\nAUTHENTICATE +\r\n")
    assert parse_irc_auth(data, 6667) == "IRC SASL PLAIN"


@pytest.mark.parametrize(
    "data",
    [
        START + b"AUTHENTICATE PLAIN\r\n",
        START + b"AUTHENTICATE PLAIN\r\nAUTHENTICATE " + EMPTY + b"\r\n",
        START + b"AUTHENTICATE PLAIN\r\nAUTHENTICATE *\r\nAUTHENTICATE " + RESPONSE + b"\r\n",
        START + b"AUTHENTICATE SCRAM-SHA-256\r\nAUTHENTICATE " + RESPONSE + b"\r\n",
        START + b"AUTHENTICATE EXTERNAL\r\nAUTHENTICATE +\r\n",
        # The response line is not complete yet.
        START + b"AUTHENTICATE PLAIN\r\nAUTHENTICATE " + RESPONSE,
        START + b"PRIVMSG #alerts :AUTHENTICATE PLAIN\r\n",
    ],
)
def test_sasl_without_plain_password_ignored(data):
    assert parse_irc_auth(data, 6667) is None


def _findings(tmp_path, segments, *, v6=False, inbound=False, name="irc_sasl"):
    pkts = []
    seq = 1000
    for seg in segments:
        if v6:
            src, dst = ("2001:db8::20", "2001:db8::50") if inbound else ("2001:db8::50", "2001:db8::20")
            ip = IPv6(src=src, dst=dst)
        else:
            src, dst = ("192.0.2.20", "192.0.2.50") if inbound else ("192.0.2.50", "192.0.2.20")
            ip = IP(src=src, dst=dst)
        pkts.append(
            Ether(
                src="02:00:00:00:00:02" if inbound else "02:00:00:00:00:01",
                dst="02:00:00:00:00:01" if inbound else "02:00:00:00:00:02",
            )
            / ip
            / TCP(sport=54200, dport=6667, seq=seq, flags="PA")
            / Raw(load=seg)
        )
        seq += len(seg)
    device = "192.0.2.50"
    if v6:
        # IPv6 addresses are attributed to the device through its MAC address.
        pkts.insert(
            0,
            Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
            / IP(src="192.0.2.50", dst="192.0.2.20")
            / TCP(sport=54100, dport=443, seq=1, flags="S"),
        )
    pcap = tmp_path / f"{name}.pcap"
    wrpcap(str(pcap), pkts)
    col = from_pcap(str(pcap), Collector(device_ips=[device]))
    dev = next(d for d in build_devices(col) if d.ip == device)
    return dev, json.dumps(to_dict(dev))


def _details(dev):
    return " ".join(f["detail"] for f in dev.findings if f["severity"] == "high")


def test_pcap_sasl_plain_split_between_mechanism_and_response(tmp_path):
    segments = [START, b"AUTHENTICATE PLAIN\r\n", b"AUTHENTICATE " + RESPONSE + b"\r\n"]
    dev, raw = _findings(tmp_path, segments)
    assert "IRC SASL PLAIN" in _details(dev)
    assert SECRET not in raw
    assert RESPONSE.decode() not in raw

    dev6, raw6 = _findings(tmp_path, segments, v6=True, name="irc_sasl6")
    assert "IRC SASL PLAIN" in _details(dev6)
    assert SECRET not in raw6


def test_pcap_sasl_plain_sent_to_device(tmp_path):
    segments = [START + b"AUTHENTICATE PLAIN\r\n", b"AUTHENTICATE " + RESPONSE + b"\r\n"]
    dev, raw = _findings(tmp_path, segments, inbound=True, name="irc_sasl_in")
    assert "IRC SASL PLAIN" in _details(dev)
    assert SECRET not in raw


def test_pcap_sasl_scram_not_flagged(tmp_path):
    segments = [START, b"AUTHENTICATE SCRAM-SHA-256\r\n", b"AUTHENTICATE " + RESPONSE + b"\r\n"]
    dev, _raw = _findings(tmp_path, segments, name="irc_scram")
    assert "IRC" not in _details(dev)
