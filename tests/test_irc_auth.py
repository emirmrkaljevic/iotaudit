"""Tests for plaintext IRC PASS, OPER and NickServ IDENTIFY detection."""

import json

from scapy.all import IP, TCP, Ether, IPv6, Raw, wrpcap

from iotaudit.analyze import build_devices, to_dict
from iotaudit.capture import Collector, from_pcap, parse_ftp_auth, parse_irc_auth


def test_parse_irc_auth():
    assert parse_irc_auth(b"PASS serverpass123\r\nNICK alertbot\r\n", 6667) == "IRC password"
    assert parse_irc_auth(b"PASS :my secret pass\r\n", 6667) == "IRC password"
    assert parse_irc_auth(b"OPER admin opsecret\r\n", 6667) == "IRC password"
    assert parse_irc_auth(b"PRIVMSG NickServ :IDENTIFY nickpass99\r\n", 6667) == "IRC password"
    assert parse_irc_auth(b"NICKSERV IDENTIFY nickpass99\r\n", 6667) == "IRC password"
    assert parse_irc_auth(b"PASS serverpass123\r\n", 8080) is None


def test_irc_registration_not_mislabeled_as_ftp():
    reg = b"PASS serverpass123\r\nNICK alertbot\r\nUSER alertbot 0 * :Alert Bot\r\n"
    assert parse_ftp_auth(reg, 6667) is None
    assert parse_irc_auth(reg, 6667) == "IRC password"


def test_irc_normal_traffic_and_empty_pass_ignored():
    assert parse_irc_auth(b"NICK alertbot\r\nUSER alertbot 0 * :Bot\r\nJOIN #home\r\n", 6667) is None
    assert parse_irc_auth(b"PRIVMSG #home :temperature is 21C\r\n", 6667) is None
    assert parse_irc_auth(b"PASS :\r\n", 6667) is None
    assert parse_irc_auth(b"PING :irc.example.net\r\n", 6667) is None


def test_pcap_irc_ipv4_ipv6_split_and_no_secret_stored(tmp_path):
    secret = "irc-bot-secret-7731"
    part1 = b"PRIVMSG NickServ :IDENTIFY "
    part2 = secret.encode() + b"\r\n"
    pkts = [
        # IPv4 split across two TCP segments
        Ether(src="d8:1f:12:00:00:01", dst="00:03:93:00:00:01")
        / IP(src="192.168.0.50", dst="192.168.0.20")
        / TCP(sport=54200, dport=6667, seq=1, flags="PA")
        / Raw(load=part1),
        Ether(src="d8:1f:12:00:00:01", dst="00:03:93:00:00:01")
        / IP(src="192.168.0.50", dst="192.168.0.20")
        / TCP(sport=54200, dport=6667, seq=1 + len(part1), flags="PA")
        / Raw(load=part2),
        # IPv6 single segment
        Ether(src="d8:1f:12:00:00:01", dst="00:03:93:00:00:01")
        / IPv6(src="fd00::50", dst="2001:db8::20")
        / TCP(sport=54201, dport=6667, seq=10, flags="PA")
        / Raw(load=b"PASS " + secret.encode() + b"\r\n"),
    ]
    pcap = tmp_path / "irc_auth.pcap"
    wrpcap(str(pcap), pkts)

    col = from_pcap(str(pcap), Collector(device_ips=["192.168.0.50"]))
    devices = build_devices(col)
    dev = next(d for d in devices if d.ip == "192.168.0.50")
    raw_json = json.dumps(to_dict(dev))
    assert secret not in raw_json
    assert any("IRC password" in f["detail"] for f in dev.findings if f["severity"] == "high")
    assert not any("FTP password" in f["detail"] for f in dev.findings)
