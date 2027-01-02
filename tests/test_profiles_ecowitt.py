"""Ecowitt weather station gateway profile and its typical uploads."""

from __future__ import annotations

import ipaddress

import pytest
from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether
from scapy.packet import Raw

from iotaudit import capture
from iotaudit.analyze import build_devices
from iotaudit.capture import Collector
from iotaudit.models import Destination, Device
from iotaudit.profiles import is_expected, load_profiles, match_profile

DEV = "192.0.2.83"
WU = "203.0.113.151"
ECOWITT = "203.0.113.152"


@pytest.fixture(autouse=True)
def _cloud_is_public(monkeypatch):
    real = capture.is_private
    test_net = ipaddress.ip_network("203.0.113.0/24")
    monkeypatch.setattr(capture, "is_private",
                        lambda ip: real(ip) and ipaddress.ip_address(ip) not in test_net)


def _device(hostname=None, domains=()):
    dev = Device(ip=DEV, hostname=hostname)
    for i, name in enumerate(domains):
        dest_ip = f"203.0.113.{160 + i}"
        d = Destination(ip=dest_ip, ports={80}, encrypted=False, bytes_out=900)
        d.domains.add(name)
        dev.destinations[dest_ip] = d
        dev.dns_queries.add(name)
    return dev


def _match(**kw):
    prof = match_profile(_device(**kw), load_profiles())
    return prof and prof["id"]


def _send(col: Collector, dst: str, payload: bytes, sport: int) -> None:
    col.add(Ether(src="02:00:00:00:00:83") / IP(src=DEV, dst=dst)
            / TCP(sport=sport, dport=80, seq=1, flags="PA") / Raw(payload))


def test_ecowitt_profile_loads():
    assert "ecowitt-weather" in {p["id"] for p in load_profiles()}


def test_ecowitt_matches_cloud_or_model_hostname():
    assert _match(domains=["api.ecowitt.net"]) == "ecowitt-weather"
    assert _match(hostname="GW1100B-WIFI1A2B") == "ecowitt-weather"
    assert _match(hostname="gw2000a-wifi0001") == "ecowitt-weather"
    assert _match(domains=["www.notecowitt.net"]) != "ecowitt-weather"
    # Weather Underground alone is any station or app, not an Ecowitt gateway.
    assert _match(domains=["rtupdate.wunderground.com"]) != "ecowitt-weather"


def test_ecowitt_expected_uploads_and_ports():
    prof = match_profile(_device(domains=["api.ecowitt.net"]), load_profiles())
    assert {80, 443, 123, 45000} <= set(prof["expected_ports"])
    for host in ("rtupdate.wunderground.com", "api.weathercloud.net", "wow.metoffice.gov.uk"):
        assert is_expected([host], prof) is True, host
    assert is_expected(["collector.example.net"], prof) is False


def test_weather_underground_station_key_over_http_is_flagged():
    col = Collector([DEV])
    _send(col, WU, b"GET /weatherstation/updateweatherstation.php?ID=KXXTEST1&PASSWORD=stationkey"
                   b"&dateutc=now&tempf=41.2&action=updateraw HTTP/1.1\r\n"
                   b"Host: rtupdate.wunderground.com\r\n\r\n", 50100)
    devs = build_devices(col)
    dev = next(d for d in devs if d.ip == DEV)
    creds = [f for f in dev.findings if f["title"] == "Credentials sent unencrypted"]
    assert creds, dev.findings


def test_ecowitt_passkey_upload_is_not_a_password():
    col = Collector([DEV])
    body = b"PASSKEY=0123456789ABCDEF0123456789ABCDEF&stationtype=GW1100B_V2.3.1&tempf=41.2"
    _send(col, ECOWITT, b"POST /data/report/ HTTP/1.1\r\nHost: api.ecowitt.net\r\n"
                        b"Content-Type: application/x-www-form-urlencoded\r\n"
                        b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body, 50101)
    devs = build_devices(col)
    dev = next(d for d in devs if d.ip == DEV)
    assert not [f for f in dev.findings if f["title"] == "Credentials sent unencrypted"]
    assert dev.profile == "Ecowitt weather station gateway or console"
