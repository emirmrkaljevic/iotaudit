"""Amazon Echo and Alexa device profile."""

from iotaudit.models import Destination, Device
from iotaudit.profiles import is_expected, load_profiles, match_profile


def _device(vendor=None, domains=()):
    dev = Device(ip="192.0.2.81", vendor=vendor)
    for i, name in enumerate(domains):
        dest_ip = f"203.0.113.{120 + i}"
        d = Destination(ip=dest_ip, ports={443}, encrypted=True, bytes_out=3000)
        d.domains.add(name)
        dev.destinations[dest_ip] = d
        dev.dns_queries.add(name)
    return dev


def _profile(**kw):
    return match_profile(_device(**kw), load_profiles())


def _match(**kw):
    prof = _profile(**kw)
    return prof and prof["id"]


def test_echo_profile_loads():
    assert "amazon-echo" in {p["id"] for p in load_profiles()}


def test_echo_matches_each_regional_voice_endpoint():
    for host in ("avs-alexa-na.amazon.com", "avs-alexa-eu.amazon.com", "avs-alexa-fe.amazon.com",
                 "alexa.na.gateway.devices.a2z.com", "alexa.eu.gateway.devices.a2z.com",
                 "alexa.fe.gateway.devices.a2z.com"):
        assert _match(domains=[host]) == "amazon-echo", host


def test_echo_expected_destinations():
    prof = _profile(domains=["avs-alexa-eu.amazon.com", "api.amazonalexa.com"])
    assert set(prof["expected_ports"]) == {443, 123}
    assert is_expected(["api.amazonalexa.com"], prof) is True
    assert is_expected(["d1example.cloudfront.net"], prof) is True
    assert is_expected(["pool.ntp.org"], prof) is True
    assert is_expected(["tracker.example.net"], prof) is False


def test_generic_amazon_or_vendor_does_not_attach_echo():
    assert _match(vendor="Amazon Technologies") != "amazon-echo"
    assert _match(domains=["www.amazon.com", "s3.amazonaws.com"]) != "amazon-echo"
    assert _match(domains=["api.amazonalexa.com"]) != "amazon-echo"
    assert _match(domains=["fw.devices.a2z.com"]) != "amazon-echo"


def test_ring_and_blink_keep_their_profiles_with_amazon_vendor():
    assert _match(vendor="Amazon Technologies", domains=["api.ring.com"]) == "ring-doorbell"
    assert _match(vendor="Amazon Technologies", domains=["rest-prod.immedia-semi.com"]) == "blink-camera"
