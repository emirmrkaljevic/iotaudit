"""WiZ and Sonos device profiles."""

from iotaudit.devicetype import identify_device_type
from iotaudit.models import Destination, Device
from iotaudit.profiles import is_expected, load_profiles, match_profile

NEW = {"wiz-light", "sonos"}


def _device(vendor=None, hostname=None, domains=()):
    dev = Device(ip="192.0.2.70", vendor=vendor, hostname=hostname)
    for i, name in enumerate(domains):
        dest_ip = f"203.0.113.{40 + i}"
        d = Destination(ip=dest_ip, ports={443}, encrypted=True, bytes_out=4000)
        d.domains.add(name)
        dev.destinations[dest_ip] = d
        dev.dns_queries.add(name)
    return dev


def _match(**kw):
    prof = match_profile(_device(**kw), load_profiles())
    return prof and prof["id"]


def test_wiz_and_sonos_profiles_load():
    assert NEW <= {p["id"] for p in load_profiles()}


def test_wiz_matches_wiz_world_and_wizconnected():
    assert _match(domains=["eu.mqtt.wiz.world"]) == "wiz-light"
    assert _match(domains=["api.pro.wizconnected.com"]) == "wiz-light"
    prof = match_profile(_device(domains=["mqtt.wiz.world"]), load_profiles())
    assert 8883 in prof["expected_ports"]
    assert 38899 in prof["expected_ports"]
    assert is_expected(["ntp.wiz.world"], prof) is True
    # a Signify Hue bridge must keep the Hue profile
    assert _match(domains=["discovery.meethue.com"]) == "philips-hue-bridge"


def test_sonos_matches_sonos_com_not_spotify_alone():
    assert _match(domains=["api.ws.sonos.com"]) == "sonos"
    assert _match(domains=["update-player.sonos.com"]) == "sonos"
    assert _match(domains=["apresolve.spotify.com"]) != "sonos"
    prof = match_profile(_device(domains=["api.sonos.com"]), load_profiles())
    assert 1400 in prof["expected_ports"]
    assert is_expected(["api.ws.sonos.com"], prof) is True


def test_wiz_and_sonos_do_not_attach_on_generic_traffic():
    for domains in (["pool.ntp.org"], ["s3.amazonaws.com"], ["example.org"]):
        assert _match(domains=domains) not in NEW


def test_device_type_guess_for_wiz_and_sonos():
    assert identify_device_type(domains=["eu.mqtt.wiz.world"])["type"] == "plug/bulb"
    assert identify_device_type(domains=["api.ws.sonos.com"])["type"] == "speaker"
    # label boundary: wizard.world is not wiz.world
    assert identify_device_type(domains=["www.wizard.world"])["type"] is None
