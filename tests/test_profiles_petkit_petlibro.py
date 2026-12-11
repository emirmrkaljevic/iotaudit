"""PETKIT and PETLIBRO pet feeder profiles."""

from iotaudit.models import Destination, Device
from iotaudit.profiles import is_expected, load_profiles, match_profile

NEW = {"petkit-feeder", "petlibro-feeder"}


def _device(vendor=None, domains=()):
    dev = Device(ip="192.0.2.74", vendor=vendor)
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


def test_new_profiles_load_with_ids_and_notes():
    profiles = {p["id"]: p for p in load_profiles()}
    assert NEW <= set(profiles)
    for pid in NEW:
        assert profiles[pid]["notes"].strip() and profiles[pid]["expected_ports"]


def test_petkit_matches_its_api_hosts():
    for host in ("api.eu-pet.com", "api-eu.petkt.com"):
        assert _match(domains=[host]) == "petkit-feeder"
    prof = _profile(domains=["api.eu-pet.com"])
    assert 80 in prof["expected_ports"]
    assert is_expected(["eu-central-prod.mqtt.iotgds.aliyuncs.com"], prof) is True
    assert is_expected(["pool.ntp.org"], prof) is True


def test_petkit_does_not_expect_all_of_aliyun():
    prof = _profile(domains=["api.eu-pet.com"])
    assert is_expected(["oss-cn-hangzhou.aliyuncs.com"], prof) is False
    assert is_expected(["tracker.example.net"], prof) is False


def test_petlibro_matches_and_expects_plain_mqtt_port():
    for host in ("mqtt.us.petlibro.com", "api.us.petlibro.com"):
        assert _match(domains=[host]) == "petlibro-feeder"
    prof = _profile(domains=["mqtt.us.petlibro.com"])
    assert 1883 in prof["expected_ports"]
    assert is_expected(["api.us.petlibro.com"], prof) is True
    assert is_expected(["tracker.example.net"], prof) is False


def test_lookalike_domains_attach_nothing():
    for host in ("notpetlibro.com", "petlibro.com.example.org", "xeu-pet.com", "mypetkt.com",
                 "pool.ntp.org", "s3.amazonaws.com", "www.google.com"):
        assert _match(domains=[host]) not in NEW


def test_tuya_feeders_keep_their_profiles():
    assert _match(domains=["a1.tuyaeu.com"]) not in NEW
    assert _match(domains=["smart321.com"]) == "imipaw-pettech-feeder"
