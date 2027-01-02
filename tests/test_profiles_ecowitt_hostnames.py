"""Ecowitt gateway model names identify a device only at the start of its hostname."""

import pytest
import yaml

from iotaudit.devicetype import identify_device_type
from iotaudit.models import Device
from iotaudit.profiles import ProfileError, load_profiles, match_profile


def _match(hostname, domains=()):
    dev = Device(ip="192.0.2.83", hostname=hostname)
    dev.dns_queries.update(domains)
    prof = match_profile(dev, load_profiles())
    return prof and prof["id"]


@pytest.mark.parametrize("hostname", [
    "GW1000-WIFI0001", "GW1100B-WIFI1A2B", "gw2000a-wifi0001.local", "gw3000", "GW3000.local",
])
def test_gateway_hostname_matches(hostname):
    assert _match(hostname) == "ecowitt-weather"
    guess = identify_device_type(hostname=hostname)
    assert guess["type"] == "sensor"
    assert guess["confidence"] == "medium"


@pytest.mark.parametrize("hostname", [
    "backup-gw1100.local", "showgw1100-backup", "kitchen-gw2000.local", "gw20000.local",
])
def test_other_hostnames_do_not_match(hostname):
    assert _match(hostname) != "ecowitt-weather"
    assert identify_device_type(hostname=hostname)["type"] is None


def test_ecowitt_cloud_still_matches_renamed_device():
    assert _match("garden-weather.local", ["api.ecowitt.net"]) == "ecowitt-weather"
    assert identify_device_type(hostname="garden-weather.local", domains=["api.ecowitt.net"])["type"] == "sensor"


def _custom(tmp_path, data):
    (tmp_path / "custom.yaml").write_text(yaml.safe_dump(data), encoding="utf-8")
    return load_profiles(str(tmp_path))


def test_custom_profiles_keep_substring_matching(tmp_path):
    profiles = _custom(tmp_path, {"id": "ecowitt-weather", "name": "Custom weather device",
                                  "match": {"hostnames": ["gw1100"]}})
    dev = Device(ip="192.0.2.83", hostname="kitchen-gw1100.local")
    assert match_profile(dev, profiles)["name"] == "Custom weather device"


def test_custom_hostname_prefixes_are_validated(tmp_path):
    profiles = _custom(tmp_path, {"id": "custom", "match": {"hostname_prefixes": ["garden-"]}})
    dev = Device(ip="192.0.2.83", hostname="Garden-sensor.local")
    assert match_profile(dev, profiles)["id"] == "custom"
    dev.hostname = "my-garden-sensor.local"
    assert match_profile(dev, profiles) is None
    with pytest.raises(ProfileError, match="hostname_prefixes must be a list"):
        _custom(tmp_path, {"id": "custom", "match": {"hostname_prefixes": "garden-"}})


def test_shared_hostname_evidence_is_not_counted_as_distinct():
    dev = Device(ip="192.0.2.83", hostname="gw1100-test.local")
    profiles = [
        {"id": "a", "generic": True, "match": {"hostnames": ["gw1100"]}},
        {"id": "b", "match": {"hostname_prefixes": ["gw1100"]}},
    ]
    assert match_profile(dev, profiles)["id"] == "a"
