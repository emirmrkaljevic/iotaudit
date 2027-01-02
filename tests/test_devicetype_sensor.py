"""Thermostats, weather stations and scales get their own device type."""

from iotaudit.devicetype import LABELS, TYPES, identify_device_type


def _type(**kw):
    return identify_device_type(**kw)


def test_sensor_type_has_a_plain_label():
    assert "sensor" in TYPES
    assert LABELS["sensor"] == "Thermostat / weather station / sensor"


def test_thermostat_and_weather_clouds_are_sensors():
    for host in ("api.ecobee.com", "my.tado.com", "api.ecowitt.net", "rt2.ambientweather.net"):
        guess = _type(domains=[host])
        assert guess["type"] == "sensor", host
        assert guess["label"] == LABELS["sensor"]


def test_netatmo_or_withings_alone_is_a_sensor_but_not_conclusive():
    for host in ("app.netatmo.net", "scalews.withings.net"):
        guess = _type(domains=[host])
        assert guess["type"] == "sensor", host
        assert guess["confidence"] != "high"


def test_netatmo_camera_ports_still_win_over_the_sensor_hint():
    guess = _type(domains=["app.netatmo.net"], open_ports=[554])
    assert guess["type"] == "camera"


def test_ecowitt_gateway_from_hostname_and_local_api_port():
    guess = _type(hostname="GW1100B-WIFI1A2B", open_ports=[45000])
    assert guess["type"] == "sensor"
    assert guess["confidence"] == "high"


def test_tado_vendor_substring_is_not_used():
    # OUI vendor names such as "Computadores Modulares" contain "tado".
    guess = _type(vendor="COMPUTADORES MODULARES")
    assert guess["type"] != "sensor"


def test_sensor_domain_needles_cover_whole_labels():
    assert _type(domains=["api.notecobee.com"])["type"] != "sensor"
    assert _type(domains=["api.mytado.com"])["type"] != "sensor"
