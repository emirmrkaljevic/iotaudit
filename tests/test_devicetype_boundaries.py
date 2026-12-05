"""Device type hints match whole domain labels and hostname words, not any substring."""

from iotaudit.devicetype import identify_device_type


def _type(**kw):
    return identify_device_type(**kw)["type"]


def test_dotted_domain_needle_needs_label_boundary():
    # "ring.com" used to match monitoring.com and call the device a camera
    assert _type(domains=["status.monitoring.com"]) is None
    assert _type(domains=["api.honest.com"]) is None
    assert _type(domains=["fw.ring.com"]) == "camera"
    assert _type(domains=["ring.com"]) == "camera"
    assert _type(domains=["frontdoor.nest.com"]) == "camera"
    assert _type(domains=["api.roku.com"]) == "tv"
    assert _type(domains=["avs.echo.amazon.dev"]) == "speaker"


def test_brand_needle_without_dot_still_matches_inside_a_label():
    assert _type(domains=["a1.tuyaeu.com"]) == "plug/bulb"
    assert _type(domains=["us.wyzecam.com"]) == "camera"


def test_ubuntu_traffic_is_not_a_printer():
    # the old " cano" needle matched canonical.com
    names = ["connectivity-check.ubuntu.com", "esm.canonical.com", "api.snapcraft.io"]
    assert _type(domains=names) is None
    assert _type(domains=["gdlp01.canon.com"]) == "printer"


def test_wiz_bulb_domain_is_recognised():
    assert _type(domains=["api.wizconnected.com"]) == "plug/bulb"


def test_short_hostname_needles_need_a_word_start():
    assert _type(hostname="jonas-laptop") is None
    assert _type(hostname="dynasty-pc") is None
    assert _type(hostname="techo-box") is None
    assert _type(hostname="nas01") == "nas"
    assert _type(hostname="ds-nas") == "nas"
    assert _type(hostname="Echo-Dot-AB12") == "speaker"
    assert _type(hostname="Livingroom-iPad") == "phone/tablet"


def test_long_hostname_needles_still_match_anywhere():
    assert _type(hostname="JohnsiPhone") == "phone/tablet"
    assert _type(hostname="mychromecast") == "tv"
