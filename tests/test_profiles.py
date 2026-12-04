"""Bundled device profiles and hostname matching."""

from iotaudit.analyze import build_devices, to_dict
from iotaudit.capture import Collector
from iotaudit.models import Destination, Device, Flow
from iotaudit.profiles import is_expected, load_profiles, match_profile


def _ids():
    return {p["id"] for p in load_profiles()}


def test_new_profiles_load():
    ids = _ids()
    assert "ring-doorbell" in ids
    assert "philips-hue-bridge" in ids
    assert "shelly" in ids
    assert "sonoff-ewelink" in ids
    # existing profiles still present
    assert "tuya-generic" in ids
    assert "xiaomi-miio" in ids


def _device(ip="192.0.2.50", vendor=None, hostname=None, domains=()):
    dev = Device(ip=ip, vendor=vendor, hostname=hostname)
    for i, name in enumerate(domains):
        dest_ip = f"203.0.113.{10 + i}"
        d = Destination(ip=dest_ip, ports={443}, encrypted=True, bytes_out=4000)
        d.domains.add(name)
        dev.destinations[dest_ip] = d
        dev.dns_queries.add(name)
    return dev


def test_ring_matches_ring_com_not_generic_amazon():
    profiles = load_profiles()
    ring = match_profile(_device(domains=["api.ring.com"]), profiles)
    assert ring and ring["id"] == "ring-doorbell"
    assert is_expected(["fw.ring.com"], ring) is True
    assert is_expected(["s3.amazonaws.com"], ring) is True
    assert is_expected(["tracker.example.com"], ring) is False
    # Amazon cloud alone must not attach the Ring profile
    amazon = match_profile(_device(vendor="Amazon Technologies", domains=["s3.amazonaws.com"]), profiles)
    assert amazon is None or amazon["id"] != "ring-doorbell"


def test_hue_matches_domain_or_hostname_not_signify_vendor_alone():
    profiles = load_profiles()
    by_dns = match_profile(_device(domains=["discovery.meethue.com"]), profiles)
    assert by_dns and by_dns["id"] == "philips-hue-bridge"
    by_name = match_profile(_device(hostname="Hue-Bridge-1A2B3C"), profiles)
    assert by_name and by_name["id"] == "philips-hue-bridge"
    vendor_only = match_profile(_device(vendor="Signify B.V."), profiles)
    assert vendor_only is None or vendor_only["id"] != "philips-hue-bridge"
    assert is_expected(["api.meethue.com"], by_dns) is True
    assert is_expected(["wizconnected.com"], by_dns) is False


def test_shelly_matches_hostname_without_cloud():
    profiles = load_profiles()
    # Cloud can be disabled; the default hostname is still distinctive.
    prof = match_profile(_device(hostname="shellyplus1-aabbcc"), profiles)
    assert prof and prof["id"] == "shelly"
    by_vendor = match_profile(_device(vendor="Shelly Europe"), profiles)
    assert by_vendor and by_vendor["id"] == "shelly"
    by_dns = match_profile(_device(domains=["api.shelly.cloud"]), profiles)
    assert by_dns and by_dns["id"] == "shelly"


def test_sonoff_does_not_steal_tuya():
    profiles = load_profiles()
    tuya = match_profile(_device(vendor="Tuya Smart", domains=["m2.tuyaeu.com"]), profiles)
    assert tuya and tuya["id"] == "tuya-generic"
    sonoff = match_profile(_device(vendor="SHENZHEN Coolkit Technology", domains=["eu-dispa.ewelink.cc"]), profiles)
    assert sonoff and sonoff["id"] == "sonoff-ewelink"
    # Espressif vendor with no eWeLink/Tuya domain is not labelled Sonoff
    espressif = match_profile(_device(vendor="Espressif"), profiles)
    assert espressif is None or espressif["id"] != "sonoff-ewelink"


def _collect(ip, mac, queries, flows, hostname=None):
    col = Collector([ip])
    if mac:
        col.macs[ip] = mac
    col.queries[ip] = set(queries)
    known = []
    if hostname:
        known.append({"ip": ip, "mac": mac, "hostname": hostname})
    for dst, port, domain, tls in flows:
        if domain:
            col.dns[dst] = {domain}
        col.flows[(ip, dst, port, "tcp")] = Flow(
            ip, dst, port, "tcp", bytes=8000, packets=20, tls=tls
        )
    devs = build_devices(col, known_devices=known or None)
    return to_dict(devs[0])


def test_ring_report_flags_unexpected_destination():
    d = _collect(
        "192.0.2.50",
        "02:00:00:00:00:11",
        {"api.ring.com", "ads.example.com"},
        [
            ("203.0.113.10", 443, "api.ring.com", True),
            ("203.0.113.20", 443, "ads.example.com", True),
        ],
    )
    assert d["profile"] and "Ring" in d["profile"]
    dests = {x["ip"]: x for x in d["destinations"]}
    assert dests["203.0.113.10"]["expected"] is True
    assert dests["203.0.113.20"]["expected"] is False
    assert any("not in device profile" in f["title"] for f in d["findings"])


def test_shelly_report_matches_hostname_when_cloud_is_off():
    d = _collect(
        "192.0.2.60",
        "02:00:00:00:00:12",
        {"pool.ntp.org"},
        [("203.0.113.123", 123, "pool.ntp.org", False)],
        hostname="shellyplus1-aabbcc",
    )
    assert d["profile"] and "Shelly" in d["profile"]
    assert d["hostname"] == "shellyplus1-aabbcc"


def test_tplink_wyze_eufy_profiles_load_and_match():
    profiles = load_profiles()
    ids = {p["id"] for p in profiles}
    assert {"tplink-kasa-tapo", "wyze-camera", "eufy-security"} <= ids

    tp = match_profile(_device(domains=["n-devs.tplinkcloud.com"]), profiles)
    assert tp and tp["id"] == "tplink-kasa-tapo"
    assert is_expected(["aps1-security.iot.i.tplinknbu.com"], tp) is True
    assert is_expected(["tracker.example.com"], tp) is False

    wyze = match_profile(_device(domains=["api.wyzecam.com"]), profiles)
    assert wyze and wyze["id"] == "wyze-camera"
    assert is_expected(["m1.iotcplatform.com"], wyze) is True

    eufy = match_profile(_device(domains=["security-app.eufylife.com"]), profiles)
    assert eufy and eufy["id"] == "eufy-security"


def test_tplink_vendor_alone_does_not_attach_profile():
    profiles = load_profiles()
    prof = match_profile(_device(vendor="TP-LINK TECHNOLOGIES CO.,LTD.", domains=["example.org"]), profiles)
    assert not prof or prof["id"] != "tplink-kasa-tapo"


def test_generic_amazon_does_not_attach_wyze_or_eufy():
    profiles = load_profiles()
    prof = match_profile(_device(domains=["s3.amazonaws.com"]), profiles)
    assert not prof or prof["id"] not in {"wyze-camera", "eufy-security", "ring-doorbell"}


def test_wyze_matches_hostname_without_cloud():
    prof = match_profile(_device(hostname="WYZE_CAKP2JFUS", domains=[]), load_profiles())
    assert prof and prof["id"] == "wyze-camera"


def test_meross_roborock_ecovacs_reolink_profiles_match_cloud_domain():
    profiles = load_profiles()
    ids = {p["id"] for p in profiles}
    assert {"meross", "roborock", "ecovacs-deebot", "reolink-camera"} <= ids

    meross = match_profile(_device(domains=["mqtt-eu.meross.com"]), profiles)
    assert meross and meross["id"] == "meross"
    assert is_expected(["iot.meross.com"], meross) is True
    assert is_expected(["tracker.example.com"], meross) is False

    rr = match_profile(_device(domains=["mqtt-eu.roborock.com"]), profiles)
    assert rr and rr["id"] == "roborock"
    assert is_expected(["euiot.roborock.com"], rr) is True

    eco = match_profile(_device(domains=["jmq-ngiot-eu.dc.ww.ecouser.net"]), profiles)
    assert eco and eco["id"] == "ecovacs-deebot"
    assert is_expected(["eco-eu-api.ecovacs.com", "lb-eu.ecovacs.net"], eco) is True

    reo = match_profile(_device(domains=["p2p3.reolink.com"]), profiles)
    assert reo and reo["id"] == "reolink-camera"
    assert is_expected(["home-cdn.reolink.us"], reo) is True
    assert is_expected(["s3.amazonaws.com"], reo) is False


def test_new_vendor_profiles_do_not_attach_on_generic_cloud():
    profiles = load_profiles()
    new = {"meross", "roborock", "ecovacs-deebot", "reolink-camera"}
    for domains in (["s3.amazonaws.com"], ["pool.ntp.org"], ["example.org"]):
        prof = match_profile(_device(vendor="Espressif Inc.", domains=domains), profiles)
        assert not prof or prof["id"] not in new


def test_old_roborock_on_xiaomi_cloud_keeps_xiaomi_profile():
    prof = match_profile(_device(vendor="Xiaomi Communications", domains=["ot.io.mi.com"]), load_profiles())
    assert prof and prof["id"] == "xiaomi-miio"


def test_profile_tie_prefers_distinguishing_evidence_then_generic():
    profiles = load_profiles()
    assert [p["id"] for p in profiles] == [p["id"] for p in load_profiles()]
    # Tuya cloud only: the IMIPAW profile lists the same entries, so the generic profile wins
    cases = (("Tuya Smart", ["m2.tuyaeu.com"]), ("Tuya Smart", []), ("Espressif Inc.", ["a1.tuyaus.com"]))
    for vendor, domains in cases:
        prof = match_profile(_device(vendor=vendor, domains=domains), profiles)
        assert prof and prof["id"] == "tuya-generic", (vendor, domains)
    # smart321.com is IMIPAW evidence the generic profile does not list, so the feeder profile wins
    feeder = match_profile(_device(vendor="Tuya Smart", domains=["m2.tuyaeu.com", "www.smart321.com"]), profiles)
    assert feeder and feeder["id"] == "imipaw-pettech-feeder"
    # iotbing.com still wins for a Tuya-module device on the iotbing cloud
    bing = match_profile(_device(vendor="Tuya Smart", domains=["api.iotbing.com", "m2.tuyaeu.com"]), profiles)
    assert bing and bing["id"] == "iotbing-cloud"


def test_profile_tie_does_not_depend_on_file_order():
    profiles = load_profiles()
    devices = [
        _device(vendor="Tuya Smart", domains=["m2.tuyaeu.com"]),
        _device(vendor="Espressif Inc."),
        _device(vendor="Tuya Smart", domains=["m2.tuyaeu.com", "www.smart321.com"]),
    ]
    for dev in devices:
        forward = match_profile(dev, profiles)
        backward = match_profile(dev, list(reversed(profiles)))
        assert forward and backward and forward["id"] == backward["id"]
    # two brand profiles with the same evidence fall back to the lowest id
    a = {"id": "brand-b", "match": {"domains": ["example-cloud.com"]}}
    b = {"id": "brand-a", "match": {"domains": ["example-cloud.com"]}}
    dev = _device(domains=["api.example-cloud.com"])
    assert match_profile(dev, [a, b])["id"] == match_profile(dev, [b, a])["id"] == "brand-a"
