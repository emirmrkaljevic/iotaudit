"""Evidence-based device-type identification (camera, plug/bulb, TV, speaker, robot vacuum,
printer, NAS, ...).

Every signal names its source, and confidence comes from how much *independent* evidence agrees.
One weak signal (an OUI, or a single generic port) never gives more than "low". You get "high"
only when two or more independent sources agree, or one source is close to conclusive
(e.g. mDNS ``_ipp``, an RTSP port, a robot-vacuum vendor's cloud domain).

Works on whatever evidence is available: LAN-scan facts (open ports, mDNS, SSDP, hostname, OUI)
and/or capture facts (the DNS names / SNI the device contacted and the destination ports).
"""

from __future__ import annotations

import re

TYPES = ("camera", "plug/bulb", "tv", "speaker", "robot-vacuum", "printer", "nas",
         "phone/tablet", "computer", "hub/bridge", "sensor")

LABELS = {
    "camera": "IP camera / video doorbell",
    "plug/bulb": "Smart plug / bulb / switch",
    "tv": "Smart TV / streaming device",
    "speaker": "Smart speaker / audio",
    "robot-vacuum": "Robot vacuum",
    "printer": "Network printer",
    "nas": "NAS / file server",
    "phone/tablet": "Phone / tablet",
    "computer": "Computer",
    "hub/bridge": "Smart-home hub / bridge",
    "sensor": "Thermostat / weather station / sensor",
}

# weight: 3 = close to conclusive, 2 = strong, 1 = weak hint.

# Open TCP ports observed ON the device (LAN scan / nmap).
PORT_SIGNALS: dict[int, list[tuple[str, int]]] = {
    554: [("camera", 3)], 8554: [("camera", 2)], 8899: [("camera", 2)],
    37777: [("camera", 3)], 34567: [("camera", 2)],
    631: [("printer", 3)], 9100: [("printer", 3)], 515: [("printer", 2)],
    8008: [("tv", 2)], 8009: [("tv", 3)], 8001: [("tv", 2)], 9197: [("tv", 2)],
    7000: [("speaker", 2), ("tv", 1)], 7001: [("speaker", 1)],
    5000: [("nas", 2)], 5001: [("nas", 2)], 445: [("nas", 2), ("computer", 1)],
    139: [("nas", 1), ("computer", 1)], 548: [("nas", 2)], 2049: [("nas", 2)],
    111: [("nas", 1)],
    54321: [("plug/bulb", 1), ("robot-vacuum", 1)],
    6668: [("plug/bulb", 1)],
    62078: [("phone/tablet", 3)],
    45000: [("sensor", 2)],  # Ecowitt gateway local API
}

# Destination ports the device CONNECTED OUT to during a capture (weaker than listening ports).
DEST_PORT_SIGNALS: dict[int, list[tuple[str, int]]] = {
    8883: [],  # MQTT-over-TLS is generic IoT; no single type
    1883: [],
}

# mDNS service key (without leading underscore) -> type.
MDNS_SIGNALS: dict[str, list[tuple[str, int]]] = {
    "ipp": [("printer", 3)], "printer": [("printer", 3)], "pdl-datastream": [("printer", 3)],
    "scanner": [("printer", 2)], "uscan": [("printer", 2)], "uscans": [("printer", 2)],
    "googlecast": [("tv", 2), ("speaker", 1)], "androidtvremote2": [("tv", 3)],
    "airplay": [("tv", 1), ("speaker", 1)], "raop": [("speaker", 3)],
    "spotify-connect": [("speaker", 3)], "sonos": [("speaker", 3)],
    "smb": [("nas", 2)], "afpovertcp": [("nas", 3)], "adisk": [("nas", 2)],
    "nfs": [("nas", 2)], "ssh": [("computer", 1)], "sftp-ssh": [("computer", 1)],
    "hap": [("hub/bridge", 1)], "homekit": [("hub/bridge", 1)],
    "hue": [("hub/bridge", 3)], "matter": [("hub/bridge", 2)], "matterc": [("hub/bridge", 2)],
    "miio": [("plug/bulb", 1), ("robot-vacuum", 1)],
    "nanoleafapi": [("plug/bulb", 3)], "nanoleafms": [("plug/bulb", 3)],
    "axis-video": [("camera", 3)], "rtsp": [("camera", 3)], "dahua": [("camera", 3)],
}

# Needle in a DNS name / TLS SNI the device talked to -> type. Lowercased match. A needle
# without a dot (a brand such as "tuya") matches anywhere in the name. A needle with a dot
# ("ring.com", "echo.amazon") must cover whole labels, so "ring.com" matches api.ring.com
# but not monitoring.com, and "nest.com" does not match honest.com.
DOMAIN_SIGNALS: list[tuple[str, str, int]] = [
    # cameras / doorbells
    ("dahua", "camera", 3), ("hikvision", "camera", 3), ("hik-connect", "camera", 3),
    ("ezvizlife", "camera", 3), ("ezviz", "camera", 3), ("wyze", "camera", 3),
    ("easy4ip", "camera", 3), ("imoulife", "camera", 3),
    ("ring.com", "camera", 3), ("blinkforhome", "camera", 3), ("eufylife", "camera", 2),
    ("reolink", "camera", 3), ("amcrest", "camera", 3), ("tplinkcloud", "plug/bulb", 1),
    ("ipcam", "camera", 2), ("nest.com", "camera", 2), ("dropcam", "camera", 3),
    ("immedia-semi", "camera", 3), ("arlo.com", "camera", 3), ("arlo.netgear.com", "camera", 3),
    # robot vacuums
    ("roborock", "robot-vacuum", 3), ("irobot", "robot-vacuum", 3), ("neato", "robot-vacuum", 3),
    ("ecovacs", "robot-vacuum", 3), ("ecouser", "robot-vacuum", 3), ("roidmi", "robot-vacuum", 2),
    ("dreame", "robot-vacuum", 2), ("viomi", "robot-vacuum", 2),
    # TVs / streamers
    ("samsungcloudsolution", "tv", 2), ("samsungotn", "tv", 2), ("samsungtv", "tv", 3),
    ("lgtvsdp", "tv", 3), ("lgtvcommon", "tv", 3), ("lgsmartplatform", "tv", 2),
    ("roku.com", "tv", 3), ("rokutime", "tv", 3), ("vizio", "tv", 3),
    ("tcljd", "tv", 2), ("whaleycloud", "tv", 2), ("tdatemilk", "tv", 2),
    ("netflix", "tv", 1), ("hulu", "tv", 1),
    # speakers
    ("sonos.com", "speaker", 3), ("spotify", "speaker", 1), ("echo.amazon", "speaker", 2),
    ("alexa", "speaker", 2), ("sonos", "speaker", 2), ("bose", "speaker", 2),
    # printers
    ("hpeprint", "printer", 3), ("hpconnected", "printer", 3), ("eprintcenter", "printer", 3),
    ("brother.com", "printer", 2), ("epsonconnect", "printer", 3), ("canon.com", "printer", 1),
    ("printer", "printer", 1),
    # NAS
    ("synology", "nas", 3), ("quickconnect", "nas", 3), ("qnap", "nas", 3),
    ("myqnapcloud", "nas", 3), ("wd2go", "nas", 2), ("mycloud", "nas", 2),
    # plugs / bulbs / generic smart home clouds
    ("tuya", "plug/bulb", 1), ("iotbing", "plug/bulb", 1), ("tplinkra", "plug/bulb", 1),
    ("kasa", "plug/bulb", 2), ("meross", "plug/bulb", 2), ("gosund", "plug/bulb", 2),
    ("lifx", "plug/bulb", 3), ("yeelight", "plug/bulb", 2), ("wizconnected", "plug/bulb", 3),
    ("wiz.world", "plug/bulb", 3),
    ("shelly", "plug/bulb", 2), ("sonoff", "plug/bulb", 2), ("ewelink", "plug/bulb", 2),
    ("govee", "plug/bulb", 2), ("nanoleaf", "plug/bulb", 3),
    # hubs / bridges
    ("meethue", "hub/bridge", 3), ("hue.com", "hub/bridge", 2), ("smartthings", "hub/bridge", 2),
    ("home.nest", "hub/bridge", 1), ("aqara", "hub/bridge", 2), ("deconz", "hub/bridge", 2),
    ("switch-bot", "hub/bridge", 3), ("home-assistant.io", "hub/bridge", 3),
    # thermostats, weather stations, scales and other sensors
    ("ecobee.com", "sensor", 3), ("tado.com", "sensor", 3), ("ecowitt.net", "sensor", 3),
    ("ambientweather.net", "sensor", 3), ("weatherlink.com", "sensor", 2),
    ("netatmo.net", "sensor", 2), ("withings.net", "sensor", 2),
]

# OUI vendor substring -> type (always weak; vendor alone never asserts a product).
VENDOR_SIGNALS: list[tuple[str, str, int]] = [
    ("hangzhou hikvision", "camera", 2), ("dahua", "camera", 2), ("axis communications", "camera", 2),
    ("amcrest", "camera", 2), ("reolink", "camera", 2), ("wyze", "camera", 2),
    ("roborock", "robot-vacuum", 2), ("irobot", "robot-vacuum", 2), ("ecovacs", "robot-vacuum", 2),
    ("sonos", "speaker", 2), ("bose", "speaker", 2), ("sony", "tv", 1),
    ("roku", "tv", 2), ("vizio", "tv", 2), ("samsung", "tv", 1),
    ("hewlett packard", "printer", 1), ("hp inc", "printer", 1), ("brother", "printer", 1),
    ("seiko epson", "printer", 1), ("canon", "printer", 1),
    ("synology", "nas", 3), ("qnap", "nas", 3), ("western digital", "nas", 2),
    ("tp-link", "plug/bulb", 1), ("espressif", "plug/bulb", 1), ("tuya", "plug/bulb", 1),
    ("signify", "hub/bridge", 2), ("philips lighting", "hub/bridge", 2),
    ("apple", "phone/tablet", 1), ("google", "speaker", 1),
    ("ecobee", "sensor", 2), ("netatmo", "sensor", 1), ("withings", "sensor", 2),
]

HOSTNAME_SIGNALS: list[tuple[str, str, int]] = [
    ("iphone", "phone/tablet", 3), ("ipad", "phone/tablet", 3), ("android", "phone/tablet", 2),
    ("macbook", "computer", 3), ("imac", "computer", 2), ("desktop-", "computer", 2),
    ("printer", "printer", 2), ("camera", "camera", 2), ("roborock", "robot-vacuum", 3),
    ("synology", "nas", 3), ("diskstation", "nas", 3), ("nas", "nas", 2),
    ("chromecast", "tv", 3), ("roku", "tv", 3), ("firetv", "tv", 3), ("appletv", "tv", 3),
    ("sonos", "speaker", 3), ("echo", "speaker", 2),
    ("gw1000", "sensor", 3), ("gw1100", "sensor", 3), ("gw2000", "sensor", 3), ("gw3000", "sensor", 3),
]


def _domain_hit(needle: str, name: str) -> bool:
    if "." not in needle:
        return needle in name
    start = name.find(needle)
    while start != -1:
        end = start + len(needle)
        if (start == 0 or name[start - 1] == ".") and (end == len(name) or name[end] == "."):
            return True
        start = name.find(needle, start + 1)
    return False


def _hostname_hit(needle: str, hostname: str) -> bool:
    """Long needles match anywhere. Short ones ("nas", "echo", "ipad") must start a
    word of the hostname, so jonas-laptop is not a NAS and techo-pc is not a speaker."""
    if len(needle) > 4:
        return needle in hostname
    return any(tok.startswith(needle) for tok in re.split(r"[^a-z0-9]+", hostname))


_ECOWITT_GATEWAYS = frozenset({"gw1000", "gw1100", "gw2000", "gw3000"})


def _add(scores, sources, typ, weight, src):
    if weight <= 0:
        return
    scores[typ] = scores.get(typ, 0) + weight
    sources.setdefault(typ, set()).add(src)
    # a single strong signal is remembered so we can award "high" on its own
    if weight >= 3:
        sources.setdefault(typ, set()).add(f"{src}!strong")


def identify_device_type(
    open_ports=None,
    domains=None,
    mdns=None,
    vendor=None,
    hostname=None,
    dest_ports=None,
) -> dict:
    """Return {type, label, confidence, scores, evidence}. confidence in
    (high, medium, low, unknown). ``type`` is None when unknown."""
    scores: dict[str, int] = {}
    sources: dict[str, set] = {}
    evidence: list[str] = []

    for p in (open_ports or []):
        for typ, w in PORT_SIGNALS.get(p, []):
            _add(scores, sources, typ, w, "port")
            evidence.append(f"open port {p} -> {typ}")

    for p in (dest_ports or []):
        for typ, w in DEST_PORT_SIGNALS.get(p, []):
            _add(scores, sources, typ, w, "dest-port")

    for svc in (mdns or []):
        key = str(svc).lstrip("_").split(".")[0].lower()
        for typ, w in MDNS_SIGNALS.get(key, []):
            _add(scores, sources, typ, w, "mdns")
            evidence.append(f"mDNS _{key} -> {typ}")

    dl = [str(d).lower() for d in (domains or [])]
    for needle, typ, w in DOMAIN_SIGNALS:
        n = needle.strip()
        if any(_domain_hit(n, d) for d in dl):
            _add(scores, sources, typ, w, "domain")
            evidence.append(f"domain ~{n} -> {typ}")

    if vendor:
        vl = vendor.lower()
        for needle, typ, w in VENDOR_SIGNALS:
            if needle in vl:
                _add(scores, sources, typ, w, "oui")
                evidence.append(f"OUI {vendor} -> {typ}")

    if hostname:
        hl = hostname.lower()
        for needle, typ, w in HOSTNAME_SIGNALS:
            if needle in _ECOWITT_GATEWAYS:
                start = hl.strip()
                rest = start[len(needle):len(needle) + 1]
                hit = start.startswith(needle) and not rest.isdigit()
            else:
                hit = _hostname_hit(needle, hl)
            if hit:
                _add(scores, sources, typ, w, "hostname")
                evidence.append(f"hostname ~{needle} -> {typ}")

    if not scores:
        return {"type": None, "label": None, "confidence": "unknown",
                "scores": {}, "evidence": evidence}

    best = max(scores, key=lambda t: scores[t])
    srcs = sources.get(best, set())
    distinct = {s for s in srcs if not s.endswith("!strong")}
    has_strong = any(s.endswith("!strong") for s in srcs)

    if has_strong and len(distinct) >= 2:
        conf = "high"
    elif has_strong or len(distinct) >= 2:
        conf = "medium"
    else:
        conf = "low"
    # weak OUI/dest-port-only evidence stays low
    if distinct <= {"oui"} and not has_strong:
        conf = "low"

    return {"type": best, "label": LABELS.get(best, best), "confidence": conf,
            "scores": dict(sorted(scores.items(), key=lambda kv: -kv[1])),
            "evidence": evidence}


def type_from_report(device: dict) -> dict:
    """Infer device type from a serialized capture report (analyze.to_dict output)."""
    domains: list[str] = list(device.get("dns_queries") or [])
    dest_ports: set[int] = set()
    for d in device.get("destinations") or []:
        domains.extend(d.get("domains") or [])
        dest_ports.update(d.get("ports") or [])
    open_ports = [p.get("port") for p in (device.get("open_ports") or []) if p.get("port")]
    return identify_device_type(
        open_ports=open_ports,
        domains=domains,
        mdns=device.get("mdns_services"),
        vendor=device.get("vendor"),
        hostname=device.get("hostname"),
        dest_ports=dest_ports,
    )
