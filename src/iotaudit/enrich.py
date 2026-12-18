"""Offline enrichment: country (optional GeoLite2 .mmdb), organisation/vendor from domain,
MAC vendor (small built-in OUI table), tracker detection. No network calls, no telemetry."""

from __future__ import annotations

import os
import re

# Domain suffix -> organisation. Extend via profiles / PRs.
DOMAIN_ORGS = {
    "amazonaws.com": "Amazon AWS", "aws.amazon.com": "Amazon AWS",
    "cloudfront.net": "Amazon CloudFront",
    "googleapis.com": "Google", "google.com": "Google", "gstatic.com": "Google",
    "1e100.net": "Google", "azure.com": "Microsoft Azure", "microsoft.com": "Microsoft",
    "tuya.com": "Tuya", "tuyaeu.com": "Tuya", "tuyaus.com": "Tuya", "tuyacn.com": "Tuya",
    "aliyuncs.com": "Alibaba Cloud", "alibaba.com": "Alibaba", "xiaomi.com": "Xiaomi",
    "mi.com": "Xiaomi", "io.mi.com": "Xiaomi", "akamaiedge.net": "Akamai", "akamai.net": "Akamai",
    "cloudflare.com": "Cloudflare", "ntp.org": "NTP Pool", "apple.com": "Apple",
    "icloud.com": "Apple", "facebook.com": "Meta", "doubleclick.net": "Google Ads",
    "umeng.com": "Umeng (Alibaba analytics)", "bugly.qq.com": "Tencent Bugly", "qq.com": "Tencent",
    "iotbing.com": "iotbing (Tuya-associated cloud)",
}

TRACKERS = {
    "doubleclick.net", "google-analytics.com", "app-measurement.com", "umeng.com",
    "bugly.qq.com", "crashlytics.com", "branch.io", "adjust.com", "appsflyer.com",
    "graph.facebook.com", "segment.io", "mixpanel.com", "amplitude.com", "sentry.io",
}

OUI = {
    "d8:1f:12": "Tuya Smart", "10:d5:61": "Tuya Smart", "68:57:2d": "Tuya Smart",
    "50:ec:50": "Beijing Xiaomi", "64:90:c1": "Beijing Xiaomi", "78:11:dc": "Xiaomi",
    "24:0a:c4": "Espressif", "30:ae:a4": "Espressif", "84:f3:eb": "Espressif",
    "a4:cf:12": "Espressif", "ec:fa:bc": "Espressif", "b8:27:eb": "Raspberry Pi",
    "dc:a6:32": "Raspberry Pi", "f0:9f:c2": "Ubiquiti", "44:65:0d": "Amazon",
    "fc:65:de": "Amazon", "e8:ab:fa": "Shenzhen Reecam (cameras)", "9c:8e:cd": "Amcrest",
}

_MAC_SEP = re.compile(r"[:\-.]")


def normalize_mac(mac: str | None) -> str | None:
    """Return canonical aa:bb:cc:dd:ee:ff, or None if incomplete/invalid.
    Accepts macOS unpadded forms like '0:1a:2b:3:4:5' and hyphen/dot separators."""
    if not mac:
        return None
    raw = mac.strip().lower()
    if not raw or "incomplete" in raw or raw in ("(incomplete)", "none", "unknown"):
        return None
    parts = _MAC_SEP.split(raw)
    if len(parts) != 6:
        return None
    try:
        octets = [int(p, 16) for p in parts]
    except ValueError:
        return None
    if any(o < 0 or o > 255 for o in octets):
        return None
    return ":".join(f"{o:02x}" for o in octets)


def suffix_match(name: str, table) -> str | None:
    name = name.lower().rstrip(".")
    parts = name.split(".")
    for i in range(len(parts) - 1):
        cand = ".".join(parts[i:])
        if cand in table:
            return cand
    return None


# Hosting and CDN networks. A service name (often seen through a CNAME) says more
# about who the device talks to than the CDN edge it lands on.
HOSTING_ORGS = {
    "Amazon AWS", "Amazon CloudFront", "Akamai", "Cloudflare", "Microsoft Azure", "Alibaba Cloud",
}


def org_for(domains) -> str | None:
    hosting = None
    for d in sorted(domains):
        k = suffix_match(d, DOMAIN_ORGS)
        if not k:
            continue
        if DOMAIN_ORGS[k] not in HOSTING_ORGS:
            return DOMAIN_ORGS[k]
        hosting = hosting or DOMAIN_ORGS[k]
    return hosting


def is_tracker(domains) -> bool:
    return any(suffix_match(d, TRACKERS) for d in domains)



_oui_cache: dict[str, str] | None = None

# Substrings (case-insensitive) that often appear on IoT Wi-Fi / BLE modules.
IOT_HINTS = (
    "tuya", "espressif", "beken", "realtek", "rtl87", "xiaomi", "eshine",
    "hangzhou", "shenzhen", "bilian", "esp32", "nordic semiconductor",
    "silicon laboratories", "texas instruments", "mediatek", "newracom",
    "shanghai high-flying", "ai-thinker", "mxchip", "wuxi", "qingdao",
    "beijing xiaomi", "universial", "universal scientific", "azurewave",
    "murata", "sparkfun", "particle", "ublox", "u-blox", "quectel",
    "simcom", "fibocom", "meig", "longsung", "sdmc", "amcrest", "reecam",
    "hikvision", "dahua", "tp-link", "tplink", "wyze", "aqara", "shelly",
    "sonoff", "itead", "espress", "shanghai mxchip", "da xia long que",
)


def is_likely_iot(vendor: str | None) -> bool:
    if not vendor:
        return False
    v = vendor.lower()
    return any(h in v for h in IOT_HINTS)


def _load_oui() -> dict[str, str]:
    """Load bundled IEEE MA-L table (gzipped), falling back to the tiny built-in set."""
    cache = dict(OUI)
    try:
        import gzip
        from importlib import resources

        raw = (resources.files("iotaudit") / "data" / "oui.txt.gz").read_bytes()
        for line in gzip.decompress(raw).decode("utf-8", "replace").splitlines():
            if not line or "\t" not in line and "	" not in line:
                continue
            prefix, _, org = line.partition("	")
            if len(prefix) == 8 and org:
                cache[prefix] = org
    except (FileNotFoundError, OSError, ModuleNotFoundError):
        pass
    path = os.environ.get("IOTAUDIT_OUI")
    if path and os.path.exists(path):
        with open(path, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if "(hex)" in line:
                    hexp, _, org = line.partition("(hex)")
                    key = normalize_mac(hexp.strip() + ":00:00:00")
                    if key:
                        cache[key[:8]] = org.strip()
    return cache


def mac_vendor(mac: str | None) -> str | None:
    global _oui_cache
    norm = normalize_mac(mac)
    if not norm:
        return None
    # Locally Administered Address bit => typically phone/laptop randomized MAC
    if int(norm[0:2], 16) & 0x02:
        return "random (phone/laptop)"
    if _oui_cache is None:
        _oui_cache = _load_oui()
    return _oui_cache.get(norm[:8])



def _bundled_mmdb() -> str | None:
    from .geoip import bundled_mmdb

    path = bundled_mmdb()
    return str(path) if path is not None else None


class Geo:
    """Country lookup.

    Uses --geoip / IOTAUDIT_GEOIP, a downloaded file in ~/iotaudit, or the
    bundled DB-IP Lite country DB.
    """

    def __init__(self, path: str | None = None):
        self.reader = None
        from .geoip import resolved_mmdb

        resolved = resolved_mmdb(path)
        path = str(resolved) if resolved is not None else None
        if path and os.path.exists(path):
            try:
                import maxminddb
                self.reader = maxminddb.open_database(path)
            except Exception:  # noqa: BLE001  missing maxminddb or bad file
                try:
                    # DB-IP / MaxMind readers via maxminddb only; soft-fail
                    self.reader = None
                except Exception:  # noqa: BLE001
                    self.reader = None

    def country(self, ip: str) -> str | None:
        if not self.reader:
            return None
        try:
            rec = self.reader.get(ip) or {}
        except Exception:  # noqa: BLE001
            return None
        if isinstance(rec, str):  # some DB-IP country DBs return bare ISO code
            return rec
        c = rec.get("country") or rec.get("registered_country") or {}
        if isinstance(c, dict):
            return c.get("iso_code") or c.get("names", {}).get("en")
        return None


_asn_tables: dict[int, tuple[list[tuple[int, int, int, str]], list[int]]] | None = None


def _load_asn():
    global _asn_tables
    if _asn_tables is not None:
        return _asn_tables
    import gzip
    import ipaddress
    from importlib import resources
    by_ver: dict[int, list[tuple[int, int, int, str]]] = {4: [], 6: []}
    try:
        raw = (resources.files("iotaudit") / "data" / "ip2asn-lite.tsv.gz").read_bytes()
        for line in gzip.decompress(raw).decode().splitlines():
            start, end, asn, org = line.split("	", 3)
            a_start = ipaddress.ip_address(start)
            a_end = ipaddress.ip_address(end)
            if a_start.version != a_end.version:
                continue
            by_ver[a_start.version].append((int(a_start), int(a_end), int(asn), org))
        for rows in by_ver.values():
            rows.sort()
    except Exception:  # noqa: BLE001
        by_ver = {4: [], 6: []}
    _asn_tables = {v: (rows, [r[0] for r in rows]) for v, rows in by_ver.items()}
    return _asn_tables


def asn_org(ip: str) -> tuple[int | None, str | None]:
    """Return (asn, org) from the bundled ip2asn-lite table (cloud/IoT ASNs)."""
    import bisect
    import ipaddress
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None, None
    rows, starts = _load_asn().get(addr.version, ([], []))
    if not rows:
        return None, None
    n = int(addr)
    i = bisect.bisect_right(starts, n) - 1
    if i >= 0 and rows[i][0] <= n <= rows[i][1]:
        return rows[i][2], rows[i][3]
    return None, None


# Well-known destination ports -> protocol label
PORT_LABELS = {
    8883: "MQTT-over-TLS",
    1883: "MQTT",
    443: "HTTPS",
    80: "HTTP",
    853: "DNS-over-TLS",
    993: "IMAPS",
    123: "NTP",
    53: "DNS",
    6668: "Tuya-LAN",
    8053: "Xiaomi-miIO",
    3478: "STUN/TURN",
    5349: "STUN/TURN-TLS",
    554: "RTSP",
    8554: "RTSP",
    1443: "custom-1443",
}

# Well-known public resolvers. Devices that send DNS (or DoT/DoH) here bypass
# the router resolver and any local filter such as Pi-hole.
PUBLIC_DNS = {
    # Google Public DNS
    "8.8.8.8", "8.8.4.4",
    "2001:4860:4860::8888", "2001:4860:4860::8844",
    # Cloudflare
    "1.1.1.1", "1.0.0.1", "1.1.1.2", "1.0.0.2", "1.1.1.3", "1.0.0.3",
    "2606:4700:4700::1111", "2606:4700:4700::1001",
    "2606:4700:4700::1112", "2606:4700:4700::1002",
    "2606:4700:4700::1113", "2606:4700:4700::1003",
    # Quad9
    "9.9.9.9", "149.112.112.112", "9.9.9.10", "149.112.112.10",
    "2620:fe::fe", "2620:fe::9", "2620:fe::10", "2620:fe::fe:10",
    # Cisco OpenDNS
    "208.67.222.222", "208.67.220.220",
    "2620:119:35::35", "2620:119:53::53",
    # AdGuard DNS
    "94.140.14.14", "94.140.15.15",
    "2a10:50c0::ad1:ff", "2a10:50c0::ad2:ff",
    # Resolvers that devices built for the Chinese market often hardcode:
    # 114DNS, AliDNS, DNSPod (Tencent) and Baidu
    "114.114.114.114", "114.114.115.115",
    "223.5.5.5", "223.6.6.6", "2400:3200::1", "2400:3200:baba::1",
    "119.29.29.29", "2402:4e00::",
    "180.76.76.76", "2400:da00::6666",
    # Level 3 (Lumen), a long-standing default in embedded firmware
    "4.2.2.1", "4.2.2.2", "4.2.2.3", "4.2.2.4", "4.2.2.5", "4.2.2.6",
    # Yandex DNS
    "77.88.8.8", "77.88.8.1",
}

# Hostnames used for DNS-over-HTTPS (and often DNS-over-TLS). Match exact or
# as a suffix (foo.dns.google, dns.nextdns.io, instance.nextdns.io).
DOH_HOST_SUFFIXES = (
    "dns.google",
    "dns.google.com",
    "cloudflare-dns.com",
    "one.one.one.one",
    "dns.quad9.net",
    "dns.adguard.com",
    "dns.adguard-dns.com",
    "doh.opendns.com",
    "family.opendns.com",
    "nextdns.io",
    "dns.sb",
    "doh.dns.sb",
    "cleanbrowsing.org",
    "dns.mullvad.net",
    "mask.icloud.com",
    "mask-h2.icloud.com",
    "dns.alidns.com",
    "doh.pub",
    "dns.controld.com",
    # Further operators from the curl project's public DoH list
    # (https://github.com/curl/curl/wiki/DNS-over-HTTPS) and their own docs.
    "doh.familyshield.opendns.com",
    "doh.umbrella.com",
    "private.canadianshield.cira.ca",
    "protected.canadianshield.cira.ca",
    "family.canadianshield.cira.ca",
    "wikimedia-dns.org",
    "doh.xfinity.com",
    "doh.dns.apple.com",
    "dns.twnic.tw",
    "doh.360.cn",
    "dot.dns.yandex.net",
)

_DNS_PORTS = {53, 443, 853}


def canon_ip(ip: str) -> str:
    """Compressed, lowercase IP form, or the original string if it is not an IP."""
    import ipaddress
    try:
        return format(ipaddress.ip_address(ip))
    except ValueError:
        return ip


_PUBLIC_DNS_CANON = {canon_ip(ip) for ip in PUBLIC_DNS}


# Operator names for the public resolvers above. The bundled ASN table has no entry for
# several anycast resolver ranges (for example Quad9 9.9.9.9), so the organisation column
# in the report stayed empty for them.
PUBLIC_DNS_ORGS = {
    "Google Public DNS": (
        "8.8.8.8", "8.8.4.4", "2001:4860:4860::8888", "2001:4860:4860::8844",
    ),
    "Cloudflare": (
        "1.1.1.1", "1.0.0.1", "1.1.1.2", "1.0.0.2", "1.1.1.3", "1.0.0.3",
        "2606:4700:4700::1111", "2606:4700:4700::1001",
        "2606:4700:4700::1112", "2606:4700:4700::1002",
        "2606:4700:4700::1113", "2606:4700:4700::1003",
    ),
    "Quad9": (
        "9.9.9.9", "149.112.112.112", "9.9.9.10", "149.112.112.10",
        "2620:fe::fe", "2620:fe::9", "2620:fe::10", "2620:fe::fe:10",
    ),
    "Cisco OpenDNS": (
        "208.67.222.222", "208.67.220.220", "2620:119:35::35", "2620:119:53::53",
    ),
    "AdGuard DNS": (
        "94.140.14.14", "94.140.15.15", "2a10:50c0::ad1:ff", "2a10:50c0::ad2:ff",
    ),
    "114DNS": ("114.114.114.114", "114.114.115.115"),
    "AliDNS": ("223.5.5.5", "223.6.6.6", "2400:3200::1", "2400:3200:baba::1"),
    "DNSPod (Tencent)": ("119.29.29.29", "2402:4e00::"),
    "Baidu DNS": ("180.76.76.76", "2400:da00::6666"),
    "Level 3 (Lumen) DNS": (
        "4.2.2.1", "4.2.2.2", "4.2.2.3", "4.2.2.4", "4.2.2.5", "4.2.2.6",
    ),
    "Yandex DNS": ("77.88.8.8", "77.88.8.1"),
}


def public_dns_org(ip: str | None) -> str | None:
    """Operator name for a well-known public resolver IP, or None."""
    if not ip:
        return None
    return _PUBLIC_DNS_ORG_BY_IP.get(canon_ip(ip))


_PUBLIC_DNS_ORG_BY_IP = {
    canon_ip(ip): org for org, ips in PUBLIC_DNS_ORGS.items() for ip in ips
}


def is_public_dns(ip: str | None) -> bool:
    """True if ip is a well-known public resolver (IPv4 or IPv6, any compression)."""
    if not ip:
        return False
    return canon_ip(ip) in _PUBLIC_DNS_CANON


def is_doh_hostname(name: str | None) -> bool:
    if not name:
        return False
    host = name.lower().rstrip(".")
    return any(host == suffix or host.endswith("." + suffix) for suffix in DOH_HOST_SUFFIXES)


def dest_names(dest) -> set[str]:
    return {n.lower().rstrip(".") for n in (getattr(dest, "domains", None) or set()) if n}


def dest_doh_names(dest) -> list[str]:
    return sorted(n for n in dest_names(dest) if is_doh_hostname(n))


def dest_uses_classic_dns(dest) -> bool:
    """Plain DNS (port 53) to a public resolver, or a public-resolver IP with no ports yet."""
    if not is_public_dns(getattr(dest, "ip", None)):
        return False
    ports = set(getattr(dest, "ports", None) or ())
    return (not ports) or (53 in ports)


def _port_853_transports(dest) -> set[str]:
    transports = getattr(dest, "__dict__", {}).get("_transports") or set()
    return {proto for port, proto in transports if port == 853}


def dest_uses_dot(dest) -> bool:
    """DNS-over-TLS: TCP port 853, which is assigned to DoT.

    UDP port 853 is DNS-over-QUIC (RFC 9250), so a destination seen only over
    UDP is not called DNS-over-TLS. When the transport was not recorded, port
    853 counts as DNS-over-TLS as before.
    """
    ports = set(getattr(dest, "ports", None) or ())
    if 853 not in ports:
        return False
    seen = _port_853_transports(dest)
    return not seen or "tcp" in seen


def dest_uses_doq(dest) -> bool:
    """DNS-over-QUIC: UDP port 853 (RFC 9250)."""
    ports = set(getattr(dest, "ports", None) or ())
    return 853 in ports and "udp" in _port_853_transports(dest)


def dest_uses_doh(dest) -> bool:
    """DNS-over-HTTPS: HTTPS (port 443) to a known DoH hostname or a known public resolver IP.

    A DoH name alone is not enough. The same names serve DNS-over-TLS on 853
    (Android Private DNS looks up dns.google, then uses 853) and plain DNS on
    53, and the name reaches the destination from the device's DNS lookup.
    """
    ports = set(getattr(dest, "ports", None) or ())
    if 443 not in ports:
        return False
    return bool(dest_doh_names(dest)) or is_public_dns(getattr(dest, "ip", None))


def dest_doh_certain(dest) -> bool:
    return dest_uses_doh(dest) and bool(dest_doh_names(dest))


def dest_is_dns_bypass(dest) -> bool:
    return dest_uses_classic_dns(dest) or dest_uses_dot(dest) or dest_uses_doq(dest) or dest_uses_doh(dest)


def dns_bypass_rows(dests) -> list[dict]:
    """One row per destination that resolves DNS outside the router.

    Each row has the resolver IP, its operator when known, the methods seen
    (plain DNS, DNS-over-TLS, DNS-over-HTTPS), the ports and any DoH names, so
    the report can list what a firewall rule would have to cover.
    """
    rows = []
    for d in dests:
        methods = []
        if dest_uses_classic_dns(d):
            methods.append("plain DNS")
        if dest_uses_dot(d):
            methods.append("DNS-over-TLS")
        if dest_uses_doq(d):
            methods.append("DNS-over-QUIC")
        if dest_uses_doh(d):
            methods.append("DNS-over-HTTPS" if dest_doh_certain(d) else "likely DNS-over-HTTPS")
        if not methods:
            continue
        ports = sorted(p for p in (getattr(d, "ports", None) or ()) if p in _DNS_PORTS)
        rows.append({
            "ip": d.ip,
            "operator": public_dns_org(d.ip),
            "methods": methods,
            "ports": ports,
            "names": dest_doh_names(d),
        })
    return sorted(rows, key=lambda r: r["ip"])


def dest_is_dns_only(dest) -> bool:
    """Traffic that is only DNS (plain, DoT, or DoH), not a cloud app."""
    ports = set(getattr(dest, "ports", None) or ())
    if dest_uses_dot(dest) or dest_uses_doq(dest) or dest_uses_doh(dest) or dest_uses_classic_dns(dest):
        return (not ports) or ports <= _DNS_PORTS
    return False


def tag_encrypted_dns(dest) -> None:
    """Add protocol labels once destinations have ports and domains."""
    protocols = getattr(dest, "protocols", None)
    if protocols is None:
        return
    if dest_uses_dot(dest):
        protocols.add("DNS-over-TLS")
    if dest_uses_doq(dest):
        protocols.add("DNS-over-QUIC")
    if dest_doh_certain(dest) or dest_uses_doh(dest):
        # Hostname match is certain; 443 to a public resolver is still labelled so
        # the report can show the protocol next to the IP.
        protocols.add("DNS-over-HTTPS")


# Public names that providers put in the outer ClientHello when Encrypted
# Client Hello is in use. A hello with the ECH extension and one of these
# names is a real ECH connection; the site behind it cannot be seen.
# Cloudflare: https://developers.cloudflare.com/ssl/edge-certificates/ech/
ECH_PUBLIC_NAMES = ("cloudflare-ech.com",)


def is_ech_public_name(name: str | None) -> bool:
    host = (name or "").lower().rstrip(".")
    return any(host == n or host.endswith("." + n) for n in ECH_PUBLIC_NAMES)


def ech_summary(dest) -> dict | None:
    """What the report says about Encrypted Client Hello for one destination.

    None when no ClientHello to it carried the ECH extension. ECH is not a
    problem with the device; the point is that the name seen in the hello may
    be the provider's public name rather than the real server. Clients also
    send the extension as a placeholder (GREASE, RFC 9849 section 6.2) when a
    site has no ECH key, so a name is only called a public name when it is a
    known one.
    """
    if not getattr(dest, "ech", False):
        return None
    names = sorted(getattr(dest, "ech_names", set()) or set())
    public = [n for n in names if is_ech_public_name(n)]
    other = [n for n in names if n not in public]
    if public:
        note = (f"Encrypted Client Hello (ECH) in use: {', '.join(public)} is the provider's shared "
                "public name, not the real destination. The real server name is encrypted.")
        if other:
            note += (f" The ECH extension was also sent with {', '.join(other)}, which may be the "
                     "real name or another public name.")
    else:
        shown = f" ({', '.join(other)})" if other else ""
        note = (f"Sent with the Encrypted Client Hello (ECH) extension. The name shown{shown} may be "
                "only the provider's public name, with the real server name encrypted. Clients also "
                "send this extension as a placeholder when a site has no ECH key, and then the name "
                "shown is the real one.")
    return {
        "outer_names": names,
        "public_names": public,
        "note": note,
    }


def is_cgnat(ip: str) -> bool:
    """RFC 6598 shared address space 100.64.0.0/10 (carrier-grade NAT / P2P peers)."""
    try:
        import ipaddress
        return ipaddress.ip_address(ip) in ipaddress.ip_network("100.64.0.0/10")
    except ValueError:
        return False


# RFC 1918 / ULA: addresses a real device on your own Wi-Fi can actually hold.
HOME_LAN_NETS = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16",
                 "fe80::/10", "fc00::/7")

# Special-use / documentation / bogon ranges. Python's ipaddress marks some of these
# (e.g. 192.0.0.0/24) as "private", which wrongly made them look like LAN peers. A real
# home device is never addressed from these; when one shows up as a "LAN peer" it is almost
# always a placeholder/DS-Lite address or an address carried *inside* P2P/STUN signalling.
SPECIAL_USE_NETS = {
    "0.0.0.0/8": "unspecified/this-network (0.0.0.0/8)",
    "192.0.0.0/24": "IETF protocol-assignment / DS-Lite space (192.0.0.0/24)",
    "192.0.2.0/24": "documentation TEST-NET-1 (192.0.2.0/24)",
    "198.51.100.0/24": "documentation TEST-NET-2 (198.51.100.0/24)",
    "203.0.113.0/24": "documentation TEST-NET-3 (203.0.113.0/24)",
    "198.18.0.0/15": "benchmarking (198.18.0.0/15)",
    "240.0.0.0/4": "reserved (240.0.0.0/4)",
    "2001:db8::/32": "documentation (2001:db8::/32)",
    "100::/64": "discard-only (100::/64)",
}


def _in_any(ip: str, nets) -> str | None:
    import ipaddress
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return None
    for net in nets:
        try:
            if a in ipaddress.ip_network(net):
                return net
        except ValueError:
            continue
    return None


def is_home_lan(ip: str) -> bool:
    """True for addresses a device on your own Wi-Fi/LAN can genuinely hold (RFC1918 + IPv6 LL/ULA)."""
    return _in_any(ip, HOME_LAN_NETS) is not None


def is_special_use(ip: str) -> bool:
    """True for documentation/reserved/protocol-assignment ranges (incl. 192.0.0.0/24)."""
    return _in_any(ip, SPECIAL_USE_NETS) is not None


def special_use_label(ip: str) -> str:
    net = _in_any(ip, SPECIAL_USE_NETS)
    base = SPECIAL_USE_NETS.get(net, "special-use address")
    return (f"special-use {base}, not a real device on your Wi-Fi; "
            "likely a placeholder/DS-Lite address or one carried inside P2P/STUN signalling")


def is_ipv6(ip: str) -> bool:
    import ipaddress
    try:
        return ipaddress.ip_address(ip).version == 6
    except ValueError:
        return False

