"""Turn captured flows into per-device findings and grades."""

from __future__ import annotations

from .capture import Collector, host_name, lan_scan_for
from .enrich import (
    PORT_LABELS,
    Geo,
    asn_org,
    dns_bypass_rows,
    ech_summary,
    is_cgnat,
    is_ech_public_name,
    is_special_use,
    is_tracker,
    mac_vendor,
    org_for,
    public_dns_org,
    special_use_label,
    tag_encrypted_dns,
)
from .grading import (
    destination_country_summary,
    findings_for,
    grade,
    safety_verdict,
    summarize,
    traffic_pattern_summary,
)
from .hints import hints_for_device
from .models import Destination, Device, TrafficClass
from .profiles import is_expected, load_profiles, match_profile
from .traffic import (
    BUCKET_S,
    PATTERN_DISPLAY,
    classify_traffic,
    detect_bursts,
    encryption_verdict,
    merge_series,
    ntp_verdict,
    rtp_flow_stats,
)

RTP_MIN_SAMPLES = 8


def _apply_flow(d: Destination, f) -> None:
    d.ports.add(f.dport)
    d.bytes_out += f.bytes
    d.bytes_in += getattr(f, "bytes_in", 0) or 0
    d.packets += f.packets
    d.packets_in += getattr(f, "packets_in", 0) or 0
    d.lan = d.lan or f.lan
    for name in map(host_name, (f.sni, f.http_host, *getattr(f, "names", ()))):
        if name:
            d.domains.add(name)
    d.tls_versions |= getattr(f, "tls_offers", set())
    if getattr(f, "ech", False):
        d.ech = True
        d.ech_names |= {n for n in map(host_name, f.ech_names) if n}
    d.plaintext_auth |= set(getattr(f, "plaintext_auth", ()) or ())
    d.plaintext_auth_in |= set(getattr(f, "plaintext_auth_in", ()) or ())
    if getattr(f, "plaintext_auth", None) and (f.packets or not f.packets_in):
        # Remember the service port that carried the credentials, so the finding
        # does not list every other port used with the same address. A flow with
        # only inbound packets is keyed by the peer's own port, so it is skipped.
        d.__dict__.setdefault("plaintext_auth_ports", set()).add(f.dport)
    for k, v in (f.series or {}).items():
        d.series[k] = d.series.get(k, 0) + v
    d.__dict__.setdefault("_transports", set()).add((f.dport, f.proto))
    if f.dport in PORT_LABELS:
        # Port 853 over UDP is DNS-over-QUIC, not DNS-over-TLS.
        if not (f.dport == 853 and f.proto == "udp"):
            d.protocols.add(PORT_LABELS[f.dport])
    if f.dport == 3478:
        d.protocols.add("STUN/TURN")
    samples = getattr(f, "udp_header_samples", None)
    if samples:
        bucket = d.__dict__.setdefault("_udp_headers", [])
        bucket.extend(samples[: max(0, 40 - len(bucket))])

    if f.tls or f.dport in (443, 8883, 853):
        ver = encryption_verdict(f.payload_samples, assumed_tls=True)
    elif f.plaintext_http:
        ver = {
            "kind": "plaintext",
            "confidence": "certain",
            "readable_fraction": 1.0,
            "detail": "HTTP plaintext observed.",
        }
    elif any(k.startswith("MQTT") for k in (getattr(f, "plaintext_auth", ()) or ())):
        ver = {
            "kind": "plaintext",
            "confidence": "certain",
            "readable_fraction": 1.0,
            "detail": "Plaintext MQTT CONNECT observed.",
        }
    elif any(
        k.startswith((
            "FTP", "SMTP", "POP3", "IMAP", "RTSP", "SIP", "Redis",
            "LDAP", "AMQP", "PostgreSQL", "SOCKS5", "STOMP", "NATS", "XMPP", "IRC", "NNTP", "HTTP", "Telnet", "SNMP",
        ))
        for k in (getattr(f, "plaintext_auth", ()) or ())
    ):
        ver = {
            "kind": "plaintext",
            "confidence": "certain",
            "readable_fraction": 1.0,
            "detail": "Plaintext protocol credentials observed.",
        }
    elif f.proto == "udp" and f.dport == 123 and ntp_verdict(f.payload_samples):
        ver = ntp_verdict(f.payload_samples)
    elif f.dport == 3478:
        ver = {
            "kind": "stun",
            "confidence": "certain",
            "readable_fraction": 0.0,
            "detail": "STUN/TURN signalling (not app-payload encryption).",
        }
    else:
        ver = encryption_verdict(f.payload_samples, assumed_tls=False)

    order = {"plaintext": 0, "unknown": 1, "custom-encryption": 2, "stun": 3, "ntp": 3, "tls": 4}
    prev = d.encryption_kind
    if prev is None or order.get(ver["kind"], 9) < order.get(prev, 9):
        # Plain DNS on port 53 is unencrypted by design and already has its own
        # finding. It must not turn the whole destination (for example the same
        # public resolver reached over DoH or DoT on 443 or 853) into plaintext.
        # NTP time sync works the same way: it only labels a destination with
        # nothing else to judge.
        quiet = (f.dport == 53 and ver["kind"] == "plaintext") or ver["kind"] == "ntp"
        if not (quiet and prev is not None):
            d.encryption_kind = ver["kind"]
            d.encryption_detail = ver["detail"]
            d.readable_fraction = ver.get("readable_fraction")
    # Only a TLS handshake (or a TLS port) counts as encrypted. Custom protocols,
    # STUN signalling and flows with no payload to inspect stay unverified (None).
    d.encrypted = {"tls": True, "plaintext": False}.get(d.encryption_kind)


def _enrich(d: Destination, geo: Geo, dns_map: dict) -> None:
    d.domains |= set(dns_map.get(d.ip, set()))
    d.country = geo.country(d.ip)
    d.org = org_for(d.domains)
    if not d.org:
        _asn, org = asn_org(d.ip)
        if org:
            d.org = org
    if not d.org:
        d.org = public_dns_org(d.ip)
    if is_cgnat(d.ip):
        d.org = d.org or "CGNAT / P2P peer"
        d.protocols.add("CGNAT-peer")
    if is_special_use(d.ip):
        d.__dict__["special_use"] = True
        d.org = d.org or "special-use / bogon"
        d.protocols.add("special-use")
        d.__dict__.setdefault("looks_like", special_use_label(d.ip))
    d.tracker = is_tracker(d.domains)
    headers = d.__dict__.get("_udp_headers") or []
    if len(headers) >= RTP_MIN_SAMPLES:
        stats = rtp_flow_stats(headers)
        if stats["hits"] >= 0.9 * stats["checked"] and stats["ssrcs"] >= 1:
            d.protocols.add("RTP")
    # NTP time sync is a known protocol, not a pattern to guess at, so it gets
    # no telemetry indicator of its own.
    time_sync_only = d.encryption_kind == "ntp" and bool(d.ports) and d.ports <= {123}
    if d.series and not time_sync_only:
        duration = max(d.series) - min(d.series) + 10
        avg_pkt = (d.bytes_out / d.packets) if d.packets else None
        tc = classify_traffic(d.bytes_out, duration, d.ports, avg_pkt, d.protocols)
        d.traffic_class = TrafficClass(
            label=tc["label"], confidence=tc["confidence"], evidence=tc.get("evidence") or {}
        )
        d.__dict__["_tc_detail"] = tc.get("detail")
    if d.series:
        d.bursts = detect_bursts(d.series)
    tag_encrypted_dns(d)



def _idle_upload_verdict(device: Device) -> str:
    """Compare low-activity baseline vs larger outbound bursts on internet destinations."""
    series = device.series_total or {}
    if not series:
        return "insufficient data"
    # The series only holds 10 s buckets that carried traffic. Silent buckets between the first
    # and last packet count as zero, otherwise a device that is quiet between bursts looks
    # like it always sends at the burst rate and no spike ever stands out.
    first, last = min(series), max(series)
    buckets = (last - first) // BUCKET_S + 1
    if buckets < 3:
        return "insufficient data"
    rates = sorted(series.get(first + i * BUCKET_S, 0) * 8 / BUCKET_S for i in range(buckets))
    n = max(1, len(rates) // 5)
    baseline = sum(rates[:n]) / n
    threshold = max(baseline * 3, 50_000)
    spikes = [r for r in rates if r >= threshold]
    if not spikes:
        return "none detected"
    wan = sum(d.bytes_out for d in device.destinations.values())
    if wan < 100_000:
        return "none detected (bursts were small / likely signalling; check LAN peers for video)"
    return "detected"


def build_devices(
    col: Collector,
    geo: Geo | None = None,
    extra_profiles: str | None = None,
    scans: dict[str, list] | None = None,
    peer_labels: dict[str, str] | None = None,
    upnp: dict | None = None,
    known_devices: list[dict] | None = None,
) -> list[Device]:
    geo = geo or Geo()
    profiles = load_profiles(extra_profiles)
    devices: dict[str, Device] = {}

    def ensure(ip: str) -> Device:
        return devices.setdefault(ip, Device(ip=ip, mac=col.macs.get(ip)))

    from .capture import is_broadcast_or_multicast

    all_flows = list(col.flows.values()) + list(getattr(col, "lan_flows", {}).values())
    dns_flows: list = []
    for f in all_flows:
        dest = ensure(f.src)
        if f.lan and is_broadcast_or_multicast(f.dst):
            # Discovery broadcasts (e.g. Tuya 255.255.255.255:6667), not media peers.
            b = next((x for x in dest.broadcasts if x.get("ip") == f.dst and x.get("port") == f.dport), None)
            if not b:
                b = {"ip": f.dst, "port": f.dport, "proto": f.proto, "bytes_out": 0, "packets": 0}
                dest.broadcasts.append(b)
            b["bytes_out"] += f.bytes
            b["packets"] += f.packets
            continue
        bucket = dest.lan_peers if f.lan else dest.destinations
        d = bucket.setdefault(f.dst, Destination(ip=f.dst, lan=f.lan))
        # Apply plain DNS (port 53) and NTP (port 123) flows last, so their
        # expected plaintext only labels a destination with no other traffic to judge.
        if f.dport in (53, 123):
            dns_flows.append((d, f))
        else:
            _apply_flow(d, f)

    for d, f in dns_flows:
        _apply_flow(d, f)

    for ip, qs in col.queries.items():
        if ip in devices:
            devices[ip].dns_queries |= qs

    # A query sent from the device's IPv6 address belongs to the same device.
    # Match it by the MAC the IPv6 and IPv4 packets came from.
    from .enrich import normalize_mac

    by_mac: dict[str, list[Device]] = {}
    for dev in devices.values():
        mac = normalize_mac(dev.mac or col.macs.get(dev.ip))
        if mac:
            by_mac.setdefault(mac, []).append(dev)
    for ip6, qs in col.queries.items():
        if ":" not in ip6:
            continue
        mac = normalize_mac(getattr(col, "v6_macs", {}).get(ip6))
        for dev in by_mac.get(mac or "", []):
            dev.dns_queries |= qs

    for item in known_devices or []:
        ip = str(item.get("ip") or "")
        if not ip:
            continue
        dev = ensure(ip)
        if item.get("mac"):
            dev.mac = item["mac"]
        elif not dev.mac and col.macs.get(ip):
            dev.mac = col.macs[ip]
        hostname = item.get("hostname")
        if hostname and not dev.hostname:
            dev.hostname = hostname
        if item.get("looks_like"):
            dev.__dict__["looks_like"] = item["looks_like"]

    for ip in set(getattr(col, "arp_whohas", {}) or {}) | set(getattr(col, "tcp_syns", {}) or {}):
        ensure(ip)

    _add_ipv6_destinations(col, devices, by_mac)

    for dest in devices.values():
        if not dest.hostname:
            dest.hostname = col.hostname_for(dest.ip, dest.mac)
        services_for = getattr(col, "mdns_services_for", None)
        if services_for:
            dest.__dict__["mdns_services"] = services_for(dest.ip, dest.mac)
        dest.vendor = mac_vendor(dest.mac)
        for d in list(dest.destinations.values()) + list(dest.lan_peers.values()):
            _enrich(d, geo, col.dns)
            transports = d.__dict__.get("_transports", set())
            for port in d.ports:
                if port in PORT_LABELS:
                    if port == 853 and (port, "udp") in transports and (port, "tcp") not in transports:
                        continue
                    d.protocols.add(PORT_LABELS[port])

        prof = match_profile(dest, profiles)
        soft_hint = None
        cloud_dns = any("." in n and not n.endswith(".local") for n in dest.dns_queries) or any(
            d.domains for d in dest.destinations.values()
        )
        if not prof:
            ports = {p for d in dest.destinations.values() for p in d.ports}
            orgs = {d.org or "" for d in dest.destinations.values()}
            aws_mqtt = 8883 in ports and any(("Amazon" in o or "AWS" in o) for o in orgs)
            if aws_mqtt and not cloud_dns:
                soft_hint = (
                    "MQTT cloud device, possibly Tuya (AWS :8883, no DNS/SNI)",
                    "low",
                )
        dest.profile = prof.get("name") if prof else None
        if soft_hint and not dest.profile:
            dest.__dict__["_soft_hint"] = soft_hint
        for d in dest.destinations.values():
            # A known ECH public name says nothing about the real destination.
            d.expected = is_expected({n for n in d.domains if not is_ech_public_name(n)}, prof)
        if scans and dest.ip in scans:
            dest.open_ports = scans[dest.ip]
        if peer_labels:
            for ip, d in dest.lan_peers.items():
                if ip in peer_labels:
                    d.__dict__["looks_like"] = peer_labels[ip]

        dest.series_total = merge_series([d.series for d in dest.destinations.values()])
        dest.bursts = detect_bursts(dest.series_total)
        dest.idle_upload = _idle_upload_verdict(dest)
        try:
            dest.__dict__["ipv6"] = col.ipv6_summary(dest.mac)
        except Exception:  # noqa: BLE001
            dest.__dict__["ipv6"] = {}
        from .devicetype import type_from_report

        dest.__dict__["device_type"] = type_from_report({
            "dns_queries": sorted(dest.dns_queries),
            "destinations": [
                {"domains": sorted(x.domains), "ports": sorted(x.ports)}
                for x in dest.destinations.values()
            ],
            "open_ports": dest.open_ports,
            "vendor": dest.vendor,
            "hostname": dest.hostname,
            "mdns_services": list(dest.__dict__.get("mdns_services") or []),
        })
        dest.__dict__["lan_scan"] = lan_scan_for(dest.ip, col)
        dest.findings = findings_for(dest)
        if upnp:
            from .upnp import findings_for_device

            dest.findings += findings_for_device(dest.ip, upnp)
        dest.__dict__["service_banners"] = list(
            getattr(col, "service_banners", {}).get(dest.ip) or []
        )
        dest.known_issue_hints = hints_for_device(dest, upnp=upnp)
        dest.score, dest.grade = grade(dest.findings, dest.known_issue_hints)
        dest.summary = summarize(dest)
        dest.verdict = safety_verdict(dest)

    return sorted(devices.values(), key=lambda d: d.ip)


def _dest_dict(d: Destination) -> dict:
    tc = None
    if d.traffic_class:
        tc = {
            "label": d.traffic_class.label,
            "display": PATTERN_DISPLAY.get(d.traffic_class.label, d.traffic_class.label),
            "confidence": d.traffic_class.confidence,
            "detail": d.__dict__.get("_tc_detail"),
            "evidence": d.traffic_class.evidence,
        }
    return {
        "ip": d.ip,
        "looks_like": d.__dict__.get("looks_like"),
        "domains": sorted(d.domains),
        "country": d.country,
        "org": d.org,
        "ports": sorted(d.ports),
        "bytes_out": d.bytes_out,
        "bytes_in": d.bytes_in,
        "packets": d.packets,
        "packets_in": d.packets_in,
        "encrypted": d.encrypted,
        "encryption_kind": d.encryption_kind,
        "encryption_detail": d.encryption_detail,
        "readable_fraction": d.readable_fraction,
        "tracker": d.tracker,
        "expected": d.expected,
        "protocols": sorted(d.protocols),
        "tls_versions": sorted(d.tls_versions),
        "ech": ech_summary(d),
        "traffic_class": tc,
        "series": {str(k): v for k, v in sorted(d.series.items())},
        "bursts": d.bursts,
        "lan": d.lan,
        "special_use": bool(d.__dict__.get("special_use")),
    }


def to_dict(dev: Device) -> dict:
    d = {
        "ip": dev.ip,
        "mac": dev.mac,
        "vendor": dev.vendor,
        "hostname": dev.hostname,
        "profile": dev.profile,
        "grade": dev.grade,
        "score": dev.score,
        "verdict": dev.verdict,
        "summary": dev.summary,
        "idle_upload": dev.idle_upload,
        "findings": dev.findings,
        "open_ports": dev.open_ports,
        "known_issue_hints": list(dev.known_issue_hints),
        "dns_queries": sorted(dev.dns_queries),
        "destinations": [
            _dest_dict(d)
            for d in sorted(dev.destinations.values(), key=lambda x: -x.bytes_out)
        ],
        "lan_peers": [
            _dest_dict(d)
            for d in sorted(dev.lan_peers.values(), key=lambda x: -x.bytes_out)
        ],
        "broadcasts": dev.broadcasts,
        "series_total": {str(k): v for k, v in sorted(dev.series_total.items())},
        "bursts": dev.bursts,
        "ipv6": dev.__dict__.get("ipv6", {}),
    }
    if dev.__dict__.get("lan_scan"):
        d["lan_scan"] = dev.__dict__["lan_scan"]
    if dev.__dict__.get("mdns_services"):
        d["mdns_services"] = list(dev.__dict__["mdns_services"])
    d["device_type"] = dev.__dict__.get("device_type")
    if not d["device_type"]:
        from .devicetype import type_from_report

        d["device_type"] = type_from_report(d)
    looks_like = dev.__dict__.get("looks_like")
    if looks_like:
        d["looks_like"] = looks_like
    countries, unresolved = destination_country_summary(list(dev.destinations.values()))
    d["dns_bypass"] = dns_bypass_rows(list(dev.destinations.values()))
    d["destination_countries"] = countries
    d["destinations_without_country"] = unresolved
    d["traffic_patterns"] = traffic_pattern_summary(
        list(dev.destinations.values()), list(dev.lan_peers.values())
    )
    return d


def _ipv6_scope(ip: str) -> str | None:
    """"wan" for an IPv6 address on the internet, "lan" for link-local or unique-local, else None."""
    import ipaddress

    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return None
    if a.version != 6 or a.is_multicast or a.is_unspecified or a.is_loopback or a.is_reserved:
        return None
    if a.is_link_local or a.is_site_local or a in ipaddress.ip_network("fc00::/7"):
        return "lan"
    # Global unicast, including the documentation prefix 2001:db8::/32.
    return "wan"


def _same_ipv6_subnet(a: str, b: str) -> bool:
    import ipaddress

    try:
        return ipaddress.ip_network(f"{a}/64", strict=False) == ipaddress.ip_network(f"{b}/64", strict=False)
    except ValueError:
        return False


def _add_ipv6_destinations(col, devices: dict, by_mac: dict) -> None:
    """List the IPv6 addresses a device talks to among its destinations and LAN peers.

    IPv6 flows were only counted in the IPv6 summary, so a device that reached
    its cloud over IPv6 showed fewer destinations than it really used, and the
    server names in those connections were lost. A flow is given to the device
    whose MAC address sent it (or, for replies, received it from a known peer).
    Devices are graded by IPv4 address, so the IPv6 address is matched to the
    device through the MAC both came from.
    """
    from .enrich import normalize_mac

    flows = getattr(col, "ipv6_flows", None) or {}
    if not flows or not by_mac:
        return
    v6_macs = getattr(col, "v6_macs", {}) or {}
    owners: dict[str, str] = {}  # device IPv6 address -> MAC
    for addr, mac in v6_macs.items():
        m = normalize_mac(mac)
        if m and m in by_mac:
            owners[addr] = m

    def owner_of(flow) -> tuple[str, bool] | None:
        """(MAC of the device, outbound) for a flow, or None."""
        if flow.src in owners:
            return owners[flow.src], True
        if flow.dst in owners:
            return owners[flow.dst], False
        return None

    # A reply from an internet peer comes from the peer's MAC (the router), so
    # learn nothing new from it; inbound bytes are matched by the device address.
    attributions = []
    for f in flows.values():
        who = owner_of(f)
        if who is None:
            continue
        attributions.append((f, who))
        # When both ends are audited devices, the receiving device also needs
        # the traffic, as it does for IPv4.
        if (f.src in owners and f.dst in owners and f.src != f.dst
                and owners[f.src] != owners[f.dst] and _ipv6_scope(f.dst) is not None):
            attributions.append((f, (owners[f.dst], False)))
    for f, (mac, outbound) in attributions:
        peer = f.dst if outbound else f.src
        scope = _ipv6_scope(peer)
        if scope is None:
            continue
        local = f.src if outbound else f.dst
        if scope == "wan" and _same_ipv6_subnet(local, peer):
            # A home IPv6 LAN is one /64, so the router or a neighbour reached on
            # a global address from the same /64 is still on the LAN.
            scope = "lan"
        if outbound:
            port = f.dport
        else:
            # The destination port of a reply is the device's own port; the
            # peer's port is the source port of that reply.
            port = f.__dict__.get("sport", f.dport)
            if _ipv6_scope(f.src) is None:
                continue
        for dev in by_mac.get(mac, []):
            bucket = dev.lan_peers if scope == "lan" else dev.destinations
            d = bucket.setdefault(peer, Destination(ip=peer, lan=scope == "lan"))
            if outbound:
                _apply_flow(d, f)
            else:
                d.ports.add(port)
                d.__dict__.setdefault("_transports", set()).add((port, f.proto))
                d.bytes_in += f.bytes
                d.packets_in += f.packets
                # A request or query sent to the device can carry a cleartext
                # secret of its own, such as an SNMP community string.
                inbound_auth = {k for k in (getattr(f, "plaintext_auth", ()) or ())
                                if k.startswith("SNMP")}
                d.plaintext_auth |= inbound_auth
                if inbound_auth:
                    d.__dict__.setdefault("plaintext_auth_ports", set()).add(port)
                # Other credentials in a request sent to the device (a login to
                # its web page, RTSP stream or FTP server) are kept apart from
                # the credentials the device sends.
                d.plaintext_auth_in |= {k for k in (getattr(f, "plaintext_auth", ()) or ())
                                        if not k.startswith(("SNMP", "Telnet"))}
