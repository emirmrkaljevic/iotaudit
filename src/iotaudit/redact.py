"""Remove local network details from a saved audit before sharing it.

Private, CGNAT (100.64.0.0/10), and link-local IP addresses, MAC addresses,
local hostnames, and capture source details (interface names, SSIDs, file
paths) are replaced with stable placeholders, so the same device keeps the
same label everywhere in the file. Capture metadata is removed from the
top-level meta object and from any nested meta object. Public cloud
destinations stay as they are: they are the point of the report.
"""

from __future__ import annotations

import ipaddress
import re

# Underscores separate addresses in names such as device_192.168.0.50, unlike
# letters and digits, so they count as boundaries here.
_MAC = re.compile(r"(?<![^\W_])[0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5}(?![^\W_])")
_IPV4 = re.compile(r"(?<![^\W_])(?:\d{1,3}\.){3}\d{1,3}(?![^\W_])")
_IPV6 = re.compile(
    r"(?<![0-9A-Za-z:])[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}"
    r"(?:%[0-9A-Za-z._-]+(?![0-9A-Za-z._%-])|(?![0-9A-Za-z:]))"
)
# A local IPv6 address can follow a label (ip:fe80::1) or precede punctuation.
_V6_RUN = re.compile(r"[A-Za-z0-9_]*(?::[A-Za-z0-9_]*)+(?:%[0-9A-Za-z._-]+)?")
_URL_SEPARATORS = frozenset("/:=[]?&#@,.;-_+ \"'<>()!*")
# Reverse DNS writes the address backwards, for example 50.0.168.192.in-addr.arpa.
_REVERSE = re.compile(
    r"(?<![0-9A-Za-z.])(?:(?:\d{1,3}\.){4}in-addr\.arpa|(?:[0-9A-Fa-f]\.){32}ip6\.arpa)(?![0-9A-Za-z])",
    re.IGNORECASE,
)
_CGNAT = ipaddress.ip_network("100.64.0.0/10")
_LOCAL_NAME_KEYS = {"hostname", "mdns_name", "dhcp_name"}
# Capture-session keys. These are not used for findings or HTTP fields in
# iotaudit audits, so they are dropped wherever they appear as object keys.
_CAPTURE_DROP = frozenset({"iface", "interface", "ssid", "pcap"})
# "source" and "path" are capture metadata inside a meta object (auto:wlan0,
# a pcap path). The same names are kept elsewhere: hint source is "upnp" or
# "port-scan", and a destination may include an HTTP path.
_META_ONLY_DROP = frozenset({"source", "path"})
_META_DROP = _CAPTURE_DROP | _META_ONLY_DROP


class _EncodedText:
    """Inspect URL-encoded separators while preserving everything not redacted."""

    def __init__(self, value: str):
        self.chars: list[str] = []
        self.orig: list[str] = []
        i = 0
        while i < len(value):
            encoded = value[i:i + 3]
            decoded = None
            if len(encoded) == 3 and re.fullmatch(r"%[0-9A-Fa-f]{2}", encoded):
                char = chr(int(encoded[1:], 16))
                if char in _URL_SEPARATORS:
                    decoded = char
            if decoded is not None:
                self.chars.append(decoded)
                self.orig.append(encoded)
                i += 3
            else:
                self.chars.append(value[i])
                self.orig.append(value[i])
                i += 1

    def sub(self, pattern, replace) -> None:
        value = "".join(self.chars)
        chars: list[str] = []
        orig: list[str] = []
        end = 0
        for m in pattern.finditer(value):
            chars.extend(self.chars[end:m.start()])
            orig.extend(self.orig[end:m.start()])
            replacement = replace(m)
            if replacement == m.group(0):
                chars.extend(self.chars[m.start():m.end()])
                orig.extend(self.orig[m.start():m.end()])
            else:
                chars.extend(replacement)
                orig.extend(list(replacement))
            end = m.end()
        chars.extend(self.chars[end:])
        orig.extend(self.orig[end:])
        self.chars, self.orig = chars, orig

    def result(self) -> str:
        return "".join(self.orig)


def _parse_ip(text: str):
    base = text.split("%", 1)[0]
    try:
        return ipaddress.ip_address(base)
    except ValueError:
        return None


def _is_local(text: str) -> bool:
    addr = _parse_ip(text)
    if addr is None:
        return False
    return (
        addr.is_private
        or addr.is_link_local
        or addr.is_loopback
        or (addr.version == 4 and addr in _CGNAT)
    )


class Redactor:
    def __init__(self) -> None:
        self.ips: dict[str, str] = {}
        self.macs: dict[str, str] = {}
        self.names: dict[str, str] = {}
        self._name_labels: dict[str, str] = {}
        self._compiled = None
        self._discovered: set[str] = set()
        self._known_macs: dict[str, str] = {}
        self._compact_mac = None
        self._compiled_count = 0

    def ip(self, text: str) -> str:
        addr = _parse_ip(text)
        key = str(addr) if addr is not None else text
        if key not in self.ips:
            self.ips[key] = f"lan-{len(self.ips) + 1}"
        return self.ips[key]

    def mac(self, text: str) -> str:
        key = text.lower().replace("-", ":")
        if key not in self.macs:
            hi, lo = divmod(len(self.macs) + 1, 256)
            self.macs[key] = f"02:00:00:00:{hi:02x}:{lo:02x}"
        return self.macs[key]

    def name(self, text: str) -> str:
        # DNS names are case insensitive, so Kitchen-Cam and kitchen-cam are one device.
        key = text.lower()
        if key not in self._name_labels:
            self._name_labels[key] = f"host-{len(self._name_labels) + 1}"
            self.names[text] = self._name_labels[key]
        return self._name_labels[key]

    def reverse_name(self, m: re.Match) -> str:
        parts = m.group(0).split(".")[:-2]
        if len(parts) == 4:
            address = ".".join(reversed(parts))
        else:
            nibbles = "".join(reversed(parts))
            address = ":".join(nibbles[i:i + 4] for i in range(0, 32, 4))
        if _is_local(address):
            return self.ip(address)
        return m.group(0)

    def addresses(self, value: str) -> str:
        pattern = self._compact_mac or _MAC

        def replace_mac(m: re.Match) -> str:
            text = m.group(0)
            if ":" in text or "-" in text:
                return self.mac(text)
            return self.mac(self._known_macs[text.lower().replace(".", "")])

        def replace_ip(m: re.Match) -> str:
            return self.ip(m.group(0)) if _is_local(m.group(0)) else m.group(0)

        steps = (
            (pattern, replace_mac),
            (_IPV4, replace_ip),
            (_IPV6, replace_ip),
            (_V6_RUN, self.extra_ipv6),
        )
        if "%" in value:
            encoded = _EncodedText(value)
            for pat, replace in steps:
                encoded.sub(pat, replace)
            return encoded.result()
        for pat, replace in steps:
            value = pat.sub(replace, value)
        return value

    def extra_ipv6(self, m: re.Match) -> str:
        """Redact remaining local IPv6 addresses next to labels or punctuation."""
        run = m.group(0)
        if _parse_ip(run) is not None:
            return run
        base, pct, zone = run.partition("%")
        ends = {len(base)}
        i = len(base)
        while i > 0 and base[i - 1] == ":":
            i -= 1
            ends.add(i)
        for i in range(1, len(base) - 1):
            if base[i] == ":" and base[i - 1] != ":" and base[i + 1] != ":":
                ends.add(i)
        ordered = sorted(ends, reverse=True)

        # Keep a public address that is followed by punctuation intact.
        for en in ordered:
            if en <= 45 and (en == len(base) or not base[en:].strip(":")):
                addr = _parse_ip(base[:en])
                if addr is not None and addr.version == 6 and not _is_local(base[:en]):
                    return run

        starts = [0]
        for i, ch in enumerate(base[:-1]):
            if ch == "_" or (ch == ":" and i > 0 and base[i - 1] != ":"):
                starts.append(i + 1)
        for st in starts:
            for en in ordered:
                if en <= st or en - st > 45:
                    continue
                cand = base[st:en]
                addr = _parse_ip(cand)
                if addr is not None and addr.version == 6 and _is_local(cand):
                    suffix = "" if en == len(base) else base[en:] + pct + zone
                    return run[:st] + self.ip(cand) + suffix
        return run

    def text(self, value: str) -> str:
        # Handle reverse names first: their digit groups otherwise look like
        # ordinary dotted addresses and get cut into meaningless pieces.
        # Decode URL separators only for inspection; untouched text keeps its
        # original encoding.
        encoded = _EncodedText(value) if "%" in value else None
        inspected = "".join(encoded.chars) if encoded is not None else value
        matches = list(_REVERSE.finditer(inspected))
        if matches:
            offsets = [0]
            if encoded is not None:
                for part in encoded.orig:
                    offsets.append(offsets[-1] + len(part))
            pieces = []
            end = 0
            for m in matches:
                st = offsets[m.start()] if encoded is not None else m.start()
                en = offsets[m.end()] if encoded is not None else m.end()
                pieces.append(self.addresses(value[end:st]))
                replacement = self.reverse_name(m)
                pieces.append(value[st:en] if replacement == m.group(0) else replacement)
                end = en
            pieces.append(self.addresses(value[end:]))
            value = "".join(pieces)
        else:
            value = self.addresses(value)
        return self.hostnames(value)

    def hostnames(self, value: str) -> str:
        if not self._name_labels:
            return value
        if self._compiled is None or self._compiled_count != len(self._name_labels):
            self._compiled = self._compile_hostnames()
            self._compiled_count = len(self._name_labels)
        pattern, entries = self._compiled

        def replace(m: re.Match) -> str:
            return entries[(m.lastindex or 1) - 1][1]

        return pattern.sub(replace, value)

    def _compile_hostnames(self):
        # One pass, longest name first, so a replacement is never replaced again.
        entries = [(n, label, n in self._discovered) for n, label in self._name_labels.items()]
        seen = set(self._name_labels)
        # The same device can appear as kitchen-cam in one place and
        # kitchen-cam.local in another.
        for n, label in self._name_labels.items():
            bare = n.rstrip(".")
            if bare.endswith(".local"):
                alias = bare[:-len(".local")]
            elif bare.endswith(".home.arpa"):
                alias = bare[:-len(".home.arpa")]
            elif "." not in bare:
                alias = bare + ".local"
            else:
                continue
            if alias and alias not in self._name_labels and alias not in seen:
                entries.append((alias, label, True))
                seen.add(alias)
        entries.sort(key=lambda e: len(e[0]), reverse=True)
        parts = []
        for n, _, bounded in entries:
            escaped = re.escape(n)
            if bounded:
                escaped = rf"(?<![A-Za-z0-9]){escaped}(?![A-Za-z0-9])"
            parts.append(f"({escaped})")
        return re.compile("|".join(parts), re.IGNORECASE), entries

    def walk(self, obj, key: str | None = None):
        if isinstance(obj, dict):
            drop = _META_DROP if key == "meta" else _CAPTURE_DROP
            return {
                self.text(k) if isinstance(k, str) else k: self.walk(v, k)
                for k, v in obj.items()
                if k not in drop
            }
        if isinstance(obj, list):
            return [self.walk(v, key) for v in obj]
        if isinstance(obj, str):
            if key in _LOCAL_NAME_KEYS and obj:
                return self.name(obj)
            return self.text(obj)
        return obj


def _collect_names(obj, red: Redactor) -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in _LOCAL_NAME_KEYS and isinstance(v, str) and v:
                red.name(v)
            else:
                _collect_names(v, red)
    elif isinstance(obj, list):
        for v in obj:
            _collect_names(v, red)


# Local domain lists in saved audits. These can name neighbouring devices
# that have no hostname of their own in the audit.
_DOMAIN_LISTS = frozenset({"dns_queries", "domains", "ech_names"})


def _collect_local_domains(obj, red: Redactor) -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in _DOMAIN_LISTS and isinstance(v, list):
                for item in v:
                    if isinstance(item, str):
                        _add_local_domain(item, red)
            _collect_local_domains(v, red)
    elif isinstance(obj, list):
        for v in obj:
            _collect_local_domains(v, red)


def _add_local_domain(value: str, red: Redactor) -> None:
    name = value.strip().rstrip(".")
    low = name.lower()
    suffix = next((s for s in (".local", ".home.arpa") if low.endswith(s)), None)
    if suffix is None:
        return
    bare = name[:-len(suffix)]
    if not bare:
        return
    # Keep DNS service types such as _http._tcp.local, but hide the instance
    # name in front of one, for example my printer._ipp._tcp.local.
    if bare.startswith("_"):
        return
    if "._" in bare:
        instance = bare.split("._", 1)[0]
        if not instance:
            return
        name = instance
        bare = instance
    if _parse_ip(bare) is not None:
        return
    key, short = name.lower(), bare.lower()
    if key in red._name_labels or short in red._name_labels:
        return
    if short + ".local" in red._name_labels or short + ".home.arpa" in red._name_labels:
        return
    red.name(name)
    red._discovered.add(key)
    red._compiled = None


def _collect_macs(obj, red: Redactor) -> None:
    """Remember MAC addresses so the same ones are hidden when written without colons."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            _collect_macs(k, red)
            _collect_macs(v, red)
    elif isinstance(obj, list):
        for v in obj:
            _collect_macs(v, red)
    elif isinstance(obj, str):
        if "%" in obj:
            obj = "".join(_EncodedText(obj).chars)
        for m in _MAC.finditer(obj):
            key = m.group(0).lower().replace("-", ":")
            red._known_macs[key.replace(":", "")] = key
    if isinstance(obj, dict):
        mac = obj.get("mac")
        if isinstance(mac, str) and re.fullmatch(r"[0-9A-Fa-f]{12}|(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}", mac):
            compact = mac.lower().replace(".", "")
            red._known_macs[compact] = ":".join(compact[i:i + 2] for i in range(0, 12, 2))


def _prepare_macs(data, red: Redactor) -> None:
    _collect_macs(data, red)
    if red._known_macs:
        variants = []
        for compact in red._known_macs:
            variants.append(compact)
            variants.append(r"\.".join(compact[i:i + 4] for i in range(0, 12, 4)))
        red._compact_mac = re.compile(
            _MAC.pattern + r"|(?<![0-9A-Fa-f])(?:" + "|".join(variants) + r")(?![0-9A-Fa-f])",
            re.IGNORECASE,
        )


def redact_audit(data):
    """Return a redacted copy of a saved audit (list of devices or {devices, meta})."""
    red = Redactor()
    _collect_names(data, red)
    _collect_local_domains(data, red)
    _prepare_macs(data, red)
    if isinstance(data, dict):
        out = red.walk(data)
        meta = out.get("meta")
        if isinstance(meta, dict):
            out["meta"] = {**meta, "redacted": True}
        else:
            out["meta"] = {"redacted": True}
        return out
    return red.walk(data)
