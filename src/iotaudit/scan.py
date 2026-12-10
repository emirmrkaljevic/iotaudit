"""Open-port scan via nmap (must be installed). Only scans a single, user-confirmed device IP."""

from __future__ import annotations

import ipaddress
import shutil
import subprocess
import xml.etree.ElementTree as ET

RISKY_PORTS = {
    23: ("telnet", "high", "Telnet exposes an unencrypted login shell."),
    21: ("ftp", "medium", "FTP sends credentials in plaintext."),
    554: ("rtsp", "medium", "RTSP video stream reachable on the LAN; check it needs a password."),
    1900: ("upnp", "medium", "UPnP can open router ports without asking."),
    5000: ("upnp/http", "low", "Often a UPnP or debug web interface."),
    80: ("http", "low", "Unencrypted web interface."),
    8080: ("http-alt", "low", "Unencrypted web interface."),
    8899: ("onvif", "medium", "ONVIF camera control endpoint."),
    6668: ("tuya-local", "low", "Tuya local control protocol (encrypted with device key)."),
    5555: ("adb", "high", "Android Debug Bridge open - full device control."),
    22: ("ssh", "medium", "SSH open; make sure default passwords are changed."),
    2323: ("telnet-alt", "high", "Telnet on an alternate port, a common target of IoT botnets."),
    1883: ("mqtt", "medium", "MQTT broker without TLS; check it requires a password."),
    7547: ("cwmp", "medium", "TR-069 remote management (CWMP); should not be reachable from the LAN."),
    8554: ("rtsp-alt", "medium", "RTSP video stream reachable on the LAN; check it needs a password."),
    37777: ("dvr", "medium", "DVR/NVR control port used by many cameras; keep it off the internet."),
    34567: ("dvr", "medium", "DVR/NVR control port used by many generic cameras; keep it off the internet."),
}

# Several risky IoT ports are not in nmap's top 200 (ONVIF 8899, Tuya 6668,
# MQTT 1883, alternate Telnet 2323, TR-069 7547, DVR ports). A short second
# pass always checks every port in RISKY_PORTS so the default scan sees them.
IOT_EXTRA_PORTS = sorted(RISKY_PORTS)


class ScanFailed(RuntimeError):
    """nmap ran but did not produce a usable result."""


def _nmap_reason(stderr: str) -> str:
    """The most useful line of nmap's error output, kept short."""
    lines = [ln.strip() for ln in (stderr or "").splitlines() if ln.strip()]
    for ln in lines:
        low = ln.lower()
        if "root privileges" in low or "quitting" in low or "failed" in low or "error" in low:
            return ln[:200]
    return lines[0][:200] if lines else ""


def _run_nmap(args: list[str], ip: str, timeout: int) -> list[dict]:
    """Run nmap once and parse its XML. Raises ScanFailed instead of returning
    an empty list, so a failed run is never read as "no open ports"."""
    try:
        r = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        raise ScanFailed(f"nmap did not finish on {ip} within {timeout} s.") from exc
    except OSError as exc:
        raise ScanFailed(f"could not run nmap: {exc}") from exc
    out = r.stdout or ""
    finished = "</nmaprun>" in out
    if r.returncode != 0 and not finished:
        reason = _nmap_reason(r.stderr)
        if "root privileges" in reason.lower():
            reason += " Run again with sudo, or leave out the UDP scan."
        raise ScanFailed(f"nmap failed on {ip} (exit code {r.returncode})"
                         + (f": {reason}" if reason else "."))
    if not finished:
        raise ScanFailed(f"nmap output for {ip} was cut off, so the open ports are unknown.")
    try:
        return parse_nmap_xml(out)
    except ET.ParseError as exc:
        raise ScanFailed(f"nmap output for {ip} could not be read ({exc}).") from exc


def nmap_scan(ip: str, top_ports: int = 200, udp: bool = False, timeout: int = 300) -> list[dict]:
    if not ipaddress.ip_address(ip).is_private:
        raise ValueError("iotaudit only scans devices on your private LAN.")
    if not shutil.which("nmap"):
        raise RuntimeError("nmap not found. Install it (e.g. `sudo apt install nmap`).")
    args = ["nmap", "-Pn", "-sV", "--version-light", "--top-ports", str(top_ports), "-oX", "-", ip]
    if udp:
        args.insert(1, "-sU")
    found = _run_nmap(args, ip, timeout)
    if udp:
        return found
    extra = ["nmap", "-Pn", "-sV", "--version-light",
             "-p", ",".join(str(p) for p in IOT_EXTRA_PORTS), "-oX", "-", ip]
    try:
        more = _run_nmap(extra, ip, timeout)
    except ScanFailed:
        # The main scan already worked. Keep its result rather than lose it.
        return found
    return merge_scans(found, more)


def merge_scans(first: list[dict], second: list[dict]) -> list[dict]:
    """Add ports from *second* that *first* did not report, sorted by port."""
    seen = {(p.get("port"), p.get("proto")) for p in first}
    out = list(first) + [p for p in second if (p.get("port"), p.get("proto")) not in seen]
    return sorted(out, key=lambda p: (p.get("proto") or "", p.get("port") or 0))


def parse_nmap_xml(xml: str) -> list[dict]:
    if not xml.strip():
        return []
    out = []
    root = ET.fromstring(xml)
    for port in root.iter("port"):
        state = port.find("state")
        if state is None or state.get("state") != "open":
            continue
        svc = port.find("service")
        num = int(port.get("portid"))
        product_name = svc.get("product") if svc is not None and svc.get("product") else ""
        version = svc.get("version") if svc is not None and svc.get("version") else ""
        extrainfo = svc.get("extrainfo") if svc is not None and svc.get("extrainfo") else ""
        info = {
            "port": num,
            "proto": port.get("protocol"),
            "service": svc.get("name") if svc is not None else None,
            "product": " ".join(x for x in (product_name, version) if x),
            "product_name": product_name,
            "version": version,
            "extrainfo": extrainfo,
        }
        if num in RISKY_PORTS:
            info["risk"], info["why"] = RISKY_PORTS[num][1], RISKY_PORTS[num][2]
        out.append(info)
    return out
