"""Command-line interface."""

from __future__ import annotations

import argparse
import errno
import json
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

from jinja2 import TemplateError

from . import __version__
from .analyze import build_devices, to_dict
from .capture import CaptureReadError, Collector, build_bpf, coverage_warnings, from_pcap, live
from .consent import require_consent
from .diff import audit_from_devices, diff_audits, diff_results, format_diff, load_audit
from .enrich import Geo
from .geoip import explicit_geoip_warning
from .pcapcheck import truncation_warning
from .pdf import PdfExtraMissing, write_pdf
from .report import attach_capture_warnings, render_html, saved_capture_warnings
from .upnp import RISKY_PORTS as RISKY

# What a failed nmap run can raise: missing binary (RuntimeError), a public or
# malformed address (ValueError), OS errors, a timeout, or cut-off XML output.
SCAN_ERRORS = (RuntimeError, ValueError, OSError, subprocess.SubprocessError, ET.ParseError)


def _finish(col, args, meta) -> int:
    if _audit_output_problem(args):
        return 2
    scans = {}
    if getattr(args, "scan", False):
        from .scan import nmap_scan

        skipped = []
        for ip in (args.device or []):
            print(f"Scanning {ip} with nmap...", file=sys.stderr)
            try:
                scans[ip] = nmap_scan(ip)
            except SCAN_ERRORS as exc:
                # A missing nmap or an unreachable device must not throw away a
                # capture that already ran: report without open-port results.
                print(f"Port scan skipped for {ip}: {exc}", file=sys.stderr)
                skipped.append(ip)
        if skipped:
            print("The report has no open-port results for the skipped device(s). "
                  "Pass --no-scan to leave the scan out.", file=sys.stderr)
            meta = {**meta, "port_scan": "skipped for " + ", ".join(skipped)}
    upnp = None
    if getattr(args, "upnp", False):
        from .upnp import audit

        print("Listing UPnP port forwards on the router (read-only)...", file=sys.stderr)
        try:
            upnp = audit()
        except OSError as e:
            print(f"UPnP check skipped: {e}", file=sys.stderr)
        if upnp is not None:
            meta = {**meta, "upnp": _upnp_line(upnp)}
    peer_labels = getattr(args, "_peer_labels", None) or {}
    devices = [to_dict(d) for d in build_devices(
        col, Geo(args.geoip), args.profiles, scans, peer_labels=peer_labels, upnp=upnp)]
    warnings = coverage_warnings(col, args.device, [d["ip"] for d in devices])
    source = meta.get("pcap_path")
    if source:
        cut = truncation_warning(source)
        if cut:
            warnings.append(cut)
    geo_note = explicit_geoip_warning(getattr(args, "geoip", None))
    if geo_note:
        warnings.append(geo_note)
    for w in warnings:
        print(f"warning: {w}", file=sys.stderr)
    if warnings:
        meta = {**meta, "warnings": warnings}
    compare = getattr(args, "compare", None)
    previous = None
    compare_error = None
    if compare:
        try:
            previous = load_audit(compare)
        except (OSError, UnicodeError, ValueError) as exc:
            compare_error = exc
    json_path = args.json or str(Path(args.out).with_suffix(".json"))
    out = Path(args.out)
    if meta.get("pcap_path"):
        outputs = [Path(json_path), out]
        if getattr(args, "pdf", False):
            outputs.append(out.with_suffix(".pdf"))
        if any(_collides_with_input(dest, meta["pcap_path"]) for dest in outputs):
            return 2
    html = render_html(devices, meta)
    attach_capture_warnings(devices, warnings, geo_note)
    summary_warnings = saved_capture_warnings(warnings, geo_note)
    try:
        Path(json_path).write_text(json.dumps(devices, indent=2))
        out.write_text(html, encoding="utf-8")
    except OSError as exc:
        target = exc.filename or json_path
        reason = exc.strerror or str(exc)
        print(f"error: cannot write {target}: {reason}", file=sys.stderr)
        return 1
    from .ha import _count, human_stream, scripting_exit

    human = human_stream(args)
    for d in devices:
        head = d.get("verdict") or f"grade {d['grade']}"
        hints = d.get("known_issue_hints") or []
        hint_note = f", {_count(len(hints), 'known-issue hint')}" if hints else ""
        print(f"{d['ip']:<16} {head}  ({_count(len(d['destinations']), 'destination')}, "
              f"{_count(len(d['findings']), 'finding')}{hint_note})", file=human)
    print(f"Report written to {out.resolve()}", file=human)
    print(f"JSON written to {Path(json_path).resolve()}", file=human)
    if getattr(args, "pdf", False):
        pdf_path = out.with_suffix(".pdf")
        if _emit_pdf(html, pdf_path):
            print(f"PDF written to {pdf_path.resolve()}", file=human)
    if compare_error is not None:
        print(f"error: --compare: {compare_error}", file=sys.stderr)
        return scripting_exit(args, devices, None, 2, capture_warnings=summary_warnings)
    if previous is not None:
        result = diff_audits(
            previous, audit_from_devices(devices),
            old_label=str(compare), new_label=str(json_path),
        )
        print(file=human)
        print(format_diff(result), end="", file=human)
        rc = 1 if result["security_relevant"] else 0
        return scripting_exit(args, devices, result, rc, capture_warnings=summary_warnings)
    return scripting_exit(args, devices, None, 0, capture_warnings=summary_warnings)


def _same_file(dest: Path, src: Path) -> bool:
    """True when two paths name the same file, including symbolic and hard links."""
    if dest.resolve() == src.resolve():
        return True
    try:
        return dest.samefile(src)
    except OSError:
        return False


def _collides_with_input(dest: Path, *sources) -> bool:
    for source in sources:
        if source and _same_file(dest, Path(source)):
            print("error: output path is the same as the input.", file=sys.stderr)
            return True
    return False


def _audit_output_problem(args) -> bool:
    # Return True when audit outputs would replace the earlier audit or each other.
    out = Path(args.out)
    outputs = [
        ("JSON", Path(args.json or str(out.with_suffix(".json")))),
        ("HTML report", out),
    ]
    if getattr(args, "pdf", False):
        outputs.append(("PDF", out.with_suffix(".pdf")))
    compare = getattr(args, "compare", None)
    if compare:
        for _kind, dest in outputs:
            if _same_file(dest, Path(compare)):
                print(f"error: output path {dest} is the same as the earlier audit given with --compare. "
                      "Choose another --out or --json path to keep the earlier audit.", file=sys.stderr)
                return True
    for index, (kind, dest) in enumerate(outputs):
        for other_kind, other in outputs[index + 1:]:
            if _same_file(dest, other):
                print(f"error: the {kind} and the {other_kind} would both be written to {dest}. "
                      "Choose different output paths, for example --out report.html --json report.json.",
                      file=sys.stderr)
                return True
    return False


def _write_output(dest: Path, text: str, *, make_parents: bool = False) -> str | None:
    """Write text to dest. Return a short error message when the path cannot be written."""
    try:
        if make_parents:
            dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(text, encoding="utf-8")
    except OSError as exc:
        target = exc.filename if isinstance(exc, PermissionError) and exc.filename else dest
        return f"error: cannot write {target}: {exc.strerror or exc}"
    return None


def _emit_pdf(html: str, pdf_path: Path) -> bool:
    """Write a PDF. On a missing extra, print one hint line and return False."""
    try:
        write_pdf(html, pdf_path)
    except PdfExtraMissing as exc:
        print(str(exc), file=sys.stderr)
        return False
    return True


def _html_for_report_input(path: Path, *, redact: bool = False, json_only: bool = False) -> str:
    raw = path.read_text(encoding="utf-8")
    if path.suffix.lower() in {".html", ".htm"} or raw.lstrip().startswith("<"):
        if redact:
            raise ValueError("pass a JSON audit with --redact; HTML reports cannot be redacted in place")
        if json_only:
            raise ValueError("pass a JSON audit to create a new HTML report")
        return raw
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(f"not a JSON or HTML report: {path.name}") from exc
    if redact:
        from .redact import redact_audit

        data = redact_audit(data)
    meta: dict = {}
    if isinstance(data, dict) and isinstance(data.get("devices"), list):
        devices = data["devices"]
        if isinstance(data.get("meta"), dict):
            meta = data["meta"]
    elif isinstance(data, list):
        devices = data
    else:
        raise ValueError("audit JSON must be a list of devices, or an object with a devices list")
    from .diff import check_device_fields

    check_device_fields(devices)
    try:
        return render_html(devices, meta)
    except TemplateError as exc:
        raise ValueError(f"could not render report JSON: {exc}") from exc


def cmd_report(args) -> int:
    src = Path(args.input)
    if not src.is_file():
        print(f"error: not a file: {src}", file=sys.stderr)
        return 2
    plain_html = not args.pdf and not args.redact
    if plain_html:
        if args.out and _same_file(Path(args.out), src):
            print("error: output path is the same as the input.", file=sys.stderr)
            return 2
        if not args.out or Path(args.out).suffix.lower() not in {".html", ".htm"}:
            print("Pass --pdf to write a PDF, --out REPORT.html to write an HTML report from a JSON audit, "
                  "or --redact to write a shareable HTML report. "
                  "Example: iotaudit report --redact AUDIT.json",
                  file=sys.stderr)
            return 2
    if args.pdf:
        dest = Path(args.out) if args.out else src.with_suffix(".pdf")
    else:
        dest = Path(args.out) if args.out else src.with_name(src.stem + ".redacted.html")
    if _same_file(dest, src):
        print("error: output path is the same as the input.", file=sys.stderr)
        return 2
    try:
        html = _html_for_report_input(src, redact=args.redact, json_only=plain_html)
    except (OSError, UnicodeError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    if args.pdf:
        if not _emit_pdf(html, dest):
            return 1
        print(f"PDF written to {dest.resolve()}")
        return 0
    problem = _write_output(dest, html)
    if problem:
        print(problem, file=sys.stderr)
        return 1
    kind = "HTML report" if plain_html else "Redacted HTML report"
    print(f"{kind} written to {dest.resolve()}")
    return 0


def cmd_redact(args) -> int:
    from .redact import redact_audit

    src = Path(args.audit)
    try:
        data = json.loads(src.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, ValueError) as exc:
        print(f"error: cannot read {src.name}: {exc}", file=sys.stderr)
        return 1
    if not isinstance(data, (list, dict)):
        print("error: not an iotaudit JSON audit", file=sys.stderr)
        return 1
    if isinstance(data, list):
        devices = data
    elif data.get("ip"):
        devices = [data]
    else:
        devices = data.get("devices")
    if not isinstance(devices, list):
        # Without this, any JSON object was "redacted" and reported as a success.
        print(f"error: {src.name}: audit JSON must be a list of devices, "
              "or an object with a devices list", file=sys.stderr)
        return 1
    bad = next((i for i, dev in enumerate(devices, start=1) if not isinstance(dev, dict)), None)
    if bad is not None:
        print(f"error: {src.name}: device {bad} is not an object", file=sys.stderr)
        return 1
    dest = Path(args.out) if args.out else src.with_name(src.stem + ".redacted.json")
    if _same_file(dest, src):
        print("error: output path is the same as the input.", file=sys.stderr)
        return 2
    problem = _write_output(dest, json.dumps(redact_audit(data), indent=2) + "\n")
    if problem:
        print(problem, file=sys.stderr)
        return 1
    print(f"Redacted copy written to {dest.resolve()}")
    print("Make a shareable report from it: iotaudit report --pdf " + dest.name)
    return 0


def cmd_export(args) -> int:
    import json

    from .diff import diff_audits, load_audit
    from .ha import (
        ha_summary,
        publish_ha_mqtt,
        redact_summary,
        summary_csv,
        summary_markdown,
        write_ha_summary,
    )

    try:
        new = load_audit(args.audit)
        diff = None
        if args.compare:
            diff = diff_audits(load_audit(args.compare), new)
    except (OSError, UnicodeError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    if args.out:
        import pathlib

        if _collides_with_input(pathlib.Path(args.out).expanduser(), args.audit, args.compare):
            return 2
    summary = ha_summary(new.devices, diff, capture_warnings=new.capture_warnings)
    if args.redact:
        summary = redact_summary(summary, new.devices)
    if args.format in ("csv", "md"):
        text = summary_csv(summary) if args.format == "csv" else summary_markdown(summary)
        if args.out:
            from pathlib import Path

            dest = Path(args.out).expanduser()
            problem = _write_output(dest, text, make_parents=True)
            if problem:
                print(problem, file=sys.stderr)
                return 1
            print(f"{args.format.upper()} summary written to {dest.resolve()}")
        else:
            sys.stdout.write(text)
    elif args.out:
        try:
            dest = write_ha_summary(args.out, summary)
        except OSError as exc:
            print(f"error: cannot write {args.out}: {exc.strerror or exc}", file=sys.stderr)
            return 1
        print(f"Home Assistant summary written to {dest.resolve()}")
    elif not getattr(args, "ha_mqtt", None):
        print(json.dumps(summary, indent=2))
    from .ha import fail_under_exit
    mqtt_rc = publish_ha_mqtt(summary, args)
    return fail_under_exit(new.devices, getattr(args, "fail_under", None)) or mqtt_rc


def cmd_auto(args) -> int:
    from .auto import run_auto

    return run_auto(args)


def add_ha_mqtt_args(sp) -> None:
    sp.add_argument("--ha-mqtt", metavar="HOST[:PORT]",
                    help="publish the Home Assistant summary to an MQTT broker "
                         "(mqtt:// or mqtts:// URLs also work)")
    sp.add_argument("--ha-mqtt-topic", default="iotaudit",
                    help="MQTT topic prefix (default: iotaudit)")
    sp.add_argument("--ha-mqtt-user",
                    help="MQTT username (password: IOTAUDIT_MQTT_PASSWORD)")
    sp.add_argument("--ha-mqtt-discovery", action=argparse.BooleanOptionalAction, default=True,
                    help="publish Home Assistant MQTT discovery configs (default: on)")


def cmd_capture(args) -> int:
    if _audit_output_problem(args):
        return 2
    if args.duration < 1:
        print("error: --duration must be at least 1 second.", file=sys.stderr)
        return 2
    if not require_consent(args.i_own_this_network):
        print("Consent not given; aborting.", file=sys.stderr)
        return 2
    iface = args.iface
    chosen = None
    lan_devices = []
    if not args.device and args.mode in ("arp", "iface"):
        from .discover import arp_sweep, pick

        print("Scanning the LAN for devices...", file=sys.stderr)
        try:
            lan_devices = arp_sweep(iface=None if args.iface == "auto" else args.iface)
        except Exception as e:  # noqa: BLE001
            print(f"error: LAN discovery failed ({type(e).__name__}: {e}). "
                  "Try naming the device with --device <ip>, or check you're on 2.4GHz Wi-Fi.",
                  file=sys.stderr)
            return 1
        chosen = pick(lan_devices)
        if not chosen:
            print("No device selected; aborting.", file=sys.stderr)
            return 2
        args.device = [chosen["ip"]]
        print(f"Auditing {chosen['ip']} "
              f"({chosen.get('looks_like') or chosen.get('vendor') or 'unknown'}).",
              file=sys.stderr)
    if args.mode == "hotspot":
        from . import hotspot

        hotspot.start(args.iface, args.ssid, args.password)
        print(f"Hotspot '{args.ssid}' up on {args.iface}. Join your device to it now.",
              file=sys.stderr)
    spoofer = None
    ndp_spoofer = None
    fwd = None
    bpf = None
    if args.mode == "arp":
        from . import arp

        if not args.device:
            print("ARP mode needs at least one --device (the IP to audit).", file=sys.stderr)
            return 2
        target_ip = args.device[0]
        # Reuse MACs from the LAN scan so sendp() never ARP-resolves L2 itself.
        if not lan_devices:
            from .discover import arp_sweep as _sweep
            try:
                lan_devices = _sweep(iface=None if args.iface == "auto" else args.iface)
            except Exception:  # noqa: BLE001
                lan_devices = []
        by_ip = {d["ip"]: d for d in lan_devices}
        target_mac = (chosen or by_ip.get(target_ip) or {}).get("mac")
        gw_ip = args.gateway or arp.default_gateway()
        gateway_mac = None
        if gw_ip and gw_ip in by_ip:
            gateway_mac = by_ip[gw_ip].get("mac")
        else:
            for d in lan_devices:
                if d.get("role") == "router":
                    gateway_mac = d.get("mac")
                    gw_ip = gw_ip or d.get("ip")
                    break
        iface = arp.resolve_iface(args.iface)
        fwd = arp.IPForwarding().__enter__()
        watch = args.watch_lan if args.watch_lan is not None else bool(chosen)
        extra_peers = []
        peer_labels = {}
        if watch:
            for d in lan_devices:
                ip, mac = d.get("ip"), d.get("mac")
                if not ip or not mac or ip in (target_ip, gw_ip):
                    continue
                if d.get("role") in ("router", "this-host"):
                    continue
                extra_peers.append((ip, mac))
                peer_labels[ip] = d.get("looks_like") or d.get("vendor") or ip
            print(f"Watch-LAN on: spoofing {len(extra_peers)} peer(s) so device↔phone "
                  f"unicast is visible.", file=sys.stderr)
        args._peer_labels = peer_labels
        spoofer = arp.start(target_ip, gw_ip, iface,
                            target_mac=target_mac, gateway_mac=gateway_mac,
                            extra_peers=extra_peers)
        bpf = build_bpf(target_ip, target_mac, ipv6=not args.no_ipv6)
        if args.ipv6_ndp and extra_peers and target_mac:
            pairs = [(target_mac, pmac) for (_pip, pmac) in extra_peers]
            ndp_spoofer = arp.NDPSpoofer(iface, arp.our_mac(iface), pairs=pairs).start()
    elif iface == "auto":
        try:
            from .arp import resolve_iface
            iface = resolve_iface("auto")
        except Exception:  # noqa: BLE001
            iface = None
    col = Collector(args.device)
    try:
        live(iface, args.duration, col, bpf_filter=bpf)
    except KeyboardInterrupt:
        pass
    finally:
        if args.mode == "hotspot" and not args.keep_hotspot:
            from . import hotspot

            hotspot.stop()
        if ndp_spoofer is not None:
            ndp_spoofer.stop()
        if spoofer is not None:
            print("Restoring ARP tables...", file=sys.stderr)
            spoofer.stop()
        if fwd is not None:
            fwd.__exit__(None, None, None)
    return _finish(col, args, {"source": f"{args.mode}:{iface}", "duration": args.duration})


def _upnp_line(u: dict) -> str:
    if not u["routers"]:
        return "no UPnP IGD answered (UPnP off, or blocked)"
    return (f"{len(u['routers'])} UPnP router(s), {len(u['mappings'])} port forward(s) open"
            + (f"; errors: {'; '.join(u['errors'])}" if u["errors"] else ""))


def cmd_credcheck(args) -> int:
    from .credcheck import CONFIRM_TEMPLATE, SERVICES, check_device, is_lan_target

    ip = args.ip
    if not is_lan_target(ip):
        print(f"{ip} is not a private/LAN address; refusing.", file=sys.stderr)
        return 2
    services = args.service or ["telnet"]
    for svc in services:
        if svc not in SERVICES:
            print(f"unknown service {svc!r} (choose from {', '.join(SERVICES)})", file=sys.stderr)
            return 2
    phrase = CONFIRM_TEMPLATE.format(ip=ip)
    confirmed = args.yes
    if not confirmed:
        print("This will attempt a short list of well-known DEFAULT logins against "
              f"{', '.join(services)} on {ip}.", file=sys.stderr)
        print("Only do this on a device you own. It is rate-limited and never brute-forces.",
              file=sys.stderr)
        print(f'Type exactly: {phrase}', file=sys.stderr)
        try:
            answer = sys.stdin.readline().strip()
        except (EOFError, KeyboardInterrupt):
            answer = ""
        confirmed = answer == phrase
    if not confirmed:
        print("Confirmation phrase not entered; aborting.", file=sys.stderr)
        return 2
    results = check_device(ip, services, confirmed=True)
    out = [r.as_finding() for r in results]
    if args.json:
        print(json.dumps(out, indent=2))
    else:
        for r in results:
            f = r.as_finding()
            print(f"[{f['severity']}] {f['title']} - {f['detail']}")
    return 1 if any(r.accepted for r in results) else 0


def cmd_upnp(args) -> int:
    import math

    from .upnp import audit

    if not math.isfinite(args.timeout) or args.timeout <= 0:
        print("error: --timeout must be a number of seconds greater than 0.", file=sys.stderr)
        return 2
    try:
        u = audit(timeout=args.timeout)
    except (OverflowError, ValueError):
        print(f"error: --timeout {args.timeout:g} is too large.", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(u, indent=2))
        return 0
    if not u["routers"]:
        print("No UPnP Internet Gateway answered. Either UPnP is off on your router (good) "
              "or multicast is blocked on this network.")
    for r in u["routers"]:
        print(f"Router: {r.get('name') or '?'} {r.get('model') or ''} "
              f"(external IP {r.get('external_ip') or 'unknown'})")
    if u["routers"] and not u["mappings"]:
        print("UPnP is on, but no port forwards are open right now.")
    for m in u["mappings"]:
        flag = " <- risky" if m["internal_port"] in RISKY or m["external_port"] in RISKY else ""
        print(f"  {m['protocol']:<3} public :{m['external_port']:<5} -> "
              f"{m['internal_client']}:{m['internal_port']:<5} {m['description']!r}{flag}")
    for e in u["errors"]:
        print(f"error: {e}", file=sys.stderr)
    return 0


def _analyze_output_collides(args) -> bool:
    out = Path(args.out)
    outputs = [Path(args.json or str(out.with_suffix(".json"))), out]
    if getattr(args, "pdf", False):
        outputs.append(out.with_suffix(".pdf"))
    return any(_collides_with_input(dest, args.pcap) for dest in outputs)


def cmd_analyze(args) -> int:
    from scapy.error import Scapy_Exception

    if _analyze_output_collides(args) or _audit_output_problem(args):
        return 2
    try:
        col = from_pcap(args.pcap, Collector(args.device))
    except (OSError, Scapy_Exception, CaptureReadError) as exc:
        reason = exc.strerror if isinstance(exc, OSError) and exc.strerror else str(exc)
        print(f"error: cannot read {args.pcap}: {reason}", file=sys.stderr)
        return 1
    return _finish(col, args, {"source": args.pcap, "pcap_path": args.pcap})


def cmd_diff(args) -> int:
    try:
        result = diff_results(args.old, args.new)
    except (OSError, UnicodeError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(format_diff(result), end="")
    return result["exit_code"]


def cmd_scan(args) -> int:
    if not require_consent(args.i_own_this_network):
        return 2
    from .scan import nmap_scan

    print(json.dumps(nmap_scan(args.ip), indent=2))
    return 0


def cmd_mcp(args) -> int:
    from .mcp_server import main as mcp_main

    mcp_main()
    return 0


def cmd_web(args) -> int:
    from .web import serve

    if not 1 <= args.port <= 65535:
        print("error: --port must be between 1 and 65535.", file=sys.stderr)
        return 2
    try:
        serve(port=args.port, lan=args.lan, token=args.token, reports_dir=args.reports_dir)
    except OSError as exc:
        if exc.errno == errno.EADDRINUSE:
            print(f"error: port {args.port} is already in use. Try another --port.",
                  file=sys.stderr)
        else:
            target = exc.filename or args.reports_dir
            print(f"error: cannot start the web UI: {target}: {exc.strerror or exc}",
                  file=sys.stderr)
        return 1
    return 0


def cmd_profile_export(args) -> int:
    import json
    from pathlib import Path

    from .profile_export import export_profile

    src = Path(args.audit).expanduser()
    try:
        data = json.loads(src.read_text(encoding="utf-8"))
    except FileNotFoundError:
        print(f"error: not a file: {src}", file=sys.stderr)
        return 1
    except (OSError, UnicodeError) as exc:
        print(f"error: cannot read {src.name}: {exc}", file=sys.stderr)
        return 1
    except json.JSONDecodeError as exc:
        print(
            f"error: not JSON: {src.name}: line {exc.lineno} column {exc.colno}",
            file=sys.stderr,
        )
        return 1
    try:
        yaml_text = export_profile(data, args.device)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    if args.out:
        dest = Path(args.out).expanduser()
        if _collides_with_input(dest, src):
            return 2
        problem = _write_output(dest, yaml_text, make_parents=True)
        if problem:
            print(problem, file=sys.stderr)
            return 1
        print(f"Draft profile written to {dest.resolve()}")
    else:
        if not yaml_text.endswith("\n"):
            yaml_text += "\n"
        sys.stdout.write(yaml_text)
    return 0


def cmd_geoip(args) -> int:
    from .geoip import (
        database_label,
        resolved_mmdb,
        source_kind,
        update_mmdb,
        user_mmdb_path,
    )

    if getattr(args, "geoip_cmd", None) == "update":
        dest = Path(args.out).expanduser() if args.out else user_mmdb_path()
        try:
            path, stamp = update_mmdb(dest)
        except (OSError, RuntimeError, ValueError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
        print(f"Downloaded DB-IP country lite ({stamp}) to {path.resolve()}")
        print("Country lookups will use this file automatically.")
        return 0

    path = resolved_mmdb(None)
    if path is None:
        print("No country database found. Run: iotaudit geoip update")
        return 1
    kind = source_kind(path)
    label = database_label(path)
    extra = f" ({label})" if label else ""
    print(f"Using {path} [{kind}]{extra}")
    if kind == "bundled":
        print("A newer monthly file can be installed with: iotaudit geoip update")
    return 0


def _add_scripting_flags(sp, *, summary_json: bool = True) -> None:
    """Flags for scripts: compact JSON on stdout, and a grade exit code."""
    if summary_json:
        sp.add_argument(
            "--summary-json",
            action="store_true",
            help="print a compact grade summary as JSON on stdout",
        )
    sp.add_argument(
        "--fail-under",
        metavar="GRADE",
        choices=list("ABCDEF"),
        help="exit 1 if the worst device grade is worse than this (A is best)",
    )


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="iotaudit", description="Audit your own smart-home devices.")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="cmd", required=True)

    auto = sub.add_parser(
        "auto",
        help="find devices, run the safe checks, capture, and write the report",
        description=(
            "Confirm you own this network, pick the active interface, discover devices, "
            "identify them, scan ports, list UPnP forwards (read-only), capture passively, "
            "and write HTML, JSON, and a PDF when that extra is installed. "
            "Does not try default passwords (use iotaudit credcheck for that)."
        ),
    )
    auto.add_argument("--i-own-this-network", action="store_true",
                      help="confirm you own this network (skips the typed phrase)")
    auto.add_argument("--iface", default="auto",
                      help="capture interface (default: the one with the default route)")
    auto.add_argument("--duration", type=int, default=60,
                      help="passive capture length in seconds (default: 60, max 3600)")
    auto.add_argument("--out-dir",
                      help="folder for dated reports (default: ~/iotaudit)")
    auto.add_argument("--ha-json", metavar="PATH",
                      help="also write a compact summary for a Home Assistant sensor")
    add_ha_mqtt_args(auto)
    _add_scripting_flags(auto)
    auto.set_defaults(func=cmd_auto)

    def common(sp):
        sp.add_argument("--device", action="append", help="device IP to focus on (repeatable)")
        sp.add_argument("--out", default="iotaudit-report.html")
        sp.add_argument("--json", help="also write JSON results here")
        sp.add_argument("--pdf", action="store_true",
                        help='also write a PDF next to the HTML (needs: pip install "iotaudit[pdf]")')
        sp.add_argument("--geoip", help="path to a GeoLite2/DB-IP country .mmdb")
        sp.add_argument("--profiles", help="extra directory of device profile YAML files")
        sp.add_argument("--scan", action=argparse.BooleanOptionalAction, default=True,
                       help="nmap-scan each --device after capture (default: on; --no-scan to skip)")
        sp.add_argument("--upnp", action=argparse.BooleanOptionalAction, default=False,
                        help="list router UPnP port forwards to the device (read-only; "
                             "default on for capture, off for analyze)")
        sp.add_argument("--compare", metavar="PREV.json",
                        help="after the report, diff it against this earlier JSON audit")
        _add_scripting_flags(sp)

    c = sub.add_parser("capture", help="live capture (hotspot recommended)")
    c.add_argument("--mode", choices=["hotspot", "iface", "arp"], default="hotspot",
                   help="hotspot: start Wi-Fi AP; iface: sniff an existing interface")
    c.add_argument("--iface", default="auto", help="capture interface; 'auto' lets libpcap choose")
    c.add_argument("--gateway", help="ARP mode: router IP (auto-detected if omitted)")
    c.add_argument("--ssid", default="iotaudit")
    c.add_argument("--password", default="auditme123")
    c.add_argument("--duration", type=int, default=3600,
                   help="capture seconds; Ctrl+C stops early and still writes the report")
    c.add_argument("--keep-hotspot", action="store_true")
    c.add_argument("--watch-lan", action=argparse.BooleanOptionalAction, default=None,
                   help="ARP-spoof target<->LAN peers for phone P2P (default on with picker)")
    c.add_argument("--no-ipv6", action="store_true",
                   help="do not add IPv6/ICMPv6 (NDP) to the capture filter")
    c.add_argument("--ipv6-ndp", action="store_true",
                   help="experimental: also NDP-spoof IPv6 link-local so phone<->device "
                        "IPv6 unicast is visible (ARP-mode only)")
    c.add_argument("--i-own-this-network", action="store_true")
    common(c)
    c.set_defaults(func=cmd_capture, upnp=True)

    a = sub.add_parser("analyze", help="analyse an existing pcap")
    a.add_argument("pcap")
    common(a)
    a.set_defaults(func=cmd_analyze)

    d = sub.add_parser("diff", help="compare two JSON audits (exit 1 when new risk appeared)")
    d.add_argument("old", help="earlier JSON results")
    d.add_argument("new", help="later JSON results")
    d.add_argument("--json", action="store_true", help="print machine-readable JSON")
    d.set_defaults(func=cmd_diff)

    e = sub.add_parser("export", help="write a compact summary of a saved JSON audit")
    e.add_argument("audit", metavar="AUDIT.json")
    e.add_argument("--format", choices=["ha", "csv", "md"], default="ha",
                   help="ha: JSON for Home Assistant; csv: one row per device for spreadsheets; "
                        "md: Markdown table to paste into an issue or forum post")
    e.add_argument("--compare", metavar="PREV.json",
                   help="earlier audit; fills in the changed flag")
    e.add_argument("--out", help="output file (default: print to stdout)")
    e.add_argument("--redact", action="store_true",
                   help="leave out IP addresses, for posting the summary publicly")
    add_ha_mqtt_args(e)
    _add_scripting_flags(e, summary_json=False)
    e.set_defaults(func=cmd_export)

    rd = sub.add_parser("redact", help="copy a saved JSON audit without local IPs, MACs and hostnames")
    rd.add_argument("audit", metavar="AUDIT.json")
    rd.add_argument("--out", help="output path (default: AUDIT.redacted.json next to the input)")
    rd.set_defaults(func=cmd_redact)

    r = sub.add_parser("report", help="write an HTML or PDF report from saved JSON")
    r.add_argument("input", help="saved device JSON, or an HTML report")
    r.add_argument("--pdf", action="store_true",
                   help='write a PDF next to the input (needs: pip install "iotaudit[pdf]")')
    r.add_argument("--redact", action="store_true",
                   help="leave out local IPs, MACs and hostnames (JSON audits only); "
                        "without --pdf, writes a .redacted.html report")
    r.add_argument("--out", help="output path; use --out REPORT.html without --pdf or --redact to write "
                        "a normal HTML report from a JSON audit "
                        "(default: .pdf next to the input, or .redacted.html with --redact)")
    r.set_defaults(func=cmd_report)

    s = sub.add_parser("scan", help="nmap open-port scan of one device")
    s.add_argument("ip")
    s.add_argument("--i-own-this-network", action="store_true")
    s.set_defaults(func=cmd_scan)

    cc = sub.add_parser("credcheck",
                        help="opt-in default-password check on one device you own (active login)")
    cc.add_argument("ip")
    cc.add_argument("--service", action="append", choices=["telnet", "http", "ftp"],
                    help="service to test (repeatable; default: telnet)")
    cc.add_argument("--yes", action="store_true",
                    help="skip the typed confirmation prompt (scripted use; you still own it)")
    cc.add_argument("--json", action="store_true")
    cc.set_defaults(func=cmd_credcheck)

    u = sub.add_parser("upnp", help="list port forwards your router opened via UPnP (read-only)")
    u.add_argument("--timeout", type=float, default=3.0)
    u.add_argument("--json", action="store_true")
    u.set_defaults(func=cmd_upnp)

    w = sub.add_parser("web", help="local web UI: reports, scan/capture, pcap upload")
    w.add_argument("--port", type=int, default=8765)
    w.add_argument("--lan", action="store_true",
                   help="also listen on your LAN so a phone on the same Wi-Fi can connect "
                        "(token still required)")
    w.add_argument("--token", help="access token (default: random, printed at start)")
    w.add_argument("--reports-dir", default="iotaudit-reports")
    w.set_defaults(func=cmd_web)

    m = sub.add_parser("mcp", help="run the MCP server (stdio)")
    m.set_defaults(func=cmd_mcp)

    prof = sub.add_parser("profile", help="work with device profiles")
    prof_sub = prof.add_subparsers(dest="profile_cmd", required=True)
    pe = prof_sub.add_parser(
        "export",
        help="write a shareable profile YAML from a saved audit",
        description=(
            "Turn one device in a saved JSON audit into a draft profile YAML. "
            "Local IPs, MACs, hostnames, SSIDs and paths are removed first "
            "with the same redaction as iotaudit redact. The draft keeps only "
            "vendor, model, public domains, ports and destination countries."
        ),
    )
    pe.add_argument("audit", metavar="AUDIT.json")
    pe.add_argument("device", help="1-based index, vendor, or device IP")
    pe.add_argument("--out", help="write YAML here (default: print to stdout)")
    pe.set_defaults(func=cmd_profile_export)

    geo = sub.add_parser(
        "geoip",
        help="show or update the country database used in reports",
        description=(
            "iotaudit ships a DB-IP Lite country database so reports can name "
            "destination countries. iotaudit geoip shows which file is in use. "
            "iotaudit geoip update downloads the latest monthly lite file from "
            "db-ip.com into ~/iotaudit, and later lookups use it automatically. "
            "Attribution: IP Geolocation by DB-IP (https://db-ip.com)."
        ),
    )
    geo_sub = geo.add_subparsers(dest="geoip_cmd")
    geo.set_defaults(func=cmd_geoip, geoip_cmd=None)
    geo_sub.add_parser("status", help="show which country database is in use").set_defaults(
        func=cmd_geoip, geoip_cmd="status"
    )
    gu = geo_sub.add_parser("update", help="download the latest free DB-IP country lite file")
    gu.add_argument("--out", help="write the .mmdb here (default: ~/iotaudit/dbip-country-lite.mmdb)")
    gu.set_defaults(func=cmd_geoip, geoip_cmd="update")
    return p


def _invalid_device_values(values) -> list[str]:
    "--device values that are not IPv4 or IPv6 addresses."
    import ipaddress

    bad = []
    for value in values or []:
        try:
            ipaddress.ip_address(str(value).split("%", 1)[0])
        except ValueError:
            bad.append(str(value))
    return bad


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    chosen = getattr(args, "device", None)
    # profile export has a positional "device" that may be an index or vendor.
    bad = _invalid_device_values(chosen if isinstance(chosen, list) else None)
    if bad:
        print(f"error: --device expects an IP address, got {bad[0]!r}", file=sys.stderr)
        return 2
    try:
        return args.func(args)
    except (RuntimeError, ValueError, NotImplementedError, PermissionError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
