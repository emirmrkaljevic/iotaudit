"""Compact JSON summary for Home Assistant sensors.

Home Assistant can read this file with a ``command_line`` sensor
(``cat summary.json``) and pull per-device values out with templates.
The same summary can also be published to an MQTT broker you already run.
"""

from __future__ import annotations

import csv
import io
import json
import re
import sys
from datetime import datetime
from pathlib import Path

from .enrich import normalize_mac

_GRADES = "ABCDEF"


def worst_grade(devices: list[dict]) -> str | None:
    """Worst letter grade in the list. A is best, F is worst."""
    grades = [g for d in devices if isinstance(g := d.get("grade"), str) and g in _GRADES]
    if not grades:
        return None
    return max(grades, key=_GRADES.index)


def grade_worse_than(grade: str | None, threshold: str) -> bool:
    """True when grade is worse than threshold. A is best, F is worst."""
    if threshold not in _GRADES:
        raise ValueError(f"unknown grade {threshold!r}; use one of A-F")
    if grade is None or grade not in _GRADES:
        return False
    return _GRADES.index(grade) > _GRADES.index(threshold)


def device_capture_warnings(devices) -> list[str]:
    """Unique text warnings saved on the devices of an audit."""
    found: list[str] = []
    for device in devices or []:
        if not isinstance(device, dict):
            continue
        saved = device.get("capture_warnings")
        if isinstance(saved, list):
            for warning in saved:
                if isinstance(warning, str) and warning and warning not in found:
                    found.append(warning)
    return found


def emit_summary_json(devices: list[dict], diff: dict | None = None, now: datetime | None = None,
                      capture_warnings=None) -> None:
    """Write the compact grade summary to stdout."""
    print(json.dumps(ha_summary(devices, diff, now=now, capture_warnings=capture_warnings), indent=2))


def fail_under_exit(devices: list[dict], threshold: str | None) -> int:
    """Return 1 when the worst grade is worse than threshold, else 0."""
    if not threshold:
        return 0
    worst = worst_grade(devices)
    if worst is None:
        # Nothing was graded (empty capture, wrong --device): a gate must not pass.
        grade_worse_than(None, threshold)  # still rejects an unknown threshold
        print(
            f"error: no device was graded, so --fail-under {threshold} cannot pass",
            file=sys.stderr,
        )
        return 1
    if grade_worse_than(worst, threshold):
        print(
            f"error: worst grade {worst} is worse than --fail-under {threshold}",
            file=sys.stderr,
        )
        return 1
    return 0


def scripting_exit(
    args,
    devices: list[dict],
    diff: dict | None = None,
    other_rc: int = 0,
    now: datetime | None = None,
    capture_warnings=None,
) -> int:
    """Print --summary-json if asked, then combine --fail-under with another exit code.

    A compare-input error (exit 2) is kept. Otherwise a failed grade check
    or a non-zero other_rc becomes the exit code.
    """
    if getattr(args, "summary_json", False):
        emit_summary_json(devices, diff, now=now, capture_warnings=capture_warnings)
    fail_rc = fail_under_exit(devices, getattr(args, "fail_under", None))
    if other_rc == 2:
        return 2
    return fail_rc or other_rc


def human_stream(args):
    """Stdout, or stderr when --summary-json is reserving stdout for JSON."""
    return sys.stderr if getattr(args, "summary_json", False) else sys.stdout


def _name(device: dict) -> str:
    return str(device.get("looks_like") or device.get("vendor") or device.get("ip") or "unknown")


def _key(device: dict) -> tuple:
    return (normalize_mac(device.get("mac")) or None, device.get("ip"))


def _addr(value) -> str:
    return "" if value is None else str(value).strip()


def _diff_index(diff: dict | None) -> dict:
    """Index comparison records of devices that are present in the current audit."""
    index: dict = {}
    for record in (diff or {}).get("devices") or []:
        if record.get("status") == "gone":
            continue
        mac = normalize_mac(record.get("mac")) or None
        ip = _addr(record.get("ip"))
        if mac:
            index.setdefault(("mac", mac), []).append(record)
        if ip:
            index.setdefault(("ip", ip), []).append(record)
    return index

def _diff_record(index: dict, mac: str | None, raw_ip) -> dict | None:
    ip = _addr(raw_ip)
    if mac:
        same_mac = index.get(("mac", mac), [])
        for record in same_mac:
            if ip and _addr(record.get("ip")) == ip:
                return record
        if len(same_mac) == 1:
            return same_mac[0]
    for record in index.get(("ip", ip), []) if ip else []:
        other = normalize_mac(record.get("mac")) or None
        if not mac or not other or mac == other:
            return record
    return None


def ha_summary(devices: list[dict], diff: dict | None = None, now: datetime | None = None,
               capture_warnings=None) -> dict:
    """Build the summary. ``changed`` is None for every device when there is no earlier run."""
    index = _diff_index(diff)
    rows = []
    for device in devices:
        mac, ip = _key(device)
        record = _diff_record(index, mac, ip)
        if diff is None:
            changed, status = None, "first_run"
        elif record is None:
            changed, status = True, "new"
        else:
            status = record.get("status") or "changed"
            changed = status != "unchanged"
        rows.append({
            "name": _name(device),
            "ip": ip,
            "grade": device.get("grade"),
            "findings": len(device.get("findings") or []),
            "changed": changed,
            "status": status,
        })
    gone = [r for r in (diff or {}).get("devices") or [] if r.get("status") == "gone"]
    warnings = device_capture_warnings(
        [{"capture_warnings": list(capture_warnings or [])}] + list(devices)
    )
    summary = {
        "generated": (now or datetime.now()).isoformat(timespec="seconds"),
        "devices": len(rows),
        "worst_grade": worst_grade(rows),
        "findings": sum(r["findings"] for r in rows),
        "changed": sum(1 for r in rows if r["changed"]) + len(gone),
        "gone": len(gone),
        "security_relevant": bool(diff and diff.get("security_relevant")),
        "device_list": rows,
    }
    if warnings:
        summary["capture_warnings"] = warnings
    return summary


def write_ha_summary(path: str | Path, summary: dict) -> Path:
    dest = Path(path).expanduser()
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    return dest


def _count(n: int, noun: str, plural: str | None = None) -> str:
    """'1 device' or '3 devices', for short summaries."""
    word = noun if n == 1 else (plural or noun + "s")
    return f"{n} {word}"


CSV_FIELDS = ["name", "ip", "grade", "findings", "changed", "status"]


def summary_csv(summary: dict) -> str:
    """One row per device, for spreadsheets. ``changed`` is empty on a first run."""
    buf = io.StringIO()
    warnings = summary.get("capture_warnings") or []
    fields = list(CSV_FIELDS)
    if warnings:
        fields.append("capture_warnings")
    writer = csv.DictWriter(buf, fieldnames=fields, lineterminator="\n")
    writer.writeheader()
    rows = list(summary.get("device_list") or [])
    if warnings and not rows:
        rows = [dict.fromkeys(CSV_FIELDS)]
    for row in rows:
        out = {k: row.get(k) for k in CSV_FIELDS}
        if out["changed"] is not None:
            out["changed"] = "yes" if out["changed"] else "no"
        if warnings:
            text = " ".join(str(w) for w in warnings)
            # A saved audit may have been edited; keep spreadsheets from running formulas.
            if text.lstrip().startswith(("=", "+", "-", "@")):
                text = "'" + text
            out["capture_warnings"] = text
        writer.writerow(out)
    return buf.getvalue()


def summary_markdown(summary: dict) -> str:
    """Markdown table, handy to paste into an issue or forum post."""
    def cell(value) -> str:
        if value is None:
            return ""
        if value is True or value is False:
            return "yes" if value else "no"
        return str(value).replace("|", "\\|").replace("\n", " ")

    lines = [
        f"iotaudit summary: {_count(summary.get('devices', 0) or 0, 'device')}, "
        f"worst grade {summary.get('worst_grade') or 'n/a'}, "
        f"{_count(summary.get('findings', 0) or 0, 'finding')}",
        "",
        "| " + " | ".join(CSV_FIELDS) + " |",
        "|" + "---|" * len(CSV_FIELDS),
    ]
    for row in summary.get("device_list") or []:
        lines.append("| " + " | ".join(cell(row.get(k)) for k in CSV_FIELDS) + " |")
    warnings = summary.get("capture_warnings") or []
    if warnings:
        lines.extend(["", "Capture warnings:", ""])
        lines.extend("- " + " ".join(str(w).splitlines()) for w in warnings)
    return "\n".join(lines) + "\n"


def redact_summary(summary: dict, devices: list[dict] | None = None) -> dict:
    """Copy of the summary without IP addresses and personal device names."""
    from .redact import _IPV4, _IPV6, _parse_ip, redact_audit

    out = dict(summary)
    rows = [dict(row) for row in summary.get("device_list") or []]
    names = []
    for n, row in enumerate(rows, 1):
        placeholder = f"device {n}"
        raw = row.get("name")
        if raw == row.get("ip"):
            names.append(placeholder)
            continue
        if not isinstance(raw, str):
            names.append(raw)
            continue
        name = raw
        # These labels are supplied by the device itself and often contain a
        # person's name or the room where the device is installed.
        if name.endswith(" (HTTP title)"):
            name = f"{placeholder} (HTTP title)"
        elif name.endswith(" (SSDP)") or name.endswith(", SSDP)"):
            name = f"{placeholder} (SSDP)"
        else:
            marker = name.find(" (hostname ")
            if marker >= 0 and name.endswith(")"):
                name = f"{name[:marker]} (hostname {placeholder})"
            marker = name.find("gwId=")
            if name.startswith("Tuya device (") and marker >= 0 and name.endswith(")"):
                name = name[:marker] + "gwId=redacted)"
        names.append(name)

    redacted = redact_audit({"devices": list(devices or []), "summary_names": names})["summary_names"]

    def hide_ip(m: re.Match) -> str:
        text = m.group(0)
        return "redacted IP" if _parse_ip(text) is not None else text

    out["device_list"] = []
    for row, name in zip(rows, redacted, strict=True):
        if isinstance(name, str):
            name = _IPV4.sub(hide_ip, name)
            name = _IPV6.sub(hide_ip, name)
        row["name"] = name
        row["ip"] = None
        out["device_list"].append(row)
    if summary.get("capture_warnings"):
        hidden = redact_audit({
            "devices": list(devices or []),
            "summary_warnings": list(summary["capture_warnings"]),
        })["summary_warnings"]
        redacted_warnings = []
        for warning in hidden:
            warning = _IPV4.sub(hide_ip, warning)
            warning = _IPV6.sub(hide_ip, warning)
            if warning not in redacted_warnings:
                redacted_warnings.append(warning)
        out["capture_warnings"] = redacted_warnings
    out["redacted"] = True
    return out


def topic_slug(value: str) -> str:
    """Turn a name or IP into a short MQTT topic / unique_id fragment."""
    out = []
    prev_us = False
    for ch in (value or "").lower():
        if ch.isalnum():
            out.append(ch)
            prev_us = False
        elif not prev_us:
            out.append("_")
            prev_us = True
    return "".join(out).strip("_") or "device"


def device_unique_id(device: dict, index: int) -> str:
    ip = topic_slug(str(device.get("ip") or ""))
    name = topic_slug(str(device.get("name") or ""))
    if ip and name and name != ip:
        return f"iotaudit_{name}_{ip}"
    if ip:
        return f"iotaudit_{ip}"
    if name:
        return f"iotaudit_{name}"
    return f"iotaudit_device_{index}"


def ha_mqtt_messages(
    summary: dict,
    *,
    base_topic: str = "iotaudit",
    discovery: bool = True,
    discovery_prefix: str = "homeassistant",
    version: str | None = None,
) -> list[tuple[str, str, bool]]:
    """Build retained MQTT messages for a Home Assistant summary.

    Publishes the full JSON under ``base_topic/summary``, plus compact
    topics for the worst grade, the changed flag, and each device grade.
    When *discovery* is true, also publishes Home Assistant MQTT discovery
    configs so sensors appear without YAML.
    """
    from . import __version__

    sw = version or __version__
    base = base_topic.strip().strip("/") or "iotaudit"
    prefix = discovery_prefix.strip().strip("/") or "homeassistant"
    payload = json.dumps(summary, separators=(",", ":"))
    messages: list[tuple[str, str, bool]] = [
        (f"{base}/summary", payload, True),
        (f"{base}/worst_grade", str(summary.get("worst_grade") or ""), True),
        (f"{base}/changed", str(int(summary.get("changed") or 0)), True),
        (f"{base}/security_relevant", "true" if summary.get("security_relevant") else "false", True),
        (f"{base}/generated", str(summary.get("generated") or ""), True),
    ]
    devices = list(summary.get("device_list") or [])
    base_ids = [device_unique_id(device, i) for i, device in enumerate(devices)]
    # Redacted summaries hide addresses, so several devices can produce the same name.
    # Keep the first identifier and number the others, avoiding every existing identifier.
    reserved = set(base_ids)
    used: set[str] = set()
    uids: list[str] = []
    for original in base_ids:
        uid = original
        if uid in used:
            n = 2
            while f"{original}_{n}" in reserved or f"{original}_{n}" in used:
                n += 1
            uid = f"{original}_{n}"
        used.add(uid)
        uids.append(uid)
    for i, device in enumerate(devices):
        uid = uids[i]
        messages.append((f"{base}/device/{uid}/grade", str(device.get("grade") or ""), True))
        messages.append((
            f"{base}/device/{uid}/state",
            json.dumps(device, separators=(",", ":")),
            True,
        ))

    if not discovery:
        return messages

    ha_device = {
        "identifiers": ["iotaudit"],
        "name": "iotaudit",
        "manufacturer": "iotaudit",
        "model": "network audit",
        "sw_version": sw,
    }

    def config(component: str, object_id: str, body: dict) -> tuple[str, str, bool]:
        body = dict(body)
        body["device"] = ha_device
        body.setdefault("availability_topic", f"{base}/availability")
        return (f"{prefix}/{component}/{object_id}/config", json.dumps(body, separators=(",", ":")), True)

    messages.append((f"{base}/availability", "online", True))
    messages.append(config("sensor", "iotaudit_worst_grade", {
        "name": "iotaudit worst grade",
        "unique_id": "iotaudit_worst_grade",
        "state_topic": f"{base}/worst_grade",
        "icon": "mdi:shield-alert",
    }))
    messages.append(config("binary_sensor", "iotaudit_changed", {
        "name": "iotaudit something changed",
        "unique_id": "iotaudit_changed",
        "state_topic": f"{base}/security_relevant",
        "payload_on": "true",
        "payload_off": "false",
        "device_class": "problem",
    }))
    messages.append(config("sensor", "iotaudit_changed_count", {
        "name": "iotaudit changed devices",
        "unique_id": "iotaudit_changed_count",
        "state_topic": f"{base}/changed",
        "icon": "mdi:swap-horizontal",
    }))
    messages.append(config("sensor", "iotaudit_generated", {
        "name": "iotaudit last audit",
        "unique_id": "iotaudit_generated",
        "state_topic": f"{base}/generated",
        "icon": "mdi:clock-outline",
    }))
    messages.append(config("sensor", "iotaudit_summary", {
        "name": "iotaudit summary",
        "unique_id": "iotaudit_summary",
        "state_topic": f"{base}/summary",
        "value_template": "{{ value_json.worst_grade }}",
        "json_attributes_topic": f"{base}/summary",
        "icon": "mdi:lan",
    }))
    for i, device in enumerate(devices):
        uid = uids[i]
        label = device.get("name") or device.get("ip") or f"device {i + 1}"
        if uid != base_ids[i]:
            label = f"{label} (device {i + 1})"
        messages.append(config("sensor", uid, {
            "name": f"iotaudit {label}",
            "unique_id": uid,
            "state_topic": f"{base}/device/{uid}/grade",
            "json_attributes_topic": f"{base}/device/{uid}/state",
            "icon": "mdi:router-wireless",
        }))
    return messages


def publish_ha_summary(
    summary: dict,
    target_spec: str,
    *,
    base_topic: str = "iotaudit",
    discovery: bool = True,
    username: str | None = None,
    password: str | None = None,
) -> int:
    """Publish *summary* to a broker. Raises ValueError or mqttpub.MqttError."""
    from .mqttpub import parse_mqtt_target, publish_many

    target = parse_mqtt_target(target_spec, username=username, password=password)
    messages = ha_mqtt_messages(summary, base_topic=base_topic, discovery=discovery)
    return publish_many(target, messages)


def publish_ha_mqtt(summary: dict, args) -> int:
    """Publish from argparse flags. Returns 0 on success, 1 on failure. Prints one line."""
    import sys

    from .mqttpub import MqttError, parse_mqtt_target

    target = getattr(args, "ha_mqtt", None)
    if not target:
        return 0
    try:
        count = publish_ha_summary(
            summary,
            target,
            base_topic=getattr(args, "ha_mqtt_topic", None) or "iotaudit",
            discovery=getattr(args, "ha_mqtt_discovery", True),
            username=getattr(args, "ha_mqtt_user", None),
        )
        info = parse_mqtt_target(target, username=getattr(args, "ha_mqtt_user", None))
        scheme = "mqtts" if info["tls"] else "mqtt"
        print(f"Published {count} MQTT messages to {scheme}://{info['host']}:{info['port']}")
        return 0
    except (ValueError, OSError, TimeoutError, MqttError) as exc:
        print(f"error: MQTT publish failed: {exc}", file=sys.stderr)
        return 1
