"""HTML report rendering."""

from __future__ import annotations

import datetime as dt
import math

from jinja2 import Environment, PackageLoader

from . import __version__
from .traffic import BUCKET_S

MAX_CHART_BARS = 120


def format_bytes(value) -> str:
    """Readable decimal size for the report. Saved JSON keeps the exact byte count."""
    if value is None:
        return "0 bytes"
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        return str(value)
    if value < 1000:
        return "1 byte" if value == 1 else f"{value} bytes"
    size = float(value)
    units = ["KB", "MB", "GB", "TB"]
    for unit in units:
        size /= 1000
        if round(size, 1) < 1000 or unit == units[-1]:
            text = f"{size:.1f}"
            if text.endswith(".0"):
                text = text[:-2]
            return f"{text} {unit}"
    return str(value)


def format_elapsed(seconds: int) -> str:
    if seconds < 60:
        return f"{seconds} s"
    hours, rest = divmod(int(seconds), 3600)
    minutes, secs = divmod(rest, 60)
    parts = []
    if hours:
        parts.append(f"{hours} h")
    if minutes:
        parts.append(f"{minutes} min")
    if secs:
        parts.append(f"{secs} s")
    return " ".join(parts)


def traffic_timeline(series: dict | None) -> dict | None:
    """Chart data with silent intervals kept, in time order.

    The saved series only stores 10 s buckets that carried outgoing internet
    traffic. Drawing just those buckets put two uploads hours apart side by
    side. Long captures are combined into wider bars, at most MAX_CHART_BARS.
    """
    if not series:
        return None
    points: dict[int, float] = {}
    for key, value in series.items():
        try:
            start = int(key)
            amount = float(value)
        except (TypeError, ValueError, OverflowError):
            return None
        if not math.isfinite(amount) or amount < 0:
            return None
        if amount.is_integer():
            amount = int(amount)
        points[start] = points.get(start, 0) + amount
    first, last = min(points), max(points)
    count = (last - first) // BUCKET_S + 1
    factor = max(1, math.ceil(count / MAX_CHART_BARS))
    width = BUCKET_S * factor
    bars_count = math.ceil(count / factor)
    values: list = [0] * bars_count
    for start, amount in points.items():
        values[(start - first) // width] += amount
    silent = count - sum(1 for amount in points.values() if amount > 0)
    peak = max(values)
    bars = []
    for i, amount in enumerate(values):
        begin = i * width
        end = min((i + 1) * width, count * BUCKET_S)
        height = 0 if amount == 0 else max(2, int(amount / peak * 80))
        bars.append({
            "height": height,
            "silent": amount == 0,
            "title": f"{format_elapsed(begin)} to {format_elapsed(end)}: {format_bytes(amount)}",
        })
    peak_index = values.index(peak)
    return {
        "bars": bars,
        "width": format_elapsed(width),
        "combined": factor > 1,
        "duration": format_elapsed(count * BUCKET_S),
        "peak": format_bytes(peak),
        "peak_start": format_elapsed(peak_index * width),
        "peak_end": format_elapsed(min((peak_index + 1) * width, count * BUCKET_S)),
        "total": format_bytes(sum(points.values())),
        "silent": format_elapsed(silent * BUCKET_S) if silent else None,
    }


SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def sorted_findings(findings) -> list[dict]:
    """Most serious findings first; findings of the same severity keep their order."""
    items = [f for f in (findings or []) if isinstance(f, dict)]
    return sorted(items, key=lambda f: SEVERITY_RANK.get(str(f.get("severity") or "").lower(), 5))


def device_overview(devices: list[dict]) -> list[dict]:
    """One row per device, worst grade first, with a link to the device section."""
    rows = []
    for index, d in enumerate(devices, 1):
        grade = d.get("grade")
        letter = grade if isinstance(grade, str) and len(grade) == 1 and grade in "ABCDEF" else None
        findings = sorted_findings(d.get("findings"))
        serious = [f for f in findings if f.get("severity") in ("critical", "high")]
        name = d.get("hostname") or d.get("profile") or d.get("looks_like") or d.get("vendor") or ""
        rows.append({
            "anchor": f"device-{index}",
            "ip": d.get("ip"),
            "name": name if name != d.get("ip") else "",
            "grade": letter,
            "score": d.get("score"),
            "serious": len(serious),
            "first": serious[0].get("title") if serious else None,
            "index": index,
        })

    def order(row):
        g = row["grade"]
        score = row["score"]
        numeric = score if isinstance(score, (int, float)) and not isinstance(score, bool) else 101
        return (g is None, -"ABCDEF".index(g) if g else 0, numeric, row["index"])

    return sorted(rows, key=order)


GEOIP_SAVED_WARNING = (
    "The country database given with --geoip could not be used as requested. "
    "Destination countries in this report may come from the default database or be missing."
)


def saved_capture_warnings(warnings, geo_note: str | None = None) -> list[str]:
    # Warnings suitable for saving in the saved list of devices for reports made later.
    saved: list[str] = []
    for warning in warnings or []:
        if geo_note and warning == geo_note:
            # The terminal names the file; a saved audit should not carry its path.
            warning = GEOIP_SAVED_WARNING
        if warning not in saved:
            saved.append(warning)
    return saved


def attach_capture_warnings(devices: list[dict], warnings, geo_note: str | None = None) -> None:
    # Keep capture warnings in the saved list of devices for reports made later.
    saved = saved_capture_warnings(warnings, geo_note)
    if saved:
        for device in devices:
            device["capture_warnings"] = list(saved)


def _with_saved_warnings(devices: list[dict], meta: dict | None) -> dict:
    meta = dict(meta or {})
    current = meta.get("warnings") or []
    saved_any = any(isinstance(d, dict) and d.get("capture_warnings") for d in devices or [])
    if not saved_any:
        return meta
    merged = list(current) if isinstance(current, (list, tuple)) else [current]
    for d in devices:
        if not isinstance(d, dict):
            continue
        saved = d.get("capture_warnings")
        if isinstance(saved, list):
            for warning in saved:
                if isinstance(warning, str) and warning and warning not in merged:
                    merged.append(warning)
    if merged:
        meta["warnings"] = merged
    return meta


def render_html(devices: list[dict], meta: dict | None = None) -> str:
    env = Environment(loader=PackageLoader("iotaudit", "templates"),
                      autoescape=True)  # names come from the network: always escape
    env.globals["traffic_timeline"] = traffic_timeline
    env.filters["data_size"] = format_bytes
    env.filters["elapsed"] = format_elapsed
    env.globals["device_overview"] = device_overview
    env.filters["by_severity"] = sorted_findings
    tpl = env.get_template("report.html.j2")
    return tpl.render(devices=devices, meta=_with_saved_warnings(devices, meta), version=__version__,
                      generated=dt.datetime.now().strftime("%Y-%m-%d %H:%M"))
