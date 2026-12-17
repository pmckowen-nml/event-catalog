"""Live discovery + drift: sample the broker read-only, compare with the catalog, emit metrics.

Capture format (one message per record), produced either by
    mosquitto_sub -h <broker> -t '#' -F '%I\t%r\t%t\t%p' -W <seconds>
or by `sample()` below (paho, same columns). Payload lines that do not start with a timestamp are
continuations of a multi-line payload.

Nothing here writes to the broker. Payload samples are REDACTED before they leave this module.
"""
from __future__ import annotations

import json
import re
import time
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

from .catalog import Entry, match_entries, slug, specificity
from .draft import finalize, synth

TS = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}")
ID_SEG = re.compile(r"^([A-Z][A-Z0-9]*-\d+|(?=[^/]*\d)[0-9a-fA-F]{6,}|[0-9a-fA-F:]{17}|[0-9a-fA-F-]{20,}|\d+|0x[0-9a-fA-F]+|[a-z]+_[0-9a-f]{6,}|(?=[^/]*\d)[A-Z0-9]{8,})$")
EMAIL = re.compile(r"[\w.+-]+@[\w-]+\.[\w.]+")
IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
TOKENISH = re.compile(r"\b[A-Za-z0-9_\-+/=]{32,}\b")
PII_KEYS = re.compile(r"(^ip$|ip_?addr|email|phone|address|lat|lon|latitude|longitude|gps|location|user|person|name_full|"
                      r"password|secret|token|api_?key|credential|transcript|utterance|text|message|body|prompt|ssid|bssid|mac)", re.I)


@dataclass
class TopicStat:
    topic: str
    count: int = 0
    retained: int = 0
    first_seen: str = ""
    last_seen: str = ""
    samples: list = field(default_factory=list)


def parse_capture(text: str) -> dict[str, TopicStat]:
    stats: dict[str, TopicStat] = {}
    recs, cur = [], None
    for line in text.splitlines():
        if TS.match(line) and line.count("\t") >= 3:
            if cur:
                recs.append(cur)
            ts, ret, topic, payload = line.split("\t", 3)
            cur = [ts, ret, topic, payload]
        elif cur is not None:
            cur[3] += "\n" + line
    if cur:
        recs.append(cur)
    for ts, ret, topic, payload in recs:
        s = stats.setdefault(topic, TopicStat(topic, first_seen=ts))
        s.count += 1
        s.retained += 1 if ret.strip() == "1" else 0
        s.last_seen = ts
        if len(s.samples) < 5:
            s.samples.append(payload)
    return stats


def sample(host: str, seconds: int, port: int = 1883, username: str | None = None, password: str | None = None) -> str:
    """Read-only bounded capture with paho; returns text in the mosquitto_sub -F format above."""
    import paho.mqtt.client as mqtt
    from datetime import datetime, timezone

    lines: list[str] = []

    def on_message(_c, _u, m):
        ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S%z")
        lines.append(f"{ts}\t{1 if m.retain else 0}\t{m.topic}\t{m.payload.decode('utf-8', 'replace')}")

    try:
        c = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=f"event-catalog-drift-{int(time.time())}")
    except AttributeError:  # paho < 2
        c = mqtt.Client(client_id=f"event-catalog-drift-{int(time.time())}")
    if username:
        c.username_pw_set(username, password)
    c.on_connect = lambda cl, *_a, **_k: cl.subscribe("#", qos=0)
    c.on_message = on_message
    c.connect(host, port, 30)
    c.loop_start()
    time.sleep(seconds)
    c.loop_stop()
    c.disconnect()
    return "\n".join(lines)


# ---- grouping + redaction ----------------------------------------------------------------------

def family(topic: str) -> str:
    """Collapse id-like segments to `+` so per-device topics form one family."""
    parts = topic.split("/")
    return "/".join("+" if (i > 0 and ID_SEG.match(p)) else p for i, p in enumerate(parts))


def _shape(samples: list) -> str:
    v = parse_payload(samples[0]) if samples else None
    return ",".join(sorted(v)) if isinstance(v, dict) else type(v).__name__


def families(stats: dict) -> dict[str, str]:
    """concrete topic -> family. Pass 1 collapses id-like segments; pass 2 collapses a segment position
    where >= 3 sibling topics differ only there AND carry the same payload shape (per-job/per-scenario names)."""
    fam = {t: family(t) for t in stats}
    shape = {t: _shape(s.samples) for t, s in stats.items()}
    changed = True
    while changed:
        changed = False
        groups: dict = {}
        for t, f in fam.items():
            parts = f.split("/")
            for i in range(1, len(parts)):
                if parts[i] == "+":
                    continue
                k = ("/".join(parts[:i] + ["+"] + parts[i + 1:]), shape[t])
                groups.setdefault(k, set()).add(parts[i])
        for (pat, shp), vals in groups.items():
            if len(vals) >= 3:
                for t, f in fam.items():
                    if shape[t] == shp and f != pat and _matches(pat, f):
                        fam[t] = pat
                        changed = True
    return fam


def _matches(pat: str, f: str) -> bool:
    a, b = pat.split("/"), f.split("/")
    return len(a) == len(b) and all(x == y or x == "+" for x, y in zip(a, b))


def redact(v, key: str = ""):
    if isinstance(v, dict):
        return {k: redact(x, k) for k, x in list(v.items())[:40]}
    if isinstance(v, list):
        return [redact(x, key) for x in v[:3]]
    if isinstance(v, str):
        if PII_KEYS.search(key):
            return "<redacted>"
        s = EMAIL.sub("<email>", v)
        s = IPV4.sub("<ip>", s)
        s = TOKENISH.sub("<token>", s)
        return s[:80]
    if isinstance(v, (int, float)) and PII_KEYS.search(key):
        return 0
    return v


def parse_payload(p: str):
    p = p.strip()
    try:
        return json.loads(p)
    except (ValueError, TypeError):
        return p


def infer_schema(values: list) -> dict:
    """Draft JSON Schema from observed payloads (types only; values never copied into the schema)."""
    def one(v):
        if isinstance(v, bool):
            return {"type": "boolean"}
        if isinstance(v, (int, float)):
            return {"type": "number"}
        if v is None:
            return {"type": "null"}
        if isinstance(v, list):
            return {"type": "array", **({"items": one(v[0])} if v and not isinstance(v[0], (dict, list)) else {})}
        if isinstance(v, dict):
            return {"type": "object", "properties": {k: one(x) for k, x in v.items()}}
        return {"type": "string"}

    schemas = [one(v) for v in values]
    types = sorted({s["type"] for s in schemas})
    if types == ["object"]:
        props: dict = {}
        for s in schemas:
            for k, v in s.get("properties", {}).items():
                if k in props and props[k].get("type") != v.get("type"):
                    t = props[k]["type"]
                    props[k] = {"type": sorted(set(t if isinstance(t, list) else [t]) | {v["type"]})}
                else:
                    props.setdefault(k, v)
        return {"type": "object", "additionalProperties": True, "properties": props,
                "description": "Draft inferred from observed payloads; tighten before relying on it."}
    if len(types) == 1:
        return {**schemas[0], "description": "Draft inferred from observed payloads (raw, non-JSON or scalar)."}
    return {"type": types, "description": "Draft inferred from observed payloads (mixed types)."}


def _pascal(s: str) -> str:
    words = [w for w in re.split(r"[^A-Za-z0-9]+", s) if w and w != "+"]
    out = "".join(w[:1].upper() + w[1:] for w in words)
    if not out or not out[0].isalpha():
        out = "T" + out
    return out


# ---- compare --------------------------------------------------------------------------------------

@dataclass
class DriftReport:
    window_s: int
    families: dict            # family -> aggregated TopicStat-like dict
    matched: dict             # entry key -> family list
    undocumented: list        # families with no entry
    dead: list                # live/implemented entries with an MQTT topic not seen in the window
    observed_rows: list       # rows for the event_observed table


def compare(stats: dict[str, TopicStat], entries: list[Entry], window_s: int) -> DriftReport:
    fams: dict[str, dict] = {}
    fmap = families(stats)
    for t, s in stats.items():
        f = fmap[t]
        a = fams.setdefault(f, {"family": f, "topics": [], "count": 0, "retained": 0, "first_seen": s.first_seen,
                                "last_seen": s.last_seen, "samples": []})
        a["topics"].append(t)
        a["count"] += s.count
        a["retained"] += s.retained
        a["first_seen"] = min(a["first_seen"], s.first_seen)
        a["last_seen"] = max(a["last_seen"], s.last_seen)
        a["samples"] += s.samples[: max(0, 5 - len(a["samples"]))]
    matched: dict[str, list] = defaultdict(list)
    undocumented, rows = [], []
    for f, a in sorted(fams.items()):
        hits = []
        for t in a["topics"]:
            hits += match_entries(t, entries)
        best = sorted({e.key: e for e in hits}.values(), key=lambda e: -specificity(e.mqtt_topic or ""))
        if best:
            matched[best[0].key].append(f)
        else:
            undocumented.append(f)
        rows.append({"topic_family": f, "example_topic": a["topics"][0], "topic_count": len(a["topics"]),
                     "msg_count": a["count"], "retained_count": a["retained"], "first_seen": a["first_seen"],
                     "last_seen": a["last_seen"], "window_s": window_s,
                     "entry_key": best[0].key if best else None})
    dead = [e.key for e in entries if e.data.get("status") in ("live",) and e.mqtt_topic and e.key not in matched]
    return DriftReport(window_s, fams, dict(matched), undocumented, dead, rows)


def undocumented_entry(fam: dict, window_s: int, org: str = "acme") -> dict:
    f = fam["family"]
    parts = [p for p in f.split("/") if p]
    ctx = slug(parts[1] if parts[0] == org and len(parts) > 1 else parts[0]) or "unknown"
    if not re.match(r"^[a-z]", ctx):
        ctx = "x-" + ctx
    vals = [parse_payload(p) for p in fam["samples"]]
    schema = infer_schema(vals)
    rate = fam["count"] / max(window_s, 1)
    kind = "command" if "/cmd/" in f or f.endswith("/set") or "/set/" in f else "event"
    retained = fam["retained"] > 0 and fam["retained"] >= fam["count"] / 2
    ex_payload = redact(vals[0]) if vals else None
    d = {
        "name": _pascal("/".join(parts if parts[0] != org else parts[1:])),
        "kind": kind, "version": "0.1.0", "status": "live", "undocumented": True,
        "description": f"Observed on the broker but never designed or catalogued (family {f}). Draft entry from live discovery; find the producer and document it, or retire the topic.",
        "context": ctx, "owner": "unknown",
        "transports": {"mqtt": {"topic": f, "convention": "legacy", **({"retained": True} if retained else {})}},
        "envelope": "cloudevents-v1" if isinstance(vals[0] if vals else None, dict) and "specversion" in (vals[0] or {}) else "raw",
        "latency_class": "resident" if rate > 1 else "routed",
        "retention": {"class": "retained-state" if retained else "ephemeral"},
        "pii_class": "internal",
        "producers": [], "consumers": [],
        "payload_schema": schema,
        "examples": [{"payload": ex_payload, "origin": "observed-redacted", "observed_at": fam["last_seen"]}],
        "source": {"seed": "live-discovery", "tickets": [],
                   "evidence": f"read-only capture of '#' on the broker, {window_s}s window; {len(fam['topics'])} concrete topic(s), {fam['count']} msgs"},
        "observed": {"first_seen": fam["first_seen"], "last_seen": fam["last_seen"], "count": fam["count"], "window_s": window_s},
    }
    # the redacted example must validate against the inferred schema; fall back to a synthetic one
    from jsonschema import Draft202012Validator
    if list(Draft202012Validator(schema).iter_errors(ex_payload)):
        d["examples"] = [{"payload": synth(schema), "origin": "synthetic"}]
    return finalize(d)


def metrics_text(report: DriftReport, entries: list[Entry]) -> str:
    by_status: dict[str, int] = defaultdict(int)
    for e in entries:
        by_status[e.data.get("status", "?")] += 1
    undoc_entries = sum(1 for e in entries if e.data.get("undocumented"))
    lines = [
        "# HELP event_catalog_undocumented_topics Topic families seen on the broker with no catalog entry (this run).",
        "# TYPE event_catalog_undocumented_topics gauge",
        f"event_catalog_undocumented_topics {len(report.undocumented)}",
        "# HELP event_catalog_dead_events Catalog entries marked live whose topic was not seen in the window.",
        "# TYPE event_catalog_dead_events gauge",
        f"event_catalog_dead_events {len(report.dead)}",
        "# HELP event_catalog_live_events Catalog entries whose topic was seen in the window.",
        "# TYPE event_catalog_live_events gauge",
        f"event_catalog_live_events {len(report.matched)}",
        "# HELP event_catalog_undocumented_entries Entries created by discovery and still flagged undocumented.",
        "# TYPE event_catalog_undocumented_entries gauge",
        f"event_catalog_undocumented_entries {undoc_entries}",
        "# HELP event_catalog_observed_families Topic families seen in the window.",
        "# TYPE event_catalog_observed_families gauge",
        f"event_catalog_observed_families {len(report.families)}",
        "# HELP event_catalog_entries Catalog entries by status.",
        "# TYPE event_catalog_entries gauge",
    ]
    lines += [f'event_catalog_entries{{status="{k}"}} {v}' for k, v in sorted(by_status.items())]
    lines += ["# HELP event_catalog_drift_last_run_timestamp_seconds Unix time of the last drift run.",
              "# TYPE event_catalog_drift_last_run_timestamp_seconds gauge",
              f"event_catalog_drift_last_run_timestamp_seconds {int(time.time())}"]
    return "\n".join(lines) + "\n"


def report_json(report: DriftReport) -> dict:
    return {"window_s": report.window_s, "families": len(report.families),
            "matched": report.matched, "undocumented": report.undocumented, "dead": report.dead,
            "observed": report.observed_rows}


def write_outputs(report: DriftReport, entries: list[Entry], out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "drift.json").write_text(json.dumps(report_json(report), indent=1, sort_keys=True))
    (out_dir / "event_catalog.prom").write_text(metrics_text(report, entries))
