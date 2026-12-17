"""Draft entries: synthesise examples, fill derived fields, and merge-write entries without clobbering edits.

Used by live discovery (`drift.py`). An existing file is merged (refs, producers, consumers, observed),
never replaced, except that `status` may be promoted (proposed -> implemented -> live) and never demoted.
"""
from __future__ import annotations

from pathlib import Path

import yaml

from .catalog import ROOT, dump_entry, entry_path
from .lint import required_pii_class

STATUS_RANK = {"proposed": 0, "implemented": 1, "live": 2, "deprecated": 3}


def synth(schema: dict, key: str = "x"):
    t = schema.get("type")
    if "enum" in schema:
        return schema["enum"][0]
    if "const" in schema:
        return schema["const"]
    if isinstance(t, list):
        t = [x for x in t if x != "null"][0] if [x for x in t if x != "null"] else "null"
    if t == "object" or (t is None and "properties" in schema):
        req = schema.get("required") or []
        props = schema.get("properties") or {}
        return {k: synth(v, k) for k, v in props.items() if k in req or len(props) <= 12}
    if t == "array":
        it = schema.get("items")
        if schema.get("maxItems") == 0:
            return []
        return [synth(it, key)] if isinstance(it, dict) and it else []
    if t in ("number", "integer"):
        lo = schema.get("minimum", 1)
        return int(lo) if t == "integer" else lo
    if t == "boolean":
        return True
    if t == "null":
        return None
    if schema.get("format") == "date-time":
        return "2026-01-01T12:00:00Z"
    if schema.get("examples"):
        return schema["examples"][0]
    if schema.get("pattern") or schema.get("minLength"):
        return "x" * max(int(schema.get("minLength", 8)), 8)
    return f"example-{key}"


# ---- merge-write ----------------------------------------------------------------------------

def _uniq(xs):
    out = []
    for x in xs:
        if x and x not in out:
            out.append(x)
    return out


def write_entry(data: dict, root: Path = ROOT) -> str:
    """Create or merge. Returns 'new' | 'merged' | 'unchanged'."""
    p = entry_path(data, root)
    if p.exists():
        old = yaml.safe_load(p.read_text())
        merged = dict(old)
        merged["producers"] = _uniq(old.get("producers", []) + data.get("producers", []))
        merged["consumers"] = _uniq(old.get("consumers", []) + data.get("consumers", []))
        osrc, nsrc = old.get("source", {}), data.get("source", {})
        merged["source"] = dict(osrc)
        merged["source"]["tickets"] = _uniq(osrc.get("tickets", []) + nsrc.get("tickets", []))
        if nsrc.get("evidence") and nsrc.get("evidence") not in (osrc.get("evidence") or ""):
            merged["source"]["evidence"] = ((osrc.get("evidence") or "") + " | " + nsrc["evidence"]).strip(" |")
        if STATUS_RANK.get(data.get("status"), 0) > STATUS_RANK.get(old.get("status"), 0) and old.get("status") != "deprecated":
            merged["status"] = data["status"]
        if data.get("observed"):
            merged["observed"] = data["observed"]
            if data.get("examples") and not any(e.get("origin") == "observed-redacted" for e in old.get("examples", [])):
                merged["examples"] = data["examples"] + old.get("examples", [])
        if merged == old:
            return "unchanged"
        p.write_text(dump_entry(merged))
        return "merged"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(dump_entry(data))
    return "new"


def finalize(d: dict) -> dict:
    """Fill derived fields (pii class floor, examples) so a seeded entry lints green."""
    ps = d["payload_schema"]
    need = required_pii_class(ps)
    rank = {"none": 0, "internal": 1, "personal": 2, "sensitive": 3}
    if rank[need] > rank[d.get("pii_class", "none")]:
        d["pii_class"] = need
    if not d.get("examples"):
        d["examples"] = [{"payload": synth(ps), "origin": "synthetic"}]
    return d


