"""CI lint: meta-schema, examples vs payload schema, uniqueness, semver bump rules, PII class.

Every rule returns findings; `run()` exits non-zero on any error. Warnings never fail CI.
"""
from __future__ import annotations

import subprocess
from collections import defaultdict
from pathlib import Path

import yaml
from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError

from .catalog import ROOT, Entry, KIND_DIRS, config, load, meta_schema

# Field names that indicate personal or sensitive data. Matched on the full property name or
# its last `_`-separated token, recursively through nested objects/arrays.
PII_PERSONAL = {"email", "phone", "address", "person", "username", "user", "lat", "lon", "latitude",
                "longitude", "location", "gps", "ip", "transcript", "utterance", "text", "prompt",
                "response", "message", "body", "heart_rate", "hr", "hrv", "weight", "sleep", "steps",
                "spo2", "glucose", "symptom", "medication", "speaker", "voice", "face", "contact"}
PII_SENSITIVE = {"password", "secret", "token", "api_key", "apikey", "credential", "credentials",
                 "iban", "card", "ssn", "account_number", "private_key"}
PII_RANK = {"none": 0, "internal": 1, "personal": 2, "sensitive": 3}


def _prop_names(schema, out=None) -> set[str]:
    out = set() if out is None else out
    if isinstance(schema, dict):
        for k, v in (schema.get("properties") or {}).items():
            out.add(k.lower())
            _prop_names(v, out)
        for key in ("items", "additionalProperties"):
            if isinstance(schema.get(key), dict):
                _prop_names(schema[key], out)
        for key in ("oneOf", "anyOf", "allOf"):
            for s in schema.get(key) or []:
                _prop_names(s, out)
    return out


def required_pii_class(payload_schema: dict) -> str:
    """Minimum PII class implied by the payload's property names (x-pii: false on a property opts out)."""
    level = "none"
    for n in _prop_names(payload_schema):
        toks = {n, n.split("_")[-1]}
        if toks & PII_SENSITIVE:
            return "sensitive"
        if toks & PII_PERSONAL:
            level = "personal"
    return level


def _opted_out(payload_schema: dict) -> set[str]:
    return {k.lower() for k, v in (payload_schema.get("properties") or {}).items()
            if isinstance(v, dict) and v.get("x-pii") is False}


def pii_findings(e: Entry) -> list[str]:
    ps = e.data.get("payload_schema") or {}
    pruned = dict(ps)
    out_ = _opted_out(ps)
    if out_:
        pruned["properties"] = {k: v for k, v in (ps.get("properties") or {}).items() if k.lower() not in out_}
    need = required_pii_class(pruned)
    have = e.data.get("pii_class", "none")
    if PII_RANK[have] < PII_RANK[need]:
        return [f"{e.path}: payload has {need}-looking fields but pii_class={have} "
                f"(raise pii_class or mark the field `x-pii: false`)"]
    return []


# ---- semver ----------------------------------------------------------------------------------

def _v(s: str) -> tuple[int, int, int]:
    a, b, c = s.split(".")
    return int(a), int(b), int(c)


def breaking_changes(old: dict, new: dict, path: str = "") -> list[str]:
    """Changes to a payload JSON Schema that break an existing consumer or producer."""
    out = []
    if not isinstance(old, dict) or not isinstance(new, dict):
        return out
    if old.get("type") and new.get("type") and old.get("type") != new.get("type"):
        out.append(f"{path or '$'}: type {old.get('type')} -> {new.get('type')}")
    oprops, nprops = old.get("properties") or {}, new.get("properties") or {}
    for k in oprops:
        if k not in nprops:
            out.append(f"{path}/{k}: property removed")
        else:
            out += breaking_changes(oprops[k], nprops[k], f"{path}/{k}")
    added_req = set(new.get("required") or []) - set(old.get("required") or [])
    for k in sorted(added_req):
        out.append(f"{path}/{k}: newly required")
    if old.get("additionalProperties", True) is not False and new.get("additionalProperties") is False:
        out.append(f"{path or '$'}: additionalProperties closed")
    if old.get("enum") and new.get("enum") and set(old["enum"]) - set(new["enum"]):
        out.append(f"{path or '$'}: enum values removed")
    if isinstance(old.get("items"), dict) and isinstance(new.get("items"), dict):
        out += breaking_changes(old["items"], new["items"], f"{path}[]")
    return out


def semver_findings(old: dict, new: dict, where: str) -> list[str]:
    ov, nv = _v(old["version"]), _v(new["version"])
    errs = []
    if nv < ov:
        return [f"{where}: version went backwards {old['version']} -> {new['version']}"]
    brk = breaking_changes(old.get("payload_schema") or {}, new.get("payload_schema") or {})
    if brk:
        # 0.x: a minor bump may carry breaking changes (semver §4); >=1.0 needs a major bump.
        ok = nv[0] > ov[0] or (ov[0] == 0 and nv[:2] > ov[:2])
        if not ok:
            errs.append(f"{where}: breaking payload change needs a major bump "
                        f"({old['version']} -> {new['version']}): " + "; ".join(brk))
    elif (old.get("payload_schema") or {}) != (new.get("payload_schema") or {}) and nv[:2] <= ov[:2]:
        errs.append(f"{where}: payload schema changed (additive) without a minor bump "
                    f"({old['version']} -> {new['version']})")
    return errs


def _git_show(ref: str, rel: str, root: Path) -> str | None:
    try:
        return subprocess.run(["git", "show", f"{ref}:{rel}"], cwd=root, capture_output=True,
                              text=True, check=True).stdout
    except (subprocess.CalledProcessError, FileNotFoundError):
        return None


# ---- the rules --------------------------------------------------------------------------------

def lint(entries: list[Entry], root: Path = ROOT, base_ref: str | None = None) -> tuple[list[str], list[str]]:
    errors: list[str] = []
    warnings: list[str] = []
    meta = Draft202012Validator(meta_schema(root))
    org = config(root)["org"]
    names: dict[tuple[str, str], list[Entry]] = defaultdict(list)
    topics: dict[str, list[Entry]] = defaultdict(list)

    for e in entries:
        where = str(e.path.relative_to(root)) if e.path.is_absolute() else str(e.path)
        for err in sorted(meta.iter_errors(e.data), key=lambda x: list(x.path)):
            errors.append(f"{where}: meta-schema: {'/'.join(map(str, err.path)) or '$'}: {err.message}")
        if not isinstance(e.data, dict) or "name" not in e.data:
            continue
        d = e.data
        # file layout = identity
        exp_dir = KIND_DIRS.get(d.get("kind"), "?")
        if e.path.is_absolute():
            rel = e.path.relative_to(root).parts
            if rel[:1] != (exp_dir,) or rel[1:2] != (d.get("context"),) or e.path.stem != d.get("name"):
                errors.append(f"{where}: path must be {exp_dir}/{d.get('context')}/{d.get('name')}.yaml")
        # payload schema is itself a valid schema; examples validate
        ps = d.get("payload_schema") or {}
        try:
            Draft202012Validator.check_schema(ps)
            pv = Draft202012Validator(ps)
            for i, ex in enumerate(d.get("examples") or []):
                for err in pv.iter_errors(ex.get("payload")):
                    errors.append(f"{where}: examples[{i}] does not match payload_schema: {err.message}")
        except SchemaError as ex:
            errors.append(f"{where}: payload_schema is not a valid JSON Schema: {ex.message}")
        errors += pii_findings(e)
        names[(d.get("kind"), d["name"])].append(e)
        t = e.mqtt_topic
        if t:
            topics[t].append(e)
            mq = d["transports"]["mqtt"]
            if mq.get("convention") == "canonical":
                seg = "evt" if d.get("kind") == "event" else "cmd"
                parts = t.split("/")
                if not (len(parts) >= 4 and parts[0] == org and parts[2] == seg):
                    errors.append(f"{where}: canonical topic must be {org}/<svc>/{seg}/...: {t}")
            elif mq.get("convention") == "legacy" and not mq.get("canonical_topic") and not d.get("undocumented"):
                warnings.append(f"{where}: legacy topic without a canonical_topic migration target")
        if d.get("status") == "live" and not d.get("observed") and d.get("source", {}).get("seed") == "live-discovery":
            errors.append(f"{where}: live discovery entry without an observed block")
        if d.get("latency_class") == "direct" and "direct" not in (d.get("transports") or {}):
            warnings.append(f"{where}: latency_class=direct but no transports.direct declared")
        # semver vs the base branch
        if base_ref and e.path.is_absolute():
            old_txt = _git_show(base_ref, str(e.path.relative_to(root)), root)
            if old_txt:
                errors += semver_findings(yaml.safe_load(old_txt), d, where)

    for (kind, n), es in names.items():
        if len(es) > 1:
            errors.append(f"duplicate {kind} name {n}: " + ", ".join(str(x.path.name) for x in es))
    for t, es in topics.items():
        if len(es) > 1 and not all(x.data["transports"]["mqtt"].get("shared_topic") for x in es):
            errors.append(f"topic {t} used by {len(es)} entries without shared_topic: true on all: "
                          + ", ".join(x.name for x in es))
    return errors, warnings


def run(root: Path = ROOT, base_ref: str | None = None) -> int:
    entries = load(root)
    errors, warnings = lint(entries, root, base_ref)
    for w in warnings:
        print("WARN ", w)
    for e in errors:
        print("ERROR", e)
    print(f"lint: {len(entries)} entries, {len(errors)} errors, {len(warnings)} warnings")
    return 1 if errors else 0
