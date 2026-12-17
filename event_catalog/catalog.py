"""Load catalog entries and match MQTT topics against them. Pure functions, no I/O beyond reading the repo."""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

import yaml

ROOT = Path(__file__).resolve().parent.parent
KIND_DIRS = {"event": "events", "command": "commands"}


DEFAULT_CONFIG = {"org": "acme", "title": "Event catalog", "servers": {}, "repo_url": ""}


def config(root: Path = ROOT) -> dict:
    """Catalog-wide settings from `catalog.yml` (org prefix, AsyncAPI servers, repo URL)."""
    p = root / "catalog.yml"
    cfg = dict(DEFAULT_CONFIG)
    if p.exists():
        cfg.update(yaml.safe_load(p.read_text()) or {})
    if not re.match(r"^[a-z][a-z0-9-]*$", cfg["org"]):
        raise ValueError(f"catalog.yml: org must be a lowercase slug, got {cfg['org']!r}")
    return cfg


@dataclass
class Entry:
    path: Path
    data: dict
    org: str = DEFAULT_CONFIG["org"]

    @property
    def name(self) -> str:
        return self.data["name"]

    @property
    def kind(self) -> str:
        return self.data["kind"]

    @property
    def key(self) -> str:
        """Stable identity: <kind>:<context>.<Name>."""
        return f"{self.data['kind']}:{self.data['context']}.{self.data['name']}"

    @property
    def mqtt_topic(self) -> str | None:
        return ((self.data.get("transports") or {}).get("mqtt") or {}).get("topic")

    @property
    def ce_type(self) -> str:
        return f"{self.org}.{self.data['context']}.{self.data['name']}"


def entry_files(root: Path = ROOT) -> list[Path]:
    out: list[Path] = []
    for d in KIND_DIRS.values():
        base = root / d
        if base.is_dir():
            out += sorted(base.glob("*/*.yaml"))
    return out


def load(root: Path = ROOT) -> list[Entry]:
    org = config(root)["org"]
    return [Entry(p, yaml.safe_load(p.read_text()), org) for p in entry_files(root)]


def load_text(text: str, path: str = "<mem>", org: str = DEFAULT_CONFIG["org"]) -> Entry:
    return Entry(Path(path), yaml.safe_load(text), org)


def meta_schema(root: Path = ROOT) -> dict:
    return json.loads((root / "meta" / "entry.schema.json").read_text())


def envelope_schema(root: Path = ROOT) -> dict:
    return json.loads((root / "meta" / "envelope.schema.json").read_text())


# ---- topic matching --------------------------------------------------------------------------

_PARAM = re.compile(r"^(\{[^}]*\}|<[^>]*>)$")


def topic_pattern(topic: str) -> re.Pattern:
    """Catalog topic (with `+`, `#`, `{param}` or `<param>` segments) -> regex over concrete topics."""
    parts = topic.split("/")
    rx = []
    for i, p in enumerate(parts):
        if p == "#" and i == len(parts) - 1:
            rx.append("(?:/.*)?" if rx else ".*")
            continue
        seg = "[^/]+" if (p == "+" or _PARAM.match(p)) else re.escape(p)
        rx.append(("/" if rx else "") + seg)
    return re.compile("^" + "".join(rx) + "$")


def is_concrete(topic: str) -> bool:
    return not any(p in ("+", "#") or _PARAM.match(p) for p in topic.split("/"))


def match_entries(topic: str, entries: Iterable[Entry]) -> list[Entry]:
    out = []
    for e in entries:
        t = e.mqtt_topic
        if t and topic_pattern(t).match(topic):
            out.append(e)
    return out


def specificity(topic: str) -> int:
    """More concrete segments = more specific; used to pick the best match."""
    return sum(1 for p in topic.split("/") if is_concrete(p))


def slug(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", s.lower()).strip("-")


def kebab(name: str) -> str:
    return re.sub(r"(?<!^)(?=[A-Z])", "-", name).lower()


def dump_entry(data: dict) -> str:
    order = ["name", "kind", "version", "status", "undocumented", "description", "context", "owner",
             "transports", "envelope", "latency_class", "latency_budget_ms", "retention", "pii_class",
             "producers", "consumers", "payload_schema", "examples", "source", "observed", "deprecated_by"]
    ordered = {k: data[k] for k in order if k in data}
    ordered.update({k: v for k, v in data.items() if k not in ordered})
    return yaml.safe_dump(ordered, sort_keys=False, allow_unicode=True, width=110)


def entry_path(data: dict, root: Path = ROOT) -> Path:
    return root / KIND_DIRS[data["kind"]] / data["context"] / f"{data['name']}.yaml"


def env(name: str, default: str | None = None) -> str | None:
    return os.environ.get(name, default)
