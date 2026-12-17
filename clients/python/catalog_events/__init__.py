"""catalog_events — publish and subscribe through the event catalog.

    from catalog_events import Catalog, Publisher, subscribe
    cat = Catalog.load()                                  # generated/catalog.json (env EVENT_CATALOG_JSON)
    pub = Publisher(mqtt_client, cat, source="acme://recorder@studio-pc")
    pub.publish("RecordingStarted", {"session_id": "s1", "take": 1, "tracks": 2})
    subscribe(mqtt_client, cat, ["RecordingStarted"], handler)   # handler(entry, envelope, data)

The MQTT client is duck-typed (paho: publish / subscribe / message_callback_add), so the package
depends on jsonschema only. Payloads are validated BEFORE publish and AFTER receive; an invalid
message is never handed to a handler (it goes to `<org>/dlq/<topic>` when a DLQ is enabled).
"""
from __future__ import annotations

import json
import os
import re
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Iterable

from jsonschema import Draft202012Validator

__all__ = ["Catalog", "CatalogEntry", "InvalidEvent", "Publisher", "subscribe", "make_envelope", "topic_for"]
__version__ = "0.1.0"

ENVELOPE_REQUIRED = ("specversion", "id", "source", "type", "time", "schema_version", "data")


class InvalidEvent(ValueError):
    pass


@dataclass
class CatalogEntry:
    raw: dict

    def __getattr__(self, k):
        try:
            return self.raw[k]
        except KeyError as e:
            raise AttributeError(k) from e

    @property
    def validator(self) -> Draft202012Validator:
        v = self.raw.get("_validator")
        if v is None:
            v = self.raw["_validator"] = Draft202012Validator(self.raw["payload_schema"])
        return v

    def errors(self, data) -> list[str]:
        return [e.message for e in self.validator.iter_errors(data)]


class Catalog:
    def __init__(self, doc: dict):
        self.entries = {e["name"]: CatalogEntry(e) for e in doc["entries"]}
        self.org = doc.get("org", "acme")

    @classmethod
    def load(cls, path: str | os.PathLike | None = None) -> "Catalog":
        p = path or os.environ.get("EVENT_CATALOG_JSON")
        if not p:
            here = Path(__file__).resolve()
            for cand in (here.parent / "catalog.json", here.parents[3] / "generated" / "catalog.json"):
                if cand.exists():
                    p = cand
                    break
        if not p:
            raise FileNotFoundError("catalog.json not found; set EVENT_CATALOG_JSON")
        return cls(json.loads(Path(p).read_text()))

    def get(self, name: str) -> CatalogEntry:
        if name not in self.entries:
            raise KeyError(f"{name} is not in the event catalog — add an entry (events/<context>/{name}.yaml) first")
        return self.entries[name]

    def by_type(self, ce_type: str) -> CatalogEntry | None:
        return next((e for e in self.entries.values() if e.raw["ce_type"] == ce_type), None)


def topic_for(entry: CatalogEntry, params: dict | None = None) -> str:
    t = entry.raw.get("mqtt_topic")
    if not t:
        raise InvalidEvent(f"{entry.name} has no MQTT transport")
    params = params or {}

    def sub(m):
        k = m.group(1) or m.group(2)
        if k not in params:
            raise InvalidEvent(f"topic {t} needs param {k}")
        return str(params[k])

    t = re.sub(r"\{([^}]+)\}|<([^>]+)>", sub, t)
    if "+" in t.split("/") or t.endswith("#"):
        raise InvalidEvent(f"topic {t} is a wildcard; pass a concrete topic")
    return t


def make_envelope(entry: CatalogEntry, data, source: str, **ext) -> dict:
    env = {"specversion": "1.0", "id": ext.pop("id", None) or uuid.uuid4().hex, "source": source,
           "type": entry.raw["ce_type"], "time": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
           "schema_version": entry.raw["version"], "datacontenttype": "application/json", "data": data}
    env.update({k: v for k, v in ext.items() if v is not None})
    return env


class Publisher:
    def __init__(self, client, catalog: Catalog, source: str, strict: bool = True):
        self.client, self.catalog, self.source, self.strict = client, catalog, source, strict
        self.published = 0
        self.rejected = 0

    def publish(self, name: str, data, topic_params: dict | None = None, topic: str | None = None, **ext) -> dict:
        e = self.catalog.get(name)
        if e.raw["status"] == "deprecated":
            raise InvalidEvent(f"{name} is deprecated" + (f"; use {e.raw.get('deprecated_by')}" if e.raw.get("deprecated_by") else ""))
        errs = e.errors(data)
        if errs:
            self.rejected += 1
            if self.strict:
                raise InvalidEvent(f"{name}: " + "; ".join(errs[:5]))
        msg = make_envelope(e, data, self.source, **ext) if e.raw["envelope"] == "cloudevents-v1" else data
        t = topic or topic_for(e, topic_params)
        self.client.publish(t, json.dumps(msg, separators=(",", ":")), qos=1, retain=e.raw["retention_class"] == "retained-state")
        self.published += 1
        return msg


def decode(entry: CatalogEntry, payload: bytes | str):
    """-> (envelope|None, data). Raises InvalidEvent on a bad envelope or a payload that fails the schema."""
    try:
        msg = json.loads(payload)
    except (ValueError, TypeError):
        msg = payload.decode() if isinstance(payload, bytes) else payload
    env = None
    if entry.raw["envelope"] == "cloudevents-v1":
        if not isinstance(msg, dict) or any(k not in msg for k in ENVELOPE_REQUIRED):
            raise InvalidEvent(f"{entry.name}: missing CloudEvents envelope fields")
        if msg["type"] != entry.raw["ce_type"]:
            raise InvalidEvent(f"{entry.name}: envelope type {msg['type']} != {entry.raw['ce_type']}")
        if msg["schema_version"].split(".")[0] != entry.raw["version"].split(".")[0]:
            raise InvalidEvent(f"{entry.name}: major version {msg['schema_version']} != catalog {entry.raw['version']}")
        env, data = msg, msg["data"]
    else:
        data = msg
    errs = entry.errors(data)
    if errs:
        raise InvalidEvent(f"{entry.name}: " + "; ".join(errs[:5]))
    return env, data


def subscribe(client, catalog: Catalog, names: Iterable[str], handler: Callable, dlq: bool = True,
              on_invalid: Callable | None = None) -> list[str]:
    """Subscribe to each entry's topic; the handler only ever sees valid messages."""
    topics = []
    for n in names:
        e = catalog.get(n)
        t = e.raw["mqtt_topic"]
        t = re.sub(r"\{[^}]+\}|<[^>]+>", "+", t)

        def cb(_c, _u, m, e=e):
            try:
                env, data = decode(e, m.payload)
            except InvalidEvent as err:
                if on_invalid:
                    on_invalid(e, m, err)
                if dlq:
                    client.publish(f"{catalog.org}/dlq/{m.topic}", json.dumps({"error": str(err), "topic": m.topic}), qos=1)
                return
            if env is not None and env.get("type") != e.raw["ce_type"]:
                return  # shared topic: another entry's message
            handler(e, env, data)

        client.message_callback_add(t, cb)
        client.subscribe(t, qos=1)
        topics.append(t)
    return topics
