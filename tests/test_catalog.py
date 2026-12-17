"""Unit tests: each lint rule can fail (mutation-style), generators are deterministic, client round-trips."""
import json
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "clients" / "python"))

from event_catalog import draft, drift, generate, lint  # noqa: E402
from event_catalog.__main__ import main  # noqa: E402
from event_catalog.catalog import Entry, config, load, topic_pattern  # noqa: E402

GOOD = {
    "name": "WidgetMoved", "kind": "event", "version": "1.0.0", "status": "proposed",
    "description": "A widget moved somewhere.", "context": "demo", "owner": "repo:demo",
    "transports": {"mqtt": {"topic": "acme/demo/evt/widget-moved", "convention": "canonical"}},
    "envelope": "cloudevents-v1", "latency_class": "routed", "retention": {"class": "days-30"},
    "pii_class": "none", "producers": ["demo"], "consumers": [],
    "payload_schema": {"type": "object", "required": ["widget_id"], "properties": {"widget_id": {"type": "string"}, "x": {"type": "number"}}},
    "examples": [{"payload": {"widget_id": "w1", "x": 1}, "origin": "synthetic"}],
    "source": {"seed": "manual", "tickets": []},
}


def mk(tmp_path, data, name=None):
    d = json.loads(json.dumps(data))
    p = tmp_path / ("events" if d["kind"] == "event" else "commands") / d["context"] / f"{name or d['name']}.yaml"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(yaml.safe_dump(d))
    return Entry(p, d)


@pytest.fixture
def troot(tmp_path):
    (tmp_path / "meta").mkdir()
    for f in ("entry.schema.json", "envelope.schema.json"):
        (tmp_path / "meta" / f).write_text((ROOT / "meta" / f).read_text())
    return tmp_path


def errs(troot, *entries):
    return lint.lint(list(entries), troot)[0]


def test_good_entry_is_clean(troot):
    assert errs(troot, mk(troot, GOOD)) == []


def test_meta_schema_violation(troot):
    bad = {**GOOD, "status": "shipped"}
    assert any("meta-schema" in e for e in errs(troot, mk(troot, bad)))


def test_example_must_match_payload(troot):
    bad = {**GOOD, "examples": [{"payload": {"x": "nope"}}]}
    assert any("examples[0]" in e for e in errs(troot, mk(troot, bad)))


def test_duplicate_names(troot):
    a = mk(troot, GOOD)
    b = mk(troot, {**GOOD, "context": "other", "transports": {"mqtt": {"topic": "acme/other/evt/x"}}})
    assert any("duplicate" in e for e in errs(troot, a, b))


def test_shared_topic_needs_flag(troot):
    a = mk(troot, GOOD)
    b = mk(troot, {**GOOD, "name": "WidgetSpun"})
    assert any("shared_topic" in e for e in errs(troot, a, b))
    t = {"mqtt": {"topic": GOOD["transports"]["mqtt"]["topic"], "shared_topic": True}}
    assert errs(troot, mk(troot, {**GOOD, "transports": t}), mk(troot, {**GOOD, "name": "WidgetSpun", "transports": t})) == []


def test_canonical_topic_shape(troot):
    bad = {**GOOD, "transports": {"mqtt": {"topic": "acme/demo/widget-moved", "convention": "canonical"}}}
    assert any("canonical topic" in e for e in errs(troot, mk(troot, bad)))


def test_path_must_match_identity(troot):
    assert any("path must be" in e for e in errs(troot, mk(troot, GOOD, name="Other")))


def test_pii_requires_class(troot):
    ps = {"type": "object", "properties": {"email": {"type": "string"}}}
    bad = {**GOOD, "payload_schema": ps, "examples": [{"payload": {"email": "a"}}]}
    assert any("pii_class" in e for e in errs(troot, mk(troot, bad)))
    assert errs(troot, mk(troot, {**bad, "pii_class": "personal"})) == []
    tok = {**bad, "payload_schema": {"type": "object", "properties": {"api_token": {"type": "string"}}},
           "examples": [{"payload": {"api_token": "x"}}], "pii_class": "personal"}
    assert any("sensitive" in e for e in errs(troot, mk(troot, tok)))


def test_pii_opt_out(troot):
    ps = {"type": "object", "properties": {"text": {"type": "string", "x-pii": False}}}
    assert errs(troot, mk(troot, {**GOOD, "payload_schema": ps, "examples": [{"payload": {"text": "a"}}]})) == []


def test_semver_breaking_needs_major():
    new = json.loads(json.dumps(GOOD))
    del new["payload_schema"]["properties"]["x"]
    assert lint.semver_findings(GOOD, new, "f")                      # removed prop, same version
    assert lint.semver_findings(GOOD, {**new, "version": "1.1.0"}, "f")  # minor is not enough
    assert lint.semver_findings(GOOD, {**new, "version": "2.0.0"}, "f") == []
    req = json.loads(json.dumps(GOOD))
    req["payload_schema"]["required"].append("x")
    assert any("newly required" in m for m in lint.semver_findings(GOOD, req, "f"))


def test_semver_additive_needs_minor():
    add = json.loads(json.dumps(GOOD))
    add["payload_schema"]["properties"]["y"] = {"type": "string"}
    assert lint.semver_findings(GOOD, add, "f")
    assert lint.semver_findings(GOOD, {**add, "version": "1.1.0"}, "f") == []
    assert lint.semver_findings(GOOD, {**GOOD, "version": "0.9.0"}, "f")  # backwards


def test_semver_zero_major_minor_ok():
    old = {**GOOD, "version": "0.1.0"}
    new = json.loads(json.dumps(old))
    del new["payload_schema"]["properties"]["x"]
    new["version"] = "0.2.0"
    assert lint.semver_findings(old, new, "f") == []


def test_topic_pattern():
    assert topic_pattern("acme/a/evt/+").match("acme/a/evt/x")
    assert not topic_pattern("acme/a/evt/+").match("acme/a/evt/x/y")
    assert topic_pattern("studio/meters/{channel}").match("studio/meters/3")
    assert topic_pattern("zigbee2mqtt/#").match("zigbee2mqtt/bridge/state")


def test_discovery_redacts_and_flags():
    cap = ("2026-11-13T10:00:00-0500\t0\tzigbee2mqtt/0x00158d0001\t{\"temperature\": 21.5, \"ssid\": \"home\", \"ip\": \"172.16.1.5\"}\n"
           "2026-11-13T10:00:01-0500\t0\tzigbee2mqtt/0x00158d0002\t{\"temperature\": 20}\n")
    stats = drift.parse_capture(cap)
    rep = drift.compare(stats, [], 60)
    assert rep.undocumented == ["zigbee2mqtt/+"]
    d = drift.undocumented_entry(rep.families["zigbee2mqtt/+"], 60)
    ex = d["examples"][0]["payload"]
    assert ex.get("ssid") == "<redacted>" and ex.get("ip") == "<redacted>"
    assert d["undocumented"] and d["status"] == "live"


def test_repo_catalog_lints_green():
    errors, _ = lint.lint(load(ROOT), ROOT)
    assert errors == []


def test_generated_docs_deterministic():
    ents = load(ROOT)
    assert generate.index_md(ents, ROOT) == generate.index_md(ents, ROOT)
    a = generate.asyncapi(ents)
    assert a["asyncapi"] == "3.0.0" and a["channels"]


def test_load_sql_escapes_quotes():
    e = Entry(ROOT / "events/demo/WidgetMoved.yaml", {**GOOD, "description": "it's moved"})
    sql = generate.load_sql([e], ROOT, sha="abc")
    assert "it''s moved" in sql and sql.startswith("BEGIN;") and sql.rstrip().endswith("COMMIT;")


def test_client_roundtrip():
    import catalog_events as ne
    row = generate.row(Entry(ROOT / "events/demo/WidgetMoved.yaml", GOOD), ROOT)
    cat = ne.Catalog({"org": "acme", "entries": [row]})

    class Fake:
        def __init__(self):
            self.sent, self.cbs = [], {}

        def publish(self, t, p, qos=0, retain=False):
            self.sent.append((t, p))

        def subscribe(self, t, qos=0):
            pass

        def message_callback_add(self, t, cb):
            self.cbs[t] = cb

    c = Fake()
    pub = ne.Publisher(c, cat, source="acme://test")
    pub.publish("WidgetMoved", {"widget_id": "w1"})
    with pytest.raises(ne.InvalidEvent):
        pub.publish("WidgetMoved", {"x": 1})
    got = []
    ne.subscribe(c, cat, ["WidgetMoved"], lambda e, env, d: got.append(d))

    class M:
        def __init__(self, t, p):
            self.topic, self.payload = t, p.encode()

    t, p = c.sent[0]
    c.cbs[t](None, None, M(t, p))
    c.cbs[t](None, None, M(t, json.dumps({"data": {}})))  # invalid -> DLQ, not the handler
    assert got == [{"widget_id": "w1"}]
    assert c.sent[-1][0] == f"acme/dlq/{t}"


def test_org_prefix_is_configurable(troot):
    (troot / "catalog.yml").write_text("org: globex\n")
    assert config(troot)["org"] == "globex"
    bad = mk(troot, GOOD)  # acme/... topic, but the catalog says globex
    assert any("canonical topic must be globex/" in e for e in errs(troot, bad))
    ok = {**GOOD, "transports": {"mqtt": {"topic": "globex/demo/evt/widget-moved", "convention": "canonical"}}}
    assert errs(troot, mk(troot, ok)) == []
    (troot / "catalog.yml").write_text("org: Not A Slug\n")
    with pytest.raises(ValueError):
        config(troot)


def test_legacy_topic_without_target_warns(troot):
    leg = {**GOOD, "transports": {"mqtt": {"topic": "old/widgets", "convention": "legacy"}}}
    errors, warnings = lint.lint([mk(troot, leg)], troot)
    assert errors == [] and any("canonical_topic" in w for w in warnings)


def test_ce_type_uses_org():
    e = next(x for x in load(ROOT) if x.name == "RecordingStarted")
    assert e.ce_type == f"{config(ROOT)['org']}.session.RecordingStarted"


def test_generated_docs_are_current():
    assert main(["docs", "--check"]) == 0


def test_discover_on_example_capture(tmp_path):
    stats = drift.parse_capture((ROOT / "examples" / "broker-capture.txt").read_text())
    rep = drift.compare(stats, load(ROOT), 60)
    assert rep.undocumented == ["lights/+/state"]
    assert "event:mixer.MeterReading" in rep.matched          # legacy {channel} topic matched
    assert "event:session.RecordingStarted" in rep.matched
    d = drift.undocumented_entry(rep.families["lights/+/state"], 60, org="acme")
    assert d["name"] == "LightsState" and d["context"] == "lights"
    assert d["examples"][0]["payload"]["ip"] == "<redacted>"
    assert d["transports"]["mqtt"]["retained"] is True
    assert draft.write_entry(d, tmp_path) == "new" and draft.write_entry(d, tmp_path) == "unchanged"
