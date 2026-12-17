"""CLI for the event catalog: lint, docs, discover, drift, sql."""
from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path


from . import draft, drift, generate, lint
from .catalog import ROOT, config, load


def cmd_docs(a) -> int:
    entries = load()
    if a.check:
        import tempfile
        import shutil
        with tempfile.TemporaryDirectory() as td:
            t = Path(td)
            for sub in ("events", "commands", "meta", "catalog.yml"):
                if (ROOT / sub).is_dir():
                    shutil.copytree(ROOT / sub, t / sub)
                elif (ROOT / sub).exists():
                    shutil.copy(ROOT / sub, t / sub)
            from .catalog import load as load2
            generate.write_docs(load2(t), t)
            stale = [f for f in ("asyncapi.yaml", "INDEX.md", "catalog.json")
                     if (t / "generated" / f).read_text() != (ROOT / "generated" / f).read_text()]
        if stale:
            print("generated docs are stale (run `python -m event_catalog docs`):", stale)
            return 1
        print("generated docs up to date")
        return 0
    for p in generate.write_docs(entries):
        print("wrote", p.relative_to(ROOT))
    return 0


def cmd_discover(a) -> int:
    text = Path(a.capture).read_text(errors="replace")
    stats = drift.parse_capture(text)
    entries = load()
    rep = drift.compare(stats, entries, a.window)
    res = {"new": 0, "merged": 0, "unchanged": 0}
    if a.apply:
        # promote matched entries to live with an observed block
        for key, fams in rep.matched.items():
            e = next(x for x in entries if x.key == key)
            fam = rep.families[fams[0]]
            d = dict(e.data)
            d["status"] = "live" if d.get("status") != "deprecated" else "deprecated"
            d["observed"] = {"first_seen": fam["first_seen"], "last_seen": fam["last_seen"],
                             "count": sum(rep.families[f]["count"] for f in fams), "window_s": a.window}
            res[draft.write_entry(d)] += 1
        for f in rep.undocumented:
            res[draft.write_entry(drift.undocumented_entry(rep.families[f], a.window, config()["org"]))] += 1
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    summary = {"captured_at": a.captured_at, "window_s": a.window, "concrete_topics": len(stats),
               "families": len(rep.families), "matched_entries": len(rep.matched),
               "undocumented_families": len(rep.undocumented), "dead": rep.dead, "write": res,
               "observed": rep.observed_rows}
    (out / f"observed-{a.captured_at[:10]}.json").write_text(json.dumps(summary, indent=1, sort_keys=True))
    print(json.dumps({k: v for k, v in summary.items() if k != "observed"}, indent=1))
    return 0


def cmd_drift(a) -> int:
    """The scheduled verifier: sample read-only, compare, emit metrics (+ optional event_observed rows)."""
    text = drift.sample(a.host, a.seconds, a.port, os.environ.get("MQTT_USERNAME"), os.environ.get("MQTT_PASSWORD"))
    stats = drift.parse_capture(text)
    entries = load()
    rep = drift.compare(stats, entries, a.seconds)
    drift.write_outputs(rep, entries, Path(a.out))
    if a.dsn or os.environ.get("EVENT_CATALOG_DSN"):
        snap = datetime.now(timezone.utc).isoformat()
        generate.run_sql(a.dsn or os.environ["EVENT_CATALOG_DSN"], generate.observed_sql(rep.observed_rows, snap))
    print(drift.metrics_text(rep, entries))
    return 0


def cmd_sql(a) -> int:
    entries = load()
    mig = "\n".join(p.read_text() for p in sorted((ROOT / "migrations").glob("*.sql")))
    body = generate.load_sql(entries)
    if a.observed:
        doc = json.loads(Path(a.observed).read_text())
        body += generate.observed_sql(doc["observed"], doc.get("captured_at") or datetime.now(timezone.utc).isoformat())
    if a.emit:
        Path(a.emit).write_text(mig + "\n" + body)
        print("wrote", a.emit)
        return 0
    dsn = a.dsn or os.environ.get("EVENT_CATALOG_DSN")
    if not dsn:
        print("no DSN (--dsn or EVENT_CATALOG_DSN); use --emit FILE for a dry run", file=sys.stderr)
        return 2
    generate.run_sql(dsn, mig)
    generate.run_sql(dsn, body)
    print(f"loaded {len(entries)} entries")
    return 0



def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="event_catalog")
    sp = p.add_subparsers(dest="cmd", required=True)
    x = sp.add_parser("lint"); x.add_argument("--base-ref")
    x = sp.add_parser("docs"); x.add_argument("--check", action="store_true")
    x = sp.add_parser("discover"); x.add_argument("capture"); x.add_argument("--window", type=int, required=True)
    x.add_argument("--captured-at", default=datetime.now(timezone.utc).isoformat()); x.add_argument("--out", default="discovery-out")
    x.add_argument("--apply", action="store_true")
    x = sp.add_parser("drift"); x.add_argument("--host", default=os.environ.get("MQTT_HOST", "localhost"))
    x.add_argument("--port", type=int, default=1883); x.add_argument("--seconds", type=int, default=600)
    x.add_argument("--out", default="drift-out"); x.add_argument("--dsn")
    x = sp.add_parser("sql"); x.add_argument("--dsn"); x.add_argument("--emit"); x.add_argument("--observed")
    a = p.parse_args(argv)
    if a.cmd == "lint":
        return lint.run(ROOT, a.base_ref)
    if a.cmd == "docs":
        return cmd_docs(a)
    if a.cmd == "discover":
        return cmd_discover(a)
    if a.cmd == "drift":
        return cmd_drift(a)
    if a.cmd == "sql":
        return cmd_sql(a)
    return 2


if __name__ == "__main__":
    sys.exit(main())
