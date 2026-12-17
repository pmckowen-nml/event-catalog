# event-catalog

A catalog of every event and command in an event-driven system, kept as one YAML file per entry in git and checked by CI.

Every entry answers the same questions:

| Question | Field |
|---|---|
| What is it called, and what does it mean? | `name`, `kind` (event or command), `description`, `context` |
| What does the message look like? | `payload_schema` (JSON Schema 2020-12), `examples`, `envelope` (CloudEvents 1.0 or raw) |
| How does it travel? | `transports.mqtt` / `transports.pubsub` / `transports.direct` |
| Who sends it and who listens? | `producers`, `consumers`, `owner` |
| How fast must it be handled? | `latency_class`, `latency_budget_ms` |
| How long is it kept, and is it personal data? | `retention`, `pii_class` |
| Where is it in its life? | `status` (proposed → implemented → live → deprecated), `version`, `deprecated_by` |

From those files the tool generates a browsable index, an AsyncAPI 3.0 document, a JSON index for clients, and SQL tables. It can also sample a live MQTT broker and report the topics nobody documented.

The repository ships with a small invented example: the event bus of the "Acme" home recording studio (17 entries in [`events/`](events) and [`commands/`](commands)). Browse it in [`generated/INDEX.md`](generated/INDEX.md).

## Why

Event-driven systems drift. A producer adds a field, a consumer starts depending on a topic no one wrote down, and a renamed topic stays live for years because nobody knows who still reads it. A wiki page goes stale the first time someone forgets it.

This catalog treats the event vocabulary as data with a contract:

- **Git is the source of truth.** Every change to an event is a reviewed diff.
- **CI enforces the rules.** Examples must validate against their schema. Payload changes need the right semantic-version bump. Personal-looking fields need a matching privacy class. Canonical topics follow one naming convention.
- **Everything else is generated.** The index, AsyncAPI, JSON and SQL are derived from the YAML and checked for staleness, so they cannot disagree with it.
- **Reality is compared with the design.** `discover` and `drift` read what is actually on the broker and report entries that are never seen and topics that were never designed.

## Quick start

Requires Python 3.10+.

```sh
python -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt

python -m event_catalog lint            # the CI rules
python -m event_catalog docs            # regenerate generated/
python -m event_catalog docs --check    # fail if generated/ is stale
python -m pytest -q                     # unit tests
```

Load the catalog into PostgreSQL (optional, needs `pip install "psycopg[binary]"`):

```sh
python -m event_catalog sql --emit catalog.sql                 # dry run: write the SQL to a file
python -m event_catalog sql --dsn postgresql://user:pw@host/db  # or set EVENT_CATALOG_DSN
```

## Worked example: adding an event

Say the recorder should announce when an input clips during a take. Create `events/session/InputClipped.yaml`. The path must be `events/<context>/<Name>.yaml`:

```yaml
name: InputClipped
kind: event
version: 0.1.0
status: proposed
description: An armed input hit 0 dBFS during a take.
context: session
owner: repo:recorder
transports:
  mqtt:
    topic: acme/recorder/evt/input-clipped
    convention: canonical
envelope: cloudevents-v1
latency_class: routed
retention:
  class: days-30
pii_class: none
producers: [recorder]
consumers: [studio-dashboard]
payload_schema:
  type: object
  required: [session_id, take, channel]
  properties:
    session_id: {type: string}
    take: {type: integer, minimum: 1}
    channel: {type: integer, minimum: 1}
examples:
  - payload: {session_id: ses-20260115-a1, take: 3, channel: 2}
source:
  seed: manual
```

Then run `python -m event_catalog lint` and `python -m event_catalog docs`. Some of the mistakes lint catches:

- an example that does not match `payload_schema`
- a topic like `acme/recorder/input-clipped` marked `canonical` (it must be `acme/<svc>/evt/<name>`)
- a field named `email` or `text` with `pii_class: none`
- a second entry on the same topic without `shared_topic: true`

Later, removing `channel` from a released `1.0.0` entry without going to `2.0.0` fails `lint --base-ref origin/main`. That check compares each entry with its version on the base branch.

## Worked example: finding undocumented topics

[`examples/broker-capture.txt`](examples/broker-capture.txt) is a few seconds of broker traffic in `mosquitto_sub -F '%I\t%r\t%t\t%p'` format:

```sh
python -m event_catalog discover examples/broker-capture.txt --window 60 --out discovery-out
```

The report matches `studio/meters/1` and `studio/meters/2` to the legacy `MeterReading` entry through its `{channel}` parameter. It collapses `lights/desk-lamp/state`, `lights/ceiling/state` and `lights/hallway/state` into one family, `lights/+/state`, and reports that family as undocumented. Entries marked `live` that were not seen in the window are listed as `dead`. With `--apply`, discovery writes a draft entry for each undocumented family: it infers a schema from the payloads, redacts the example (the `ip` field becomes `<redacted>`) and flags the entry `undocumented: true` for a human to finish.

`drift` does the same against a live broker. It subscribes read-only to `#` for a bounded window and writes a JSON report plus Prometheus metrics:

```sh
MQTT_HOST=localhost python -m event_catalog drift --seconds 600 --out drift-out
```

## Layout

```
catalog.yml               org prefix, title, AsyncAPI servers
events/<context>/*.yaml   one file per event
commands/<context>/*.yaml one file per command
meta/                     JSON Schemas for an entry and for the CloudEvents envelope
generated/                INDEX.md, asyncapi.yaml, catalog.json (never edited by hand)
event_catalog/            the tool: catalog loading, lint, generators, discovery/drift
clients/python/           catalog_events: validated publish/subscribe for MQTT clients
migrations/, queries/     PostgreSQL schema and saved queries
examples/                 a sample broker capture for `discover`
tests/                    unit tests, including one that each lint rule can fail
```

## Design notes

- **Identity is the file path.** `<kind>:<context>.<Name>` is the stable key, and lint rejects a file whose path disagrees with its contents. Renaming an event is a visible move in review, never a silent edit.
- **One topic convention, with a way out.** Canonical topics are `<org>/<service>/evt/<event-kebab>` and `<org>/<service>/cmd/<verb>`. The org comes from `catalog.yml`. Existing producers that predate the convention are recorded as `convention: legacy` with a `canonical_topic` migration target, so the debt is countable (`SELECT count(*) FROM event_def WHERE mqtt_convention = 'legacy'`) instead of hidden.
- **Semantic versioning is checked, not trusted.** Removing a property, adding a required one, changing a type, closing `additionalProperties` or removing an enum value is breaking and needs a major bump. Any other schema change needs a minor bump. `0.x` versions may break on a minor bump, as semver allows.
- **Privacy is a lint rule.** Property names are matched against personal (`email`, `location`, `text`, …) and sensitive (`password`, `token`, …) vocabularies, recursively. A field that only looks personal can opt out with `x-pii: false`.
- **Latency is a declared class.** `resident` (always-on service), `routed` (on-demand task, the default), `inline` (trivial router logic) or `direct`. `direct` covers real-time paths such as MIDI clock that must never wait on a broker. The catalog documents them and the bus carries only a derived copy (see `TempoChanged`).
- **Discovery never writes to the broker**, and payload samples are redacted before they leave the module.
- **The client refuses invalid messages at both ends.** `catalog_events.Publisher` validates before publishing and wraps the payload in a CloudEvents envelope. `subscribe` validates on receipt and sends failures to `<org>/dlq/<topic>`, so a handler only ever sees valid data.

## License

MIT. See [LICENSE](LICENSE).
