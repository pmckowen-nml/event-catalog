-- Event catalog storage (PostgreSQL). Idempotent: safe to run on every load.
-- Git is the source of truth; these tables are a queryable projection of it.
CREATE TABLE IF NOT EXISTS schema_migrations (
  version     integer PRIMARY KEY,
  applied_at  timestamptz NOT NULL DEFAULT now()
);

-- One row per catalog entry (event or command). Rebuilt from git on every load (git is the source of truth).
CREATE TABLE IF NOT EXISTS event_def (
  key               text PRIMARY KEY,          -- <kind>:<context>.<Name>
  name              text NOT NULL,
  kind              text NOT NULL CHECK (kind IN ('event','command')),
  context           text NOT NULL,
  version           text NOT NULL,
  status            text NOT NULL CHECK (status IN ('proposed','implemented','live','deprecated')),
  undocumented      boolean NOT NULL DEFAULT false,
  description       text NOT NULL,
  ce_type           text NOT NULL,             -- CloudEvents type <org>.<context>.<Name>
  mqtt_topic        text,
  mqtt_convention   text,
  canonical_topic   text,
  shared_topic      boolean NOT NULL DEFAULT false,
  pubsub_topic      text,
  envelope          text NOT NULL,
  latency_class     text NOT NULL,
  latency_budget_ms integer,
  retention_class   text NOT NULL,
  pii_class         text NOT NULL,
  owner             text NOT NULL,
  seed              text,
  tickets           text,                      -- comma-separated issue/design-doc references
  payload_schema    jsonb NOT NULL,
  examples          jsonb NOT NULL,
  path              text NOT NULL,             -- file in the repo
  catalog_sha       text,
  loaded_at         timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS event_def_topic ON event_def (mqtt_topic);
CREATE INDEX IF NOT EXISTS event_def_status ON event_def (status, context);

CREATE TABLE IF NOT EXISTS event_producer (
  event_key text NOT NULL REFERENCES event_def(key) ON DELETE CASCADE,
  producer  text NOT NULL,
  PRIMARY KEY (event_key, producer)
);
CREATE TABLE IF NOT EXISTS event_consumer (
  event_key text NOT NULL REFERENCES event_def(key) ON DELETE CASCADE,
  consumer  text NOT NULL,
  PRIMARY KEY (event_key, consumer)
);

-- Append-only discovery/drift observations (one row per topic family per drift run). Retention 180 days.
CREATE TABLE IF NOT EXISTS event_observed (
  snapshot_at     timestamptz NOT NULL,
  topic_family    text NOT NULL,
  example_topic   text NOT NULL,
  topic_count     integer NOT NULL,
  msg_count       integer NOT NULL,
  retained_count  integer NOT NULL,
  first_seen      text,
  last_seen       text,
  window_s        integer NOT NULL,
  entry_key       text,                        -- NULL = no catalog entry matched (undocumented)
  PRIMARY KEY (snapshot_at, topic_family)
);

INSERT INTO schema_migrations (version) VALUES (1) ON CONFLICT DO NOTHING;
