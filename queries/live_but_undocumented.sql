-- name: event_catalog.live_but_undocumented
-- Topic families seen on the broker in the latest drift run that have no designed catalog entry
-- (no match, or matched only a discovery-created `undocumented` draft).
SELECT o.topic_family, o.example_topic, o.msg_count, o.window_s, o.last_seen, o.entry_key
FROM event_observed o
LEFT JOIN event_def d ON d.key = o.entry_key
WHERE o.snapshot_at = (SELECT max(snapshot_at) FROM event_observed)
  AND (o.entry_key IS NULL OR d.undocumented)
ORDER BY o.msg_count DESC
