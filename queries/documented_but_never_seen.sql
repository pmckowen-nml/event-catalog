-- name: event_catalog.documented_but_never_seen
-- Designed entries (not discovery drafts) with an MQTT topic that no drift run has ever observed.
-- status = implemented/live here is a "Done but not running" signal; proposed is the design backlog.
SELECT d.status, d.context, d.name, d.mqtt_topic, d.owner, d.tickets
FROM event_def d
WHERE NOT d.undocumented
  AND d.mqtt_topic IS NOT NULL
  AND d.key NOT IN (SELECT entry_key FROM event_observed WHERE entry_key IS NOT NULL)
ORDER BY CASE d.status WHEN 'live' THEN 0 WHEN 'implemented' THEN 1 ELSE 2 END, d.context, d.name
