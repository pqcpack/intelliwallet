-- Retention holds: a consumer of the local event log (for example server sync) records the highest
-- event sequence it has durably handed off. Age-based retention never deletes events above the
-- lowest hold, so events that were not yet delivered are kept instead of silently pruned.

CREATE TABLE IF NOT EXISTS retention_holds (
    holder TEXT PRIMARY KEY,
    through_seq INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL
);
