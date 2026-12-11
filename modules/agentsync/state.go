package agentsync

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"github.com/fswatch-agent/contracts"
	_ "modernc.org/sqlite"
)

// State persists the sync cursor and policy state in the agent's own SQLite database (its own
// tables only; the core events table is read, never modified). The cursor is the highest local
// sequence (events.id) the server has acknowledged as durably committed.
type State struct {
	db *sql.DB
	mu sync.Mutex
}

// policyLogKeep bounds the local policy decision log.
const policyLogKeep = 1000

const stateSchema = `
CREATE TABLE IF NOT EXISTS agentsync_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    agent_id TEXT NOT NULL DEFAULT '',
    org_id TEXT NOT NULL DEFAULT '',
    last_acked_seq INTEGER NOT NULL DEFAULT 0,
    last_sync_at TEXT NOT NULL DEFAULT '',
    applied_policy_id TEXT NOT NULL DEFAULT '',
    applied_version INTEGER NOT NULL DEFAULT 0,
    lkg_policy_id TEXT NOT NULL DEFAULT '',
    lkg_version INTEGER NOT NULL DEFAULT 0,
    applied_policy_json TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS agentsync_policy_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    policy_id TEXT NOT NULL,
    version INTEGER NOT NULL,
    delivery_id TEXT NOT NULL DEFAULT '',
    state TEXT NOT NULL,
    error TEXT NOT NULL DEFAULT '',
    config_revision INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);
INSERT OR IGNORE INTO agentsync_state (id, updated_at) VALUES (1, '');
`

// OpenState opens (and migrates) the sync state tables in the agent SQLite database.
func OpenState(dbPath string) (*State, error) {
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(2)
	for _, p := range []string{"PRAGMA busy_timeout=5000;", "PRAGMA journal_mode=WAL;"} {
		if _, err := db.Exec(p); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("apply %q: %w", p, err)
		}
	}
	if _, err := db.Exec(stateSchema); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("migrate agentsync state: %w", err)
	}
	return &State{db: db}, nil
}

// Close closes the database handle.
func (s *State) Close() error { return s.db.Close() }

// Snapshot is the persisted sync state.
type Snapshot struct {
	AgentID       string
	OrgID         string
	LastAckedSeq  int64
	LastSyncAt    *time.Time
	Applied       contracts.PolicyRef
	LastKnownGood contracts.PolicyRef
}

// Load returns the persisted state.
func (s *State) Load(ctx context.Context) (Snapshot, error) {
	var snap Snapshot
	var lastSync string
	err := s.db.QueryRowContext(ctx, `SELECT agent_id, org_id, last_acked_seq, last_sync_at,
		applied_policy_id, applied_version, lkg_policy_id, lkg_version FROM agentsync_state WHERE id=1`).
		Scan(&snap.AgentID, &snap.OrgID, &snap.LastAckedSeq, &lastSync,
			&snap.Applied.PolicyID, &snap.Applied.Version, &snap.LastKnownGood.PolicyID, &snap.LastKnownGood.Version)
	if err != nil {
		return snap, err
	}
	if lastSync != "" {
		if t, err := time.Parse(time.RFC3339Nano, lastSync); err == nil {
			snap.LastSyncAt = &t
		}
	}
	return snap, nil
}

// BindIdentity associates the state with an enrolled identity. A different identity (for example
// after re-enrollment) has acknowledged nothing yet, so its cursor restarts at zero; the server
// de-duplicates by event_id.
func (s *State) BindIdentity(ctx context.Context, agentID, orgID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err := s.db.ExecContext(ctx, `UPDATE agentsync_state SET
		last_acked_seq = CASE WHEN agent_id=? AND org_id=? THEN last_acked_seq ELSE 0 END,
		agent_id=?, org_id=?, updated_at=? WHERE id=1`, agentID, orgID, agentID, orgID, now)
	return err
}

// AdvanceCursor moves the acknowledged cursor forward only (never backwards).
func (s *State) AdvanceCursor(ctx context.Context, seq int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err := s.db.ExecContext(ctx, `UPDATE agentsync_state SET last_acked_seq=MAX(last_acked_seq, ?), last_sync_at=?, updated_at=? WHERE id=1`, seq, now, now)
	return err
}

// ResetCursor forces a full resend from seq (explicit operator "resync"; the server is idempotent).
func (s *State) ResetCursor(ctx context.Context, seq int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.ExecContext(ctx, `UPDATE agentsync_state SET last_acked_seq=?, updated_at=? WHERE id=1`, seq, time.Now().UTC().Format(time.RFC3339Nano))
	return err
}

// LocalSeq returns the highest local event sequence and the number of events not yet acknowledged.
func (s *State) LocalSeq(ctx context.Context, cursor int64) (maxSeq, pending int64, err error) {
	var mx sql.NullInt64
	if err = s.db.QueryRowContext(ctx, `SELECT MAX(id) FROM events`).Scan(&mx); err != nil {
		return 0, 0, err
	}
	if err = s.db.QueryRowContext(ctx, `SELECT COUNT(1) FROM events WHERE id > ?`, cursor).Scan(&pending); err != nil {
		return 0, 0, err
	}
	return mx.Int64, pending, nil
}

// CountBetween counts local events with after < id < before.
func (s *State) CountBetween(ctx context.Context, after, before int64) (int64, error) {
	var n int64
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(1) FROM events WHERE id > ? AND id < ?`, after, before).Scan(&n)
	return n, err
}

// RecordPolicyOutcome logs a policy decision and, for APPLIED, promotes it to applied + last-known-good.
func (s *State) RecordPolicyOutcome(ctx context.Context, p contracts.MonitoringPolicy, deliveryID string, state contracts.PolicyState, errMsg string, rev int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC().Format(time.RFC3339Nano)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `INSERT INTO agentsync_policy_log (policy_id, version, delivery_id, state, error, config_revision, created_at) VALUES (?,?,?,?,?,?,?)`,
		p.PolicyID, p.Version, deliveryID, string(state), errMsg, rev, now); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM agentsync_policy_log WHERE id <= (SELECT MAX(id) FROM agentsync_policy_log) - ?`, policyLogKeep); err != nil {
		return err
	}
	if state == contracts.PolicyApplied {
		raw, _ := json.Marshal(p)
		if _, err := tx.ExecContext(ctx, `UPDATE agentsync_state SET applied_policy_id=?, applied_version=?, lkg_policy_id=?, lkg_version=?, applied_policy_json=?, updated_at=? WHERE id=1`,
			p.PolicyID, p.Version, p.PolicyID, p.Version, string(raw), now); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// PolicyLogEntry is one recorded policy decision.
type PolicyLogEntry struct {
	PolicyID string
	Version  int64
	State    contracts.PolicyState
	Error    string
}

// PolicyLog returns recent policy decisions, newest first.
func (s *State) PolicyLog(ctx context.Context, limit int) ([]PolicyLogEntry, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT policy_id, version, state, error FROM agentsync_policy_log ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PolicyLogEntry
	for rows.Next() {
		var e PolicyLogEntry
		if err := rows.Scan(&e.PolicyID, &e.Version, &e.State, &e.Error); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
