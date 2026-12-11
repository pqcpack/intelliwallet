package core

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fswatch-agent/contracts"
	"github.com/google/uuid"
	_ "modernc.org/sqlite"
)

//go:embed migrations/*.sql
var migrationFS embed.FS

// Store implements persistent SQLite WAL audit logging across normalized tables
// without an ORM, preserving one authoritative contracts.Event model.
type Store struct {
	db            *sql.DB
	enableDigest  bool
	mu            sync.Mutex
	lastDigest    string
	actorStmt     *sql.Stmt
	procStmt      *sql.Stmt
	sessStmt      *sql.Stmt
	attemptStmt   *sql.Stmt
	insertStmt    *sql.Stmt
	metaStmt      *sql.Stmt
	alertStmt     *sql.Stmt
	alertHistStmt *sql.Stmt
	remoteSessSt  *sql.Stmt
	procObsSt     *sql.Stmt
	deliveryStmt  *sql.Stmt
	gapUpsertStmt *sql.Stmt
	healthStmt    *sql.Stmt
}

// OpenStore opens or creates the SQLite WAL database, runs migrations, and prepares statements.
func OpenStore(cfg contracts.StorageConfig) (*Store, error) {
	if cfg.Path != ":memory:" {
		if dir := filepath.Dir(cfg.Path); dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0o750); err != nil {
				return nil, fmt.Errorf("create db directory: %w", err)
			}
		}
	}

	registerSQLFunctions()
	dsn := cfg.Path
	if cfg.Path != ":memory:" {
		// Per-connection pragmas must be part of the DSN: database/sql pools several connections and a
		// one-off db.Exec only configures one of them. _txlock=immediate makes read-then-write
		// transactions (alert workflow, batch writes) take the write lock up front and wait on
		// busy_timeout instead of failing with SQLITE_BUSY when the UI and service write concurrently.
		dsn = cfg.Path + "?_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)&_pragma=synchronous(NORMAL)&_txlock=immediate"
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite %s: %w", cfg.Path, err)
	}
	maxConns := cfg.MaxOpenConnections
	if maxConns <= 0 {
		maxConns = 1
	}
	db.SetMaxOpenConns(maxConns)

	journal := "WAL"
	if !cfg.WALMode && cfg.Path != ":memory:" {
		// Default to WAL unless explicitly disabled in config; tests always use WAL too unless false.
		journal = "DELETE"
	}
	pragmas := []string{
		fmt.Sprintf("PRAGMA journal_mode=%s;", journal),
		"PRAGMA synchronous=NORMAL;",
		"PRAGMA busy_timeout=5000;",
		"PRAGMA foreign_keys=ON;",
	}
	for _, p := range pragmas {
		if _, err := db.Exec(p); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("apply %q: %w", p, err)
		}
	}
	if cfg.WALCheckpointPages > 0 {
		_, _ = db.Exec(fmt.Sprintf("PRAGMA wal_autocheckpoint=%d;", cfg.WALCheckpointPages))
	}

	if err := runMigrations(db); err != nil {
		_ = db.Close()
		return nil, err
	}

	s := &Store{
		db:           db,
		enableDigest: cfg.EnableTamperDigest,
	}
	if err := s.prepareStatements(); err != nil {
		_ = db.Close()
		return nil, err
	}
	if s.enableDigest {
		_ = db.QueryRow(`SELECT COALESCE(event_digest, '') FROM events ORDER BY id DESC LIMIT 1`).Scan(&s.lastDigest)
	}
	return s, nil
}

func runMigrations(db *sql.DB) error {
	entries, err := migrationFS.ReadDir("migrations")
	if err != nil {
		return fmt.Errorf("read migrations dir: %w", err)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	for _, de := range entries {
		if de.IsDir() || !strings.HasSuffix(de.Name(), ".sql") {
			continue
		}
		// The schema version is the numeric filename prefix (e.g. 003_x.sql -> 3), never the sort position.
		ver, err := strconv.Atoi(strings.SplitN(de.Name(), "_", 2)[0])
		if err != nil || ver <= 0 {
			return fmt.Errorf("migration %s must start with a positive numeric version prefix", de.Name())
		}
		var count int
		if ver > 1 {
			_ = db.QueryRow(`SELECT COUNT(1) FROM schema_migrations WHERE version = ?`, ver).Scan(&count)
			if count > 0 {
				continue
			}
		}
		sqlBytes, err := migrationFS.ReadFile("migrations/" + de.Name())
		if err != nil {
			return fmt.Errorf("read migration %s: %w", de.Name(), err)
		}
		if _, err := db.Exec(string(sqlBytes)); err != nil {
			return fmt.Errorf("apply %s: %w", de.Name(), err)
		}
		_ = db.QueryRow(`SELECT COUNT(1) FROM schema_migrations WHERE version = ?`, ver).Scan(&count)
		if count == 0 {
			if _, err := db.Exec(`INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)`, ver, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
				return fmt.Errorf("record schema migration %d: %w", ver, err)
			}
		}
	}
	// Idempotently upgrade alerts, events and alert_rules tables without breaking existing DBs.
	added := map[string]bool{}
	for _, col := range []struct {
		table string
		name  string
		def   string
	}{
		{"alerts", "status", "TEXT NOT NULL DEFAULT 'NEW'"},
		{"alerts", "assigned_to", "TEXT NOT NULL DEFAULT ''"},
		{"alerts", "suppress_until", "TEXT"},
		{"alerts", "reopened_count", "INTEGER NOT NULL DEFAULT 0"},
		{"alerts", "updated_at", "TEXT NOT NULL DEFAULT ''"},
		{"alerts", "host_id", "TEXT NOT NULL DEFAULT ''"},
		{"alerts", "os", "TEXT NOT NULL DEFAULT ''"},
		{"alerts", "rule_id", "TEXT NOT NULL DEFAULT ''"},
		{"events", "severity", "TEXT NOT NULL DEFAULT 'MEDIUM'"},
		{"events", "protected_root", "TEXT NOT NULL DEFAULT ''"},
		{"events", "filesystem_type", "TEXT NOT NULL DEFAULT ''"},
		{"events", "os_version", "TEXT NOT NULL DEFAULT ''"},
		{"events", "kernel_version", "TEXT NOT NULL DEFAULT ''"},
		{"events", "mount_point", "TEXT NOT NULL DEFAULT ''"},
		{"events", "file_extension", "TEXT NOT NULL DEFAULT ''"},
		{"events", "file_size", "INTEGER NOT NULL DEFAULT -1"},
		{"alert_rules", "rule_json", "TEXT NOT NULL DEFAULT '{}'"},
		{"alert_rules", "suppress_duration_sec", "INTEGER NOT NULL DEFAULT 0"},
		{"alert_rules", "created_by", "TEXT NOT NULL DEFAULT ''"},
		{"saved_filters", "description", "TEXT NOT NULL DEFAULT ''"},
	} {
		wasAdded, err := ensureColumn(db, col.table, col.name, col.def)
		if err != nil {
			return err
		}
		added[col.table+"."+col.name] = wasAdded
	}
	if added["events.severity"] {
		if err := backfillEventSeverity(db); err != nil {
			return err
		}
	}
	if added["events.file_extension"] {
		if err := backfillEventExtensions(db); err != nil {
			return err
		}
	}
	for _, idxSQL := range []string{
		`CREATE INDEX IF NOT EXISTS idx_alerts_status_sev ON alerts (status, severity, created_at)`,
		`CREATE INDEX IF NOT EXISTS idx_alerts_host_os ON alerts (host_id, os)`,
		`CREATE INDEX IF NOT EXISTS idx_alerts_rule ON alerts (rule_name, path, actor)`,
		`CREATE INDEX IF NOT EXISTS idx_events_sev_ext ON events (severity, file_extension)`,
		`CREATE INDEX IF NOT EXISTS idx_events_root ON events (protected_root)`,
		`CREATE INDEX IF NOT EXISTS idx_events_fs ON events (filesystem_type)`,
		`CREATE INDEX IF NOT EXISTS idx_events_process ON events (process_id)`,
		`CREATE INDEX IF NOT EXISTS idx_events_phase_ts ON events (event_phase, attempt_timestamp)`,
	} {
		if _, err := db.Exec(idxSQL); err != nil {
			return fmt.Errorf("create security center index: %w", err)
		}
	}
	return seedSecurityCenterDefaults(db)
}

// backfillEventSeverity derives stored severity for rows written before the severity column existed,
// mirroring AssignSeverity without per-root criticality (which was not recorded for those rows).
func backfillEventSeverity(db *sql.DB) error {
	_, err := db.Exec(`UPDATE events SET severity = CASE
		WHEN outcome IN ('DENIED','FAILED') AND operation IN ('ACL_CHANGE','OWNER_CHANGE','PERMISSION_CHANGE','FILE_DELETE','FILE_EXECUTE') THEN 'CRITICAL'
		WHEN outcome IN ('DENIED','FAILED') THEN 'HIGH'
		WHEN outcome = 'UNKNOWN' THEN 'HIGH'
		WHEN operation IN ('ACL_CHANGE','OWNER_CHANGE','PERMISSION_CHANGE') THEN 'HIGH'
		ELSE 'MEDIUM' END`)
	if err != nil {
		return fmt.Errorf("backfill event severity: %w", err)
	}
	return nil
}

// backfillEventExtensions fills file_extension for pre-existing rows in bounded batches.
func backfillEventExtensions(db *sql.DB) error {
	var lastID int64
	for {
		rows, err := db.Query(`SELECT id, current_path FROM events WHERE id > ? ORDER BY id LIMIT 5000`, lastID)
		if err != nil {
			return fmt.Errorf("backfill extensions scan: %w", err)
		}
		type upd struct {
			id  int64
			ext string
		}
		var batch []upd
		for rows.Next() {
			var id int64
			var p string
			if err := rows.Scan(&id, &p); err != nil {
				_ = rows.Close()
				return err
			}
			lastID = id
			if ext := fileExtension(p); ext != "" {
				batch = append(batch, upd{id, ext})
			}
		}
		_ = rows.Close()
		if lastID == 0 {
			return nil
		}
		if len(batch) > 0 {
			tx, err := db.Begin()
			if err != nil {
				return err
			}
			for _, u := range batch {
				if _, err := tx.Exec(`UPDATE events SET file_extension = ? WHERE id = ?`, u.ext, u.id); err != nil {
					_ = tx.Rollback()
					return err
				}
			}
			if err := tx.Commit(); err != nil {
				return err
			}
		}
		var more int
		_ = db.QueryRow(`SELECT COUNT(1) FROM events WHERE id > ?`, lastID).Scan(&more)
		if more == 0 {
			return nil
		}
	}
}

// fileExtension returns the lowercase extension of the final path element (Windows or POSIX separators).
func fileExtension(p string) string {
	if i := strings.LastIndexAny(p, `/\`); i >= 0 {
		p = p[i+1:]
	}
	j := strings.LastIndex(p, ".")
	if j <= 0 || j == len(p)-1 {
		return ""
	}
	return strings.ToLower(p[j+1:])
}

// ensureColumn adds a column when missing and reports whether it was added.
func ensureColumn(db *sql.DB, table, colName, colDef string) (bool, error) {
	rows, err := db.Query(`PRAGMA table_info(` + table + `)`)
	if err != nil {
		return false, err
	}
	found := false
	for rows.Next() {
		var cid int
		var name, typ string
		var notNull int
		var dflt sql.NullString
		var pk int
		if err := rows.Scan(&cid, &name, &typ, &notNull, &dflt, &pk); err != nil {
			_ = rows.Close()
			return false, err
		}
		if name == colName {
			found = true
		}
	}
	_ = rows.Close()
	if found {
		return false, nil
	}
	if _, err = db.Exec(fmt.Sprintf(`ALTER TABLE %s ADD COLUMN %s %s`, table, colName, colDef)); err != nil {
		return false, fmt.Errorf("add column %s.%s: %w", table, colName, err)
	}
	return true, nil
}

func (s *Store) prepareStatements() error {
	var err error
	s.actorStmt, err = s.db.Prepare(`
		INSERT OR IGNORE INTO actors (
			actor_id, actor_type, username, uid, gid, euid, egid, windows_sid, service_identity, auth_type
		) VALUES (?,?,?,?,?,?,?,?,?,?)
	`)
	if err != nil {
		return fmt.Errorf("prepare insert actor: %w", err)
	}

	s.procStmt, err = s.db.Prepare(`
		INSERT OR IGNORE INTO processes (
			process_id, pid, ppid, start_time, executable, executable_sha256, command_line,
			signing_id, team_id, signed, signature_status, audit_token, process_guid
		) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
	`)
	if err != nil {
		return fmt.Errorf("prepare insert process: %w", err)
	}

	s.sessStmt, err = s.db.Prepare(`
		INSERT OR IGNORE INTO sessions (
			session_row_id, session_id, logon_id, terminal, protocol, remote_ip,
			remote_port, login_username, auth_time, correlated
		) VALUES (?,?,?,?,?,?,?,?,?,?)
	`)
	if err != nil {
		return fmt.Errorf("prepare insert session: %w", err)
	}

	s.attemptStmt, err = s.db.Prepare(`
		INSERT OR IGNORE INTO access_attempts (
			attempt_id, correlation_id, agent_id, host_id, os, source_backend, operation,
			object_type, current_path, old_path, new_path, requested_access_json,
			actor_id, process_id, session_row_id, initial_outcome, attempt_timestamp, observed_directly
		) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
	`)
	if err != nil {
		return fmt.Errorf("prepare insert attempt: %w", err)
	}

	s.insertStmt, err = s.db.Prepare(`
		INSERT INTO events (
			event_id, correlation_id, agent_id, host_id, os, boot_id, source_backend, source_event_id,
			event_phase, operation, object_type, object_id, volume_id, current_path, old_path, new_path,
			requested_access_json, actor_id, process_id, session_row_id, attempted, outcome,
			native_status_system, native_status_code, native_status_name, native_status_raw,
			denial_reason, attempt_timestamp, result_timestamp, collection_timestamp, ingestion_timestamp,
			attribution_confidence, observed_directly, notes, prev_digest, event_digest,
			severity, file_extension, file_size,
			protected_root, filesystem_type, mount_point, os_version, kernel_version
		) VALUES (
			?,?,?,?,?,?,?,?,
			?,?,?,?,?,?,?,?,
			?,?,?,?,?,?,
			?,?,?,?,
			?,?,?,?,?,
			?,?,?,?,?,
			?,?,?,
			?,?,?,?,?
		)
	`)
	if err != nil {
		return fmt.Errorf("prepare insert event: %w", err)
	}

	s.remoteSessSt, err = s.db.Prepare(`
		INSERT INTO remote_sessions (
			session_row_id, session_id, logon_id, login_username, remote_ip, remote_port,
			protocol, terminal, host_id, os, status, correlated, started_at, last_seen_at
		) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(session_row_id) DO UPDATE SET
			started_at=MIN(remote_sessions.started_at, excluded.started_at),
			last_seen_at=MAX(remote_sessions.last_seen_at, excluded.last_seen_at)
	`)
	if err != nil {
		return fmt.Errorf("prepare upsert remote_session: %w", err)
	}

	s.procObsSt, err = s.db.Prepare(`
		INSERT INTO process_observations (
			process_id, pid, ppid, executable, executable_sha256, signing_id, team_id,
			service_identity, application_type, first_seen_at, last_seen_at
		) VALUES (?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(process_id) DO UPDATE SET
			first_seen_at=MIN(process_observations.first_seen_at, excluded.first_seen_at),
			last_seen_at=MAX(process_observations.last_seen_at, excluded.last_seen_at)
	`)
	if err != nil {
		return fmt.Errorf("prepare upsert process_obs: %w", err)
	}

	s.metaStmt, err = s.db.Prepare(`
		INSERT OR IGNORE INTO file_metadata (
			metadata_id, event_id, phase_role, size, mode, owner_uid, group_gid, owner_sid,
			permissions, mod_time, change_time, attributes, acl_hash, inode, device_id, file_index, usn
		) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
	`)
	if err != nil {
		return fmt.Errorf("prepare insert metadata: %w", err)
	}

	s.alertStmt, err = s.db.Prepare(`
		INSERT INTO alerts (
			alert_id, rule_name, alert_category, severity, created_at, correlation_id, event_ids_json,
			grouped_count, summary, path, operation, outcome, actor, remote_ip, status, updated_at,
			host_id, os, rule_id
		) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
	`)
	if err != nil {
		return fmt.Errorf("prepare insert alert: %w", err)
	}

	s.alertHistStmt, err = s.db.Prepare(`
		INSERT OR IGNORE INTO alert_status_history (
			history_id, alert_id, from_status, to_status, changed_by, assigned_to, reason, created_at
		) VALUES (?,?,?,?,?,?,?,?)
	`)
	if err != nil {
		return fmt.Errorf("prepare insert alert history: %w", err)
	}

	s.deliveryStmt, err = s.db.Prepare(`
		INSERT INTO notification_deliveries (
			delivery_id, alert_id, channel, status, attempts, last_error, delivered_at, updated_at
		) VALUES (?,?,?,?,?,?,?,?)
		ON CONFLICT(delivery_id) DO UPDATE SET
			status=excluded.status,
			attempts=excluded.attempts,
			last_error=excluded.last_error,
			delivered_at=excluded.delivered_at,
			updated_at=excluded.updated_at
	`)
	if err != nil {
		return fmt.Errorf("prepare upsert delivery: %w", err)
	}

	s.gapUpsertStmt, err = s.db.Prepare(`
		INSERT INTO event_loss_records (
			gap_id, backend, reason, started_at, ended_at, estimated_lost, reconciled, reconciliation_notes
		) VALUES (?,?,?,?,?,?,?,?)
		ON CONFLICT(gap_id) DO UPDATE SET
			ended_at=excluded.ended_at,
			estimated_lost=excluded.estimated_lost,
			reconciled=excluded.reconciled,
			reconciliation_notes=excluded.reconciliation_notes
	`)
	if err != nil {
		return fmt.Errorf("prepare upsert loss record: %w", err)
	}

	s.healthStmt, err = s.db.Prepare(`
		INSERT INTO monitoring_health (
			captured_at, state, backend, message, connected, queue_depth, queue_capacity,
			dropped_events, native_lost_events, active_gap
		) VALUES (?,?,?,?,?,?,?,?,?,?)
	`)
	if err != nil {
		return fmt.Errorf("prepare insert health: %w", err)
	}
	return nil
}

// Close closes prepared statements and the underlying SQLite connection.
func (s *Store) Close() error {
	for _, stmt := range []*sql.Stmt{
		s.actorStmt, s.procStmt, s.sessStmt, s.attemptStmt,
		s.insertStmt, s.remoteSessSt, s.procObsSt, s.metaStmt,
		s.alertStmt, s.alertHistStmt, s.deliveryStmt, s.gapUpsertStmt, s.healthStmt,
	} {
		if stmt != nil {
			_ = stmt.Close()
		}
	}
	return s.db.Close()
}

// InsertEventBatch writes a batch of events and normalized actor/process/session/attempt/metadata rows atomically.
func (s *Store) InsertEventBatch(ctx context.Context, events []contracts.Event) error {
	if len(events) == 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin batch tx: %w", err)
	}
	actorSt := tx.StmtContext(ctx, s.actorStmt)
	procSt := tx.StmtContext(ctx, s.procStmt)
	sessSt := tx.StmtContext(ctx, s.sessStmt)
	attSt := tx.StmtContext(ctx, s.attemptStmt)
	evSt := tx.StmtContext(ctx, s.insertStmt)
	remSt := tx.StmtContext(ctx, s.remoteSessSt)
	pObsSt := tx.StmtContext(ctx, s.procObsSt)
	metaSt := tx.StmtContext(ctx, s.metaStmt)
	defer func() {
		_ = actorSt.Close()
		_ = procSt.Close()
		_ = sessSt.Close()
		_ = attSt.Close()
		_ = evSt.Close()
		_ = remSt.Close()
		_ = pObsSt.Close()
		_ = metaSt.Close()
	}()

	prev := s.lastDigest
	for _, ev := range events {
		actorID := actorKey(ev.Actor)
		if _, err := actorSt.ExecContext(ctx,
			actorID, string(ev.Actor.Type), ev.Actor.Username,
			nullUint32(ev.Actor.UID), nullUint32(ev.Actor.GID),
			nullUint32(ev.Actor.EffectiveUID), nullUint32(ev.Actor.EffectiveGID),
			ev.Actor.WindowsSID, ev.Actor.ServiceIdentity, string(ev.Actor.AuthType),
		); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("insert actor: %w", err)
		}

		procID := processKey(ev.Process)
		var procStart sql.NullString
		if !ev.Process.StartTime.IsZero() {
			procStart = sql.NullString{String: ev.Process.StartTime.UTC().Format(time.RFC3339Nano), Valid: true}
		}
		if _, err := procSt.ExecContext(ctx,
			procID, ev.Process.PID, ev.Process.PPID, procStart, ev.Process.Executable,
			ev.Process.ExecutableSHA256, ev.Process.CommandLine, ev.Process.SigningID,
			ev.Process.TeamID, boolInt(ev.Process.Signed), ev.Process.SignatureStatus,
			ev.Process.AuditToken, ev.Process.ProcessGUID,
		); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("insert process: %w", err)
		}

		sessRowID := sessionKey(ev.Session)
		var authTime sql.NullString
		if !ev.Session.AuthTime.IsZero() {
			authTime = sql.NullString{String: ev.Session.AuthTime.UTC().Format(time.RFC3339Nano), Valid: true}
		}
		if _, err := sessSt.ExecContext(ctx,
			sessRowID, ev.Session.SessionID, ev.Session.LogonID, ev.Session.Terminal,
			string(ev.Session.Protocol), ev.Session.RemoteIP, ev.Session.RemotePort,
			ev.Session.LoginUsername, authTime, boolInt(ev.Session.Correlated),
		); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("insert session: %w", err)
		}

		reqJSON, _ := json.Marshal(ev.RequestedAccess)
		attTS := ev.AttemptTimestamp.UTC().Format(time.RFC3339Nano)
		if ev.EventPhase == contracts.PhaseAttempt {
			if _, err := attSt.ExecContext(ctx,
				ev.EventID, ev.CorrelationID, ev.AgentID, ev.HostID, ev.OS, ev.SourceBackend,
				string(ev.Operation), string(ev.ObjectType), ev.CurrentPath, ev.OldPath, ev.NewPath,
				string(reqJSON), actorID, procID, sessRowID, string(ev.Outcome), attTS,
				boolInt(ev.ObservedDirectly),
			); err != nil {
				_ = tx.Rollback()
				return fmt.Errorf("insert access_attempt: %w", err)
			}
		}

		var resTS sql.NullString
		if ev.ResultTimestamp != nil {
			resTS = sql.NullString{String: ev.ResultTimestamp.UTC().Format(time.RFC3339Nano), Valid: true}
		}
		digest := ""
		if s.enableDigest {
			digest = computeEventDigest(prev, ev)
		}

		// Severity is assigned by the engine using the matched root's criticality; fall back to the
		// root-independent classification for events written directly (tests, reconciliation tools).
		sev := string(ev.Severity)
		if !ev.Severity.IsValid() {
			sev = string(AssignSeverity(ev, contracts.ProtectedRootConfig{}))
		}
		ext := fileExtension(ev.CurrentPath)
		fsize := int64(-1)
		if ev.AfterMetadata != nil {
			fsize = ev.AfterMetadata.Size
		} else if ev.BeforeMetadata != nil {
			fsize = ev.BeforeMetadata.Size
		}

		if _, err := evSt.ExecContext(ctx,
			ev.EventID, ev.CorrelationID, ev.AgentID, ev.HostID, ev.OS, ev.BootID, ev.SourceBackend, ev.SourceEventID,
			string(ev.EventPhase), string(ev.Operation), string(ev.ObjectType), ev.ObjectID, ev.VolumeID,
			ev.CurrentPath, ev.OldPath, ev.NewPath, string(reqJSON),
			actorID, procID, sessRowID, boolInt(ev.Attempted), string(ev.Outcome),
			ev.NativeStatus.System, ev.NativeStatus.Code, ev.NativeStatus.Name, ev.NativeStatus.Raw,
			ev.DenialReason, attTS, resTS,
			ev.CollectionTimestamp.UTC().Format(time.RFC3339Nano), ev.IngestionTimestamp.UTC().Format(time.RFC3339Nano),
			string(ev.AttributionConfidence), boolInt(ev.ObservedDirectly), ev.Notes, prev, digest,
			sev, ext, fsize,
			ev.ProtectedRoot, ev.FileSystemType, ev.MountPoint, ev.OSVersion, ev.KernelVersion,
		); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("insert event %s: %w", ev.EventID, err)
		}
		_, _ = remSt.ExecContext(ctx,
			sessRowID, ev.Session.SessionID, ev.Session.LogonID, ev.Session.LoginUsername,
			ev.Session.RemoteIP, ev.Session.RemotePort, string(ev.Session.Protocol), ev.Session.Terminal,
			ev.HostID, ev.OS, "ACTIVE", boolInt(ev.Session.Correlated), attTS, attTS,
		)
		_, _ = pObsSt.ExecContext(ctx,
			procID, ev.Process.PID, ev.Process.PPID, ev.Process.Executable, ev.Process.ExecutableSHA256,
			ev.Process.SigningID, ev.Process.TeamID, ev.Actor.ServiceIdentity, string(ev.Actor.Type),
			attTS, attTS,
		)

		if ev.BeforeMetadata != nil {
			if err := insertMetaRow(ctx, metaSt, ev.EventID, "before", ev.BeforeMetadata); err != nil {
				_ = tx.Rollback()
				return err
			}
		}
		if ev.AfterMetadata != nil {
			if err := insertMetaRow(ctx, metaSt, ev.EventID, "after", ev.AfterMetadata); err != nil {
				_ = tx.Rollback()
				return err
			}
		}

		if s.enableDigest {
			prev = digest
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit event batch: %w", err)
	}
	s.lastDigest = prev
	return nil
}

func insertMetaRow(ctx context.Context, st *sql.Stmt, eventID, role string, m *contracts.FileMetadata) error {
	var modTS, chgTS sql.NullString
	if !m.ModTime.IsZero() {
		modTS = sql.NullString{String: m.ModTime.UTC().Format(time.RFC3339Nano), Valid: true}
	}
	if !m.ChangeTime.IsZero() {
		chgTS = sql.NullString{String: m.ChangeTime.UTC().Format(time.RFC3339Nano), Valid: true}
	}
	_, err := st.ExecContext(ctx,
		eventID+":"+role, eventID, role, m.Size, m.Mode,
		nullUint32(m.OwnerUID), nullUint32(m.GroupGID), m.OwnerSID,
		m.Permissions, modTS, chgTS, m.Attributes, m.ACLHash,
		m.Inode, m.DeviceID, m.FileIndex, m.USN,
	)
	return err
}

// AlertCategory derives the stored alert category when the policy engine did not set one.
func AlertCategory(alert contracts.Alert) string {
	if alert.Category != "" {
		return alert.Category
	}
	switch alert.RuleName {
	case "monitoring-coverage-gap", "monitoring-coverage-restored":
		return "monitoring_health"
	}
	if alert.Outcome.IsFailure() || alert.Outcome == contracts.OutcomeUnknown {
		return "access_denied"
	}
	return "file_change"
}

// SaveAlert persists a grouped alert record and its initial NEW lifecycle history row atomically,
// so the alert stream (which tails alert_status_history) can never observe one without the other.
func (s *Store) SaveAlert(ctx context.Context, alert contracts.Alert) error {
	idsJSON, _ := json.Marshal(alert.EventIDs)
	if alert.EventIDs == nil {
		idsJSON = []byte("[]")
	}
	nowStr := alert.CreatedAt.UTC().Format(time.RFC3339Nano)
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.StmtContext(ctx, s.alertStmt).ExecContext(ctx,
		alert.AlertID, alert.RuleName, AlertCategory(alert), string(alert.Severity),
		nowStr,
		alert.CorrelationID, string(idsJSON), alert.GroupedCount, alert.Summary,
		alert.Path, string(alert.Operation), string(alert.Outcome), alert.Actor, alert.RemoteIP,
		string(contracts.AlertStatusNew), nowStr, alert.HostID, alert.OS, alert.RuleID,
	); err != nil {
		return err
	}
	if _, err := tx.StmtContext(ctx, s.alertHistStmt).ExecContext(ctx,
		uuid.NewString(), alert.AlertID, "", string(contracts.AlertStatusNew),
		"policy-engine", "", "Alert generated: "+alert.RuleName, nowStr,
	); err != nil {
		return err
	}
	return tx.Commit()
}

// MergeAlertEvents attaches additional evidence events to an existing alert (deduplication,
// per-rule rate limiting, or active suppression) without creating a new alert. It reports
// whether the alert existed. Event IDs already linked are not duplicated.
func (s *Store) MergeAlertEvents(ctx context.Context, alertID string, eventIDs []string, count int) (bool, error) {
	if count <= 0 {
		count = len(eventIDs)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()
	var idsJSON string
	if err := tx.QueryRowContext(ctx, `SELECT event_ids_json FROM alerts WHERE alert_id = ?`, alertID).Scan(&idsJSON); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		return false, err
	}
	var ids []string
	_ = json.Unmarshal([]byte(idsJSON), &ids)
	seen := make(map[string]bool, len(ids))
	for _, id := range ids {
		seen[id] = true
	}
	for _, id := range eventIDs {
		// Cap the inline evidence list; grouped_count keeps the exact total and the events
		// themselves always remain in the events table.
		if id != "" && !seen[id] && len(ids) < maxAlertEvidenceIDs {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	raw, _ := json.Marshal(ids)
	if _, err := tx.ExecContext(ctx, `UPDATE alerts SET event_ids_json = ?, grouped_count = grouped_count + ?, updated_at = ? WHERE alert_id = ?`,
		string(raw), count, time.Now().UTC().Format(time.RFC3339Nano), alertID); err != nil {
		return false, err
	}
	return true, tx.Commit()
}

// maxAlertEvidenceIDs bounds the event ID list stored inline on one alert row.
const maxAlertEvidenceIDs = 500

// FindActiveSuppression returns the ID of a SUPPRESSED alert whose suppression window covers the
// same rule, path and actor as alert.
func (s *Store) FindActiveSuppression(ctx context.Context, alert contracts.Alert) (string, bool) {
	var id string
	err := s.db.QueryRowContext(ctx, `
		SELECT alert_id FROM alerts
		WHERE rule_name = ? AND path = ? AND actor = ? AND status = 'SUPPRESSED'
		  AND suppress_until IS NOT NULL AND suppress_until > ?
		ORDER BY suppress_until DESC LIMIT 1`,
		alert.RuleName, alert.Path, alert.Actor, time.Now().UTC().Format(time.RFC3339Nano),
	).Scan(&id)
	return id, err == nil && id != ""
}

// RecordAgentLifecycle appends a service lifecycle record (start, stop, policy/rule reload).
func (s *Store) RecordAgentLifecycle(ctx context.Context, rec contracts.AgentLifecycleRecord) error {
	if rec.RecordID == "" {
		rec.RecordID = uuid.NewString()
	}
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = time.Now().UTC()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.ExecContext(ctx, `INSERT INTO agent_lifecycle (record_id, action, host_id, os, backend, detail, created_at) VALUES (?,?,?,?,?,?,?)`,
		rec.RecordID, rec.Action, rec.HostID, rec.OS, rec.Backend, rec.Detail, rec.CreatedAt.UTC().Format(time.RFC3339Nano))
	return err
}

// UpsertDelivery records alert delivery status and retry metadata.
func (s *Store) UpsertDelivery(ctx context.Context, rec contracts.DeliveryRecord) error {
	var delivered sql.NullString
	if rec.DeliveredAt != nil {
		delivered = sql.NullString{String: rec.DeliveredAt.UTC().Format(time.RFC3339Nano), Valid: true}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.deliveryStmt.ExecContext(ctx,
		rec.DeliveryID, rec.AlertID, rec.Channel, rec.Status, rec.Attempts,
		rec.LastError, delivered, rec.UpdatedAt.UTC().Format(time.RFC3339Nano),
	)
	return err
}

// UpsertMonitoringGap persists the start, duration, and reconciliation status in event_loss_records.
func (s *Store) UpsertMonitoringGap(ctx context.Context, gap contracts.MonitoringGap) error {
	var ended sql.NullString
	if gap.EndedAt != nil {
		ended = sql.NullString{String: gap.EndedAt.UTC().Format(time.RFC3339Nano), Valid: true}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.gapUpsertStmt.ExecContext(ctx,
		gap.GapID, gap.Backend, gap.Reason, gap.StartedAt.UTC().Format(time.RFC3339Nano),
		ended, gap.EstimatedLost, boolInt(gap.Reconciled), gap.ReconciliationNotes,
	)
	return err
}

// SaveHealthSnapshot appends a monitoring_health row.
func (s *Store) SaveHealthSnapshot(ctx context.Context, hs contracts.HealthStatus) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.healthStmt.ExecContext(ctx,
		time.Now().UTC().Format(time.RFC3339Nano), string(hs.State), hs.Backend, hs.Message,
		boolInt(hs.Connected), hs.QueueDepth, hs.QueueCapacity, hs.DroppedEvents,
		hs.NativeLostEvents, boolInt(hs.ActiveGap),
	)
	return err
}

// SetRetentionHold records that holder has durably handed off every event with id <= throughSeq.
// Age-based retention never deletes an event above the lowest hold. The hold may move backwards
// (for example when a server asks for a resend), which only keeps more events.
func (s *Store) SetRetentionHold(ctx context.Context, holder string, throughSeq int64) error {
	if holder == "" || throughSeq < 0 {
		return fmt.Errorf("invalid retention hold %q at %d", holder, throughSeq)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.ExecContext(ctx, `INSERT INTO retention_holds (holder, through_seq, updated_at) VALUES (?,?,?)
		ON CONFLICT(holder) DO UPDATE SET through_seq=excluded.through_seq, updated_at=excluded.updated_at`,
		holder, throughSeq, time.Now().UTC().Format(time.RFC3339Nano))
	return err
}

// ReleaseRetentionHold removes holder's hold (for example when server sync is decommissioned).
func (s *Store) ReleaseRetentionHold(ctx context.Context, holder string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.ExecContext(ctx, `DELETE FROM retention_holds WHERE holder=?`, holder)
	return err
}

// RetentionHeldBack counts events older than cutoff that retention keeps because a hold has not
// yet covered them (undelivered events), and returns the lowest hold's holder.
func (s *Store) RetentionHeldBack(ctx context.Context, cutoff time.Time) (int64, string, error) {
	var holder sql.NullString
	var through sql.NullInt64
	err := s.db.QueryRowContext(ctx, `SELECT holder, through_seq FROM retention_holds ORDER BY through_seq ASC LIMIT 1`).Scan(&holder, &through)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, "", nil
	}
	if err != nil {
		return 0, "", err
	}
	var n int64
	err = s.db.QueryRowContext(ctx, `SELECT COUNT(1) FROM events WHERE attempt_timestamp < ? AND id > ?`,
		cutoff.UTC().Format(time.RFC3339Nano), through.Int64).Scan(&n)
	return n, holder.String, err
}

// PruneOlderThan removes events, attempts, alerts, and health snapshots older than cutoff. Events
// above the lowest retention hold are kept regardless of age (see SetRetentionHold).
func (s *Store) PruneOlderThan(ctx context.Context, cutoff time.Time) (int64, error) {
	ts := cutoff.UTC().Format(time.RFC3339Nano)
	s.mu.Lock()
	defer s.mu.Unlock()
	res, err := s.db.ExecContext(ctx, `DELETE FROM events WHERE attempt_timestamp < ?
		AND id <= COALESCE((SELECT MIN(through_seq) FROM retention_holds), 9223372036854775807)`, ts)
	if err != nil {
		return 0, err
	}
	deleted, _ := res.RowsAffected()
	_, _ = s.db.ExecContext(ctx, `DELETE FROM access_attempts WHERE attempt_timestamp < ?`, ts)
	_, _ = s.db.ExecContext(ctx, `DELETE FROM alerts WHERE created_at < ?`, ts)
	_, _ = s.db.ExecContext(ctx, `DELETE FROM monitoring_health WHERE captured_at < ?`, ts)
	_, _ = s.db.ExecContext(ctx, `DELETE FROM remote_sessions WHERE last_seen_at < ?`, ts)
	_, _ = s.db.ExecContext(ctx, `DELETE FROM process_observations WHERE last_seen_at < ?`, ts)
	_, _ = s.db.ExecContext(ctx, `DELETE FROM agent_lifecycle WHERE created_at < ?`, ts)
	_, _ = s.db.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE);`)
	return deleted, nil
}

// EventFilter narrows event queries in audit tests, Activity Monitor UI, and diagnostics.
type EventFilter struct {
	EventID       string
	PathContains  string
	Directory     string
	CorrelationID string
	Username      string
	ProcessName   string
	EventPhase    contracts.EventPhase
	Operation     contracts.Operation
	Outcome       contracts.Outcome
	RemoteIP      string
	Severity      string
	RemoteOnly    bool
	LocalOnly     bool
	Since         time.Time
	Until         time.Time
	AfterID       int64
	Desc          bool
	Limit         int
	Offset        int
	// WithMetadata attaches persisted before/after file metadata to each returned event (one
	// batched lookup); used when events leave the agent, for example by server sync.
	WithMetadata bool
}

// EventRow pairs a stored contracts.Event with its monotonic SQLite sequence ID for SSE streaming.
type EventRow struct {
	SeqID int64           `json:"seq_id"`
	Event contracts.Event `json:"event"`
	// Stable normalized row identities used for evidence-based drill-down.
	ProcessKey string `json:"process_key,omitempty"`
	ActorKey   string `json:"actor_key,omitempty"`
	SessionKey string `json:"session_key,omitempty"`
}

// QueryEventRows retrieves stored events by delegating cleanly to the shared parameterized FilterEngine.
func (s *Store) QueryEventRows(ctx context.Context, f EventFilter) ([]EventRow, error) {
	qf := contracts.QueryFilter{
		EventID:       f.EventID,
		PathContains:  f.PathContains,
		Directory:     f.Directory,
		CorrelationID: f.CorrelationID,
		Username:      f.Username,
		ProcessName:   f.ProcessName,
		EventPhase:    f.EventPhase,
		RemoteIP:      f.RemoteIP,
		AfterID:       f.AfterID,
		Desc:          f.Desc,
		Limit:         SanitizeLimit(f.Limit, 2000, 5000),
		Offset:        f.Offset,
	}
	if f.Operation != "" {
		qf.Operations = []contracts.Operation{f.Operation}
	}
	if f.Outcome != "" {
		qf.Outcomes = []contracts.Outcome{f.Outcome}
	}
	if f.Severity != "" {
		// Legacy single "severity" parameter means "this severity or higher", preserving the
		// earlier HIGH => denied/failed (HIGH + CRITICAL) behaviour of the Activity Monitor.
		qf.MinSeverity = contracts.Severity(strings.ToUpper(strings.TrimSpace(f.Severity)))
	}
	if f.RemoteOnly {
		qf.Origin = "remote"
	} else if f.LocalOnly {
		qf.Origin = "local"
	}
	if !f.Since.IsZero() {
		t := f.Since.UTC()
		qf.Since = &t
	}
	if !f.Until.IsZero() {
		t := f.Until.UTC()
		qf.Until = &t
	}
	rows, err := s.QueryEventsByFilter(ctx, qf)
	if err == nil && f.WithMetadata {
		err = s.attachEventMetadataBatch(ctx, rows)
	}
	return rows, err
}

// QueryEvents retrieves stored events ordered chronologically.
func (s *Store) QueryEvents(ctx context.Context, f EventFilter) ([]contracts.Event, error) {
	rows, err := s.QueryEventRows(ctx, f)
	if err != nil {
		return nil, err
	}
	out := make([]contracts.Event, len(rows))
	for i, r := range rows {
		out[i] = r.Event
	}
	return out, nil
}

// GetEventByID fetches a single stored event directly by indexed EventID.
func (s *Store) GetEventByID(ctx context.Context, eventID string) (contracts.Event, error) {
	rows, err := s.QueryEventRows(ctx, EventFilter{EventID: eventID, Limit: 1})
	if err != nil {
		return contracts.Event{}, err
	}
	if len(rows) == 0 {
		return contracts.Event{}, sql.ErrNoRows
	}
	return rows[0].Event, nil
}

// DashboardStats returns aggregated SQLite audit metrics for the Dashboard page and REST API.
type DashboardStats struct {
	EventCount         int64
	AccessAttemptCount int64
	AllowedCount       int64
	DeniedCount        int64
	FailedCount        int64
	UnknownCount       int64
	AlertCount         int64
	GapCount           int64
	LastEventAt        *time.Time
}

// QueryDashboardStats computes live SQLite aggregate counters.
func (s *Store) QueryDashboardStats(ctx context.Context) (DashboardStats, error) {
	var st DashboardStats
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(1) FROM events`).Scan(&st.EventCount)
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(1) FROM access_attempts`).Scan(&st.AccessAttemptCount)
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(1) FROM events WHERE outcome IN ('ALLOWED','COMPLETED')`).Scan(&st.AllowedCount)
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(1) FROM events WHERE outcome = 'DENIED'`).Scan(&st.DeniedCount)
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(1) FROM events WHERE outcome = 'FAILED'`).Scan(&st.FailedCount)
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(1) FROM events WHERE outcome = 'UNKNOWN'`).Scan(&st.UnknownCount)
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(1) FROM alerts`).Scan(&st.AlertCount)
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(1) FROM event_loss_records WHERE ended_at IS NULL`).Scan(&st.GapCount)
	var lastStr sql.NullString
	if err := s.db.QueryRowContext(ctx, `SELECT attempt_timestamp FROM events ORDER BY id DESC LIMIT 1`).Scan(&lastStr); err == nil && lastStr.Valid && lastStr.String != "" {
		t, _ := time.Parse(time.RFC3339Nano, lastStr.String)
		st.LastEventAt = &t
	}
	return st, nil
}

// AlertWithDelivery combines a stored alert with delivery status for Alert Management UI.
type AlertWithDelivery struct {
	contracts.Alert
	Channel        string `json:"channel"`
	DeliveryStatus string `json:"delivery_status"`
}

// QueryAlertsWithDelivery returns alerts joined with latest delivery attempts.
func (s *Store) QueryAlertsWithDelivery(ctx context.Context, limit int) ([]AlertWithDelivery, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT a.alert_id, a.rule_name, a.severity, a.created_at, a.correlation_id, a.event_ids_json,
		       a.grouped_count, a.summary, a.path, a.operation, a.outcome, a.actor, a.remote_ip,
		       COALESCE(d.channel, 'local'), COALESCE(d.status, 'RECORDED')
		FROM alerts a
		LEFT JOIN notification_deliveries d ON d.alert_id = a.alert_id
		ORDER BY a.created_at DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AlertWithDelivery
	for rows.Next() {
		var item AlertWithDelivery
		var created, idsJSON string
		var corr, remIP sql.NullString
		if err := rows.Scan(
			&item.AlertID, &item.RuleName, &item.Severity, &created, &corr, &idsJSON,
			&item.GroupedCount, &item.Summary, &item.Path, &item.Operation, &item.Outcome, &item.Actor, &remIP,
			&item.Channel, &item.DeliveryStatus,
		); err != nil {
			return nil, err
		}
		item.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
		item.CorrelationID = corr.String
		_ = json.Unmarshal([]byte(idsJSON), &item.EventIDs)
		item.RemoteIP = remIP.String
		out = append(out, item)
	}
	return out, rows.Err()
}

// CountAttempts returns the number of independently persisted rows in access_attempts.
func (s *Store) CountAttempts(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(1) FROM access_attempts`).Scan(&n)
	return n, err
}

// TableRowCounts returns row counts across all 10 normalized audit tables for schema validation.
func (s *Store) TableRowCounts(ctx context.Context) (map[string]int, error) {
	tables := []string{
		"events", "access_attempts", "actors", "processes", "sessions",
		"file_metadata", "alerts", "notification_deliveries", "monitoring_health", "event_loss_records",
	}
	out := make(map[string]int, len(tables))
	for _, tbl := range tables {
		var n int
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(1) FROM `+tbl).Scan(&n); err != nil {
			return nil, fmt.Errorf("count %s: %w", tbl, err)
		}
		out[tbl] = n
	}
	return out, nil
}

// VerifyTamperChain verifies the SHA256 chain across stored events.
func (s *Store) VerifyTamperChain(ctx context.Context) (int, bool, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT prev_digest, event_digest FROM events ORDER BY id ASC`)
	if err != nil {
		return 0, false, err
	}
	defer rows.Close()
	expectedPrev := ""
	count := 0
	for rows.Next() {
		var prev, cur string
		if err := rows.Scan(&prev, &cur); err != nil {
			return count, false, err
		}
		if prev != expectedPrev || cur == "" {
			return count, false, nil
		}
		expectedPrev = cur
		count++
	}
	return count, true, rows.Err()
}

// QueryMonitoringGaps returns recorded gaps from event_loss_records ordered chronologically.
func (s *Store) QueryMonitoringGaps(ctx context.Context) ([]contracts.MonitoringGap, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT gap_id, backend, reason, started_at, ended_at, estimated_lost, reconciled, reconciliation_notes
		FROM event_loss_records ORDER BY started_at ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []contracts.MonitoringGap
	for rows.Next() {
		var g contracts.MonitoringGap
		var startStr string
		var endStr, notes sql.NullString
		var rec int
		if err := rows.Scan(&g.GapID, &g.Backend, &g.Reason, &startStr, &endStr, &g.EstimatedLost, &rec, &notes); err != nil {
			return nil, err
		}
		g.StartedAt, _ = time.Parse(time.RFC3339Nano, startStr)
		if endStr.Valid && endStr.String != "" {
			t, _ := time.Parse(time.RFC3339Nano, endStr.String)
			g.EndedAt = &t
		}
		g.Reconciled = rec != 0
		g.ReconciliationNotes = notes.String
		out = append(out, g)
	}
	return out, rows.Err()
}

// QueryAlerts returns stored alerts ordered chronologically.
func (s *Store) QueryAlerts(ctx context.Context) ([]contracts.Alert, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT alert_id, rule_name, severity, created_at, correlation_id, event_ids_json,
		grouped_count, summary, path, operation, outcome, actor, remote_ip
		FROM alerts ORDER BY created_at ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []contracts.Alert
	for rows.Next() {
		var a contracts.Alert
		var created, idsJSON string
		var corr, remIP sql.NullString
		if err := rows.Scan(
			&a.AlertID, &a.RuleName, &a.Severity, &created, &corr, &idsJSON,
			&a.GroupedCount, &a.Summary, &a.Path, &a.Operation, &a.Outcome, &a.Actor, &remIP,
		); err != nil {
			return nil, err
		}
		a.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
		a.CorrelationID = corr.String
		_ = json.Unmarshal([]byte(idsJSON), &a.EventIDs)
		a.RemoteIP = remIP.String
		out = append(out, a)
	}
	return out, rows.Err()
}

func actorKey(a contracts.Actor) string {
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "%s|%s|%v|%v|%v|%v|%s|%s|%s",
		a.Type, a.Username, derefU32(a.UID), derefU32(a.GID), derefU32(a.EffectiveUID),
		derefU32(a.EffectiveGID), a.WindowsSID, a.ServiceIdentity, a.AuthType)
	return hex.EncodeToString(h.Sum(nil))[:24]
}

func processKey(p contracts.ProcessIdentity) string {
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "%d|%d|%d|%s|%s|%s|%s",
		p.PID, p.PPID, p.StartTime.UnixNano(), p.Executable, p.ExecutableSHA256, p.SigningID, p.ProcessGUID)
	return hex.EncodeToString(h.Sum(nil))[:24]
}

func sessionKey(s contracts.SessionContext) string {
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "%s|%s|%s|%s|%s|%d|%s|%t",
		s.SessionID, s.LogonID, s.Terminal, s.Protocol, s.RemoteIP, s.RemotePort, s.LoginUsername, s.Correlated)
	return hex.EncodeToString(h.Sum(nil))[:24]
}

func derefU32(p *uint32) int64 {
	if p == nil {
		return -1
	}
	return int64(*p)
}

func computeEventDigest(prev string, ev contracts.Event) string {
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "%s|%s|%s|%s|%s|%s|%s|%s|%d|%s",
		prev, ev.EventID, ev.CorrelationID, ev.EventPhase, ev.Operation,
		ev.CurrentPath, ev.Outcome, ev.Actor.Username, ev.Process.PID,
		ev.AttemptTimestamp.UTC().Format(time.RFC3339Nano),
	)
	return hex.EncodeToString(h.Sum(nil))
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func nullUint32(v *uint32) sql.NullInt64 {
	if v == nil {
		return sql.NullInt64{}
	}
	return sql.NullInt64{Int64: int64(*v), Valid: true}
}
