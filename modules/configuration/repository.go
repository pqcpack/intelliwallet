package configuration

import (
	"context"
	"database/sql"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/fswatch-agent/contracts"
	"github.com/google/uuid"
	"gopkg.in/yaml.v3"
	_ "modernc.org/sqlite"
)

//go:embed migrations/*.sql
var configMigrationsFS embed.FS

// ConfigSnapshot captures an atomic serializable configuration state stored per revision.
type ConfigSnapshot struct {
	Profiles []contracts.MonitoringProfile `json:"profiles" yaml:"profiles"`
	Settings contracts.SystemSettings      `json:"settings" yaml:"settings"`
}

// Repository manages authoritative SQLite configuration persistence, revisions, settings, and audits.
type Repository struct {
	db     *sql.DB
	dbPath string
	mu     sync.Mutex
}

// OpenRepository opens or initializes the SQLite WAL configuration database without runtime YAML.
func OpenRepository(dbPath string) (*Repository, error) {
	if strings.TrimSpace(dbPath) == "" {
		dbPath = filepath.Join(".", "data", "activity.db")
	}
	if dbPath != ":memory:" {
		if dir := filepath.Dir(dbPath); dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0o750); err != nil {
				return nil, fmt.Errorf("create db directory: %w", err)
			}
		}
	}
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, fmt.Errorf("open sqlite %s: %w", dbPath, err)
	}
	db.SetMaxOpenConns(4)
	for _, p := range []string{
		"PRAGMA journal_mode=WAL;",
		"PRAGMA synchronous=NORMAL;",
		"PRAGMA busy_timeout=5000;",
		"PRAGMA foreign_keys=ON;",
	} {
		if _, err := db.Exec(p); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("apply %q: %w", p, err)
		}
	}

	entries, err := configMigrationsFS.ReadDir("migrations")
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	for idx, de := range entries {
		if de.IsDir() || !strings.HasSuffix(de.Name(), ".sql") {
			continue
		}
		ver := idx + 1
		var cnt int
		_ = db.QueryRow(`SELECT COUNT(1) FROM config_migrations WHERE version=?`, ver).Scan(&cnt)
		if cnt > 0 && ver > 1 {
			continue
		}
		rawSQL, err := configMigrationsFS.ReadFile("migrations/" + de.Name())
		if err != nil {
			_ = db.Close()
			return nil, err
		}
		if _, err := db.Exec(string(rawSQL)); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("apply config migration %s: %w", de.Name(), err)
		}
		if cnt == 0 {
			_, _ = db.Exec(`INSERT INTO config_migrations(version, applied_at) VALUES (?, ?)`, ver, time.Now().UTC().Format(time.RFC3339Nano))
		}
	}

	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, _ = db.Exec(`INSERT OR IGNORE INTO configuration_state(id, active_revision, status, updated_at) VALUES (1, 0, 'UNINITIALIZED', ?)`, now)
	defSet, _ := json.Marshal(contracts.DefaultSystemSettings())
	_, _ = db.Exec(`INSERT OR IGNORE INTO system_settings(id, settings_json, updated_at) VALUES (1, ?, ?)`, string(defSet), now)

	return &Repository{db: db, dbPath: dbPath}, nil
}

// Close closes the SQLite connection.
func (r *Repository) Close() error {
	return r.db.Close()
}

// DBPath returns the SQLite file path backing this repository.
func (r *Repository) DBPath() string {
	return r.dbPath
}

// ValidateProfile enforces path safety, traversal rejection, symlink invariants, and OS matching.
func ValidateProfile(p contracts.MonitoringProfile) error {
	if strings.TrimSpace(p.Name) == "" {
		return errors.New("profile name is required")
	}
	if strings.TrimSpace(p.Path) == "" {
		return errors.New("protected directory path is required")
	}
	slashed := strings.ReplaceAll(p.Path, `\`, `/`)
	for _, seg := range strings.Split(slashed, "/") {
		if seg == ".." {
			return fmt.Errorf("path %q contains forbidden '..' traversal segment", p.Path)
		}
	}
	if strings.ContainsRune(p.Path, 0) {
		return errors.New("path contains null byte")
	}
	switch p.SymlinkPolicy {
	case "", contracts.SymlinkResolveWithinRoot, contracts.SymlinkFollow, contracts.SymlinkNoFollow:
	default:
		return fmt.Errorf("invalid symlink_policy %q", p.SymlinkPolicy)
	}
	switch p.MountBoundaryPolicy {
	case "", contracts.MountBoundaryStayOnDevice, contracts.MountBoundaryCrossMounts:
	default:
		return fmt.Errorf("invalid mount_boundary_policy %q", p.MountBoundaryPolicy)
	}
	if p.OS != "" && p.OS != runtime.GOOS && p.OS != "linux" && p.OS != "windows" && p.OS != "darwin" {
		return fmt.Errorf("unsupported profile os %q", p.OS)
	}
	return nil
}

// ListProfiles returns all monitoring profiles ordered by name.
func (r *Repository) ListProfiles(ctx context.Context) ([]contracts.MonitoringProfile, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT id, name, description, path, os, enabled, recursive, symlink_policy, mount_boundary_policy,
		       exclusion_rules_json, operation_policies_json, alert_policies_json, created_at, updated_at, config_version
		FROM monitoring_profiles ORDER BY name ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []contracts.MonitoringProfile
	for rows.Next() {
		p, err := scanProfile(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// GetProfile returns a single profile by ID.
func (r *Repository) GetProfile(ctx context.Context, id string) (contracts.MonitoringProfile, error) {
	row := r.db.QueryRowContext(ctx, `
		SELECT id, name, description, path, os, enabled, recursive, symlink_policy, mount_boundary_policy,
		       exclusion_rules_json, operation_policies_json, alert_policies_json, created_at, updated_at, config_version
		FROM monitoring_profiles WHERE id = ?`, id)
	return scanProfile(row)
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanProfile(sc rowScanner) (contracts.MonitoringProfile, error) {
	var p contracts.MonitoringProfile
	var en, rec int
	var exJSON, opJSON, alJSON, cr, up string
	if err := sc.Scan(
		&p.ID, &p.Name, &p.Description, &p.Path, &p.OS, &en, &rec,
		&p.SymlinkPolicy, &p.MountBoundaryPolicy,
		&exJSON, &opJSON, &alJSON, &cr, &up, &p.ConfigVersion,
	); err != nil {
		return p, err
	}
	p.Enabled = en != 0
	p.Recursive = rec != 0
	_ = json.Unmarshal([]byte(exJSON), &p.ExclusionRules)
	_ = json.Unmarshal([]byte(opJSON), &p.OperationPolicies)
	_ = json.Unmarshal([]byte(alJSON), &p.AlertPolicies)
	p.CreatedAt, _ = time.Parse(time.RFC3339Nano, cr)
	p.UpdatedAt, _ = time.Parse(time.RFC3339Nano, up)
	return p, nil
}

// UpsertProfileTx creates or updates a monitoring profile and records an immutable PENDING revision
// inside one atomic SQLite transaction.
func (r *Repository) UpsertProfileTx(ctx context.Context, p contracts.MonitoringProfile, actor string, isCreate bool) (contracts.MonitoringProfile, contracts.ConfigurationRevision, error) {
	if p.SymlinkPolicy == "" {
		p.SymlinkPolicy = contracts.SymlinkNoFollow
	}
	if p.MountBoundaryPolicy == "" {
		p.MountBoundaryPolicy = contracts.MountBoundaryStayOnDevice
	}
	if p.OS == "" {
		p.OS = runtime.GOOS
	}
	if err := ValidateProfile(p); err != nil {
		return p, contracts.ConfigurationRevision{}, err
	}
	now := time.Now().UTC()
	if p.ID == "" {
		p.ID = uuid.NewString()
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return p, contracts.ConfigurationRevision{}, err
	}
	defer func() { _ = tx.Rollback() }()

	var prevVersion int64
	var createdAt string
	err = tx.QueryRowContext(ctx, `SELECT config_version, created_at FROM monitoring_profiles WHERE id = ?`, p.ID).Scan(&prevVersion, &createdAt)
	if errors.Is(err, sql.ErrNoRows) {
		p.CreatedAt = now
		p.ConfigVersion = 1
	} else if err != nil {
		return p, contracts.ConfigurationRevision{}, err
	} else {
		if isCreate {
			return p, contracts.ConfigurationRevision{}, fmt.Errorf("profile id %s already exists", p.ID)
		}
		p.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdAt)
		p.ConfigVersion = prevVersion + 1
	}
	p.UpdatedAt = now

	exJSON, _ := json.Marshal(p.ExclusionRules)
	opJSON, _ := json.Marshal(p.OperationPolicies)
	alJSON, _ := json.Marshal(p.AlertPolicies)

	_, err = tx.ExecContext(ctx, `
		INSERT INTO monitoring_profiles (
			id, name, description, path, os, enabled, recursive, symlink_policy, mount_boundary_policy,
			exclusion_rules_json, operation_policies_json, alert_policies_json, created_at, updated_at, config_version
		) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET
			name=excluded.name,
			description=excluded.description,
			path=excluded.path,
			os=excluded.os,
			enabled=excluded.enabled,
			recursive=excluded.recursive,
			symlink_policy=excluded.symlink_policy,
			mount_boundary_policy=excluded.mount_boundary_policy,
			exclusion_rules_json=excluded.exclusion_rules_json,
			operation_policies_json=excluded.operation_policies_json,
			alert_policies_json=excluded.alert_policies_json,
			updated_at=excluded.updated_at,
			config_version=excluded.config_version
	`, p.ID, p.Name, p.Description, p.Path, p.OS, boolInt(p.Enabled), boolInt(p.Recursive),
		string(p.SymlinkPolicy), string(p.MountBoundaryPolicy), string(exJSON), string(opJSON), string(alJSON),
		p.CreatedAt.UTC().Format(time.RFC3339Nano), p.UpdatedAt.UTC().Format(time.RFC3339Nano), p.ConfigVersion)
	if err != nil {
		return p, contracts.ConfigurationRevision{}, fmt.Errorf("save profile: %w", err)
	}
	if err := syncNormalizedProfileTablesTx(ctx, tx, p); err != nil {
		return p, contracts.ConfigurationRevision{}, fmt.Errorf("sync normalized policy tables: %w", err)
	}

	action := "UPDATE_PROFILE"
	if prevVersion == 0 {
		action = "CREATE_PROFILE"
	}
	rev, err := r.insertRevisionInTx(ctx, tx, actor, fmt.Sprintf("%s %s (%s)", action, p.Name, p.Path), p)
	if err != nil {
		return p, contracts.ConfigurationRevision{}, err
	}
	if err := tx.Commit(); err != nil {
		return p, contracts.ConfigurationRevision{}, err
	}
	return p, rev, nil
}

// DeleteProfileTx removes a monitoring profile and opens a PENDING revision in one transaction.
func (r *Repository) DeleteProfileTx(ctx context.Context, id, actor string) (contracts.ConfigurationRevision, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return contracts.ConfigurationRevision{}, err
	}
	defer func() { _ = tx.Rollback() }()

	var name string
	if err := tx.QueryRowContext(ctx, `SELECT name FROM monitoring_profiles WHERE id = ?`, id).Scan(&name); err != nil {
		return contracts.ConfigurationRevision{}, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM monitoring_profiles WHERE id = ?`, id); err != nil {
		return contracts.ConfigurationRevision{}, err
	}
	rev, err := r.insertRevisionInTx(ctx, tx, actor, "DELETE_PROFILE "+name, map[string]string{"deleted_id": id})
	if err != nil {
		return contracts.ConfigurationRevision{}, err
	}
	if err := tx.Commit(); err != nil {
		return contracts.ConfigurationRevision{}, err
	}
	return rev, nil
}

// SetProfileEnabledTx enables or disables a monitoring profile and records a PENDING revision.
func (r *Repository) SetProfileEnabledTx(ctx context.Context, id string, enabled bool, actor string) (contracts.ConfigurationRevision, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return contracts.ConfigurationRevision{}, err
	}
	defer func() { _ = tx.Rollback() }()

	res, err := tx.ExecContext(ctx, `UPDATE monitoring_profiles SET enabled=?, updated_at=?, config_version=config_version+1 WHERE id=?`,
		boolInt(enabled), time.Now().UTC().Format(time.RFC3339Nano), id)
	if err != nil {
		return contracts.ConfigurationRevision{}, err
	}
	rows, _ := res.RowsAffected()
	if rows == 0 {
		return contracts.ConfigurationRevision{}, sql.ErrNoRows
	}
	verb := "DISABLE_PROFILE"
	if enabled {
		verb = "ENABLE_PROFILE"
	}
	_, _ = tx.ExecContext(ctx, `UPDATE monitoring_roots SET enabled=?, updated_at=? WHERE profile_id=?`,
		boolInt(enabled), time.Now().UTC().Format(time.RFC3339Nano), id)
	rev, err := r.insertRevisionInTx(ctx, tx, actor, verb+" "+id, map[string]any{"id": id, "enabled": enabled})
	if err != nil {
		return contracts.ConfigurationRevision{}, err
	}
	if err := tx.Commit(); err != nil {
		return contracts.ConfigurationRevision{}, err
	}
	return rev, nil
}

// SaveSystemSettingsTx stores system settings transactionally and records a PENDING revision.
func (r *Repository) SaveSystemSettingsTx(ctx context.Context, settings contracts.SystemSettings, actor string) (contracts.ConfigurationRevision, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return contracts.ConfigurationRevision{}, err
	}
	defer func() { _ = tx.Rollback() }()

	raw, _ := json.Marshal(settings)
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := tx.ExecContext(ctx, `UPDATE system_settings SET settings_json=?, updated_at=? WHERE id=1`, string(raw), now); err != nil {
		return contracts.ConfigurationRevision{}, err
	}
	rev, err := r.insertRevisionInTx(ctx, tx, actor, "UPDATE_SYSTEM_SETTINGS", settings)
	if err != nil {
		return contracts.ConfigurationRevision{}, err
	}
	if err := tx.Commit(); err != nil {
		return contracts.ConfigurationRevision{}, err
	}
	return rev, nil
}

// GetSystemSettings reads current SQLite-backed system settings.
func (r *Repository) GetSystemSettings(ctx context.Context) (contracts.SystemSettings, error) {
	s := contracts.DefaultSystemSettings()
	var raw string
	err := r.db.QueryRowContext(ctx, `SELECT settings_json FROM system_settings WHERE id=1`).Scan(&raw)
	if err != nil {
		return s, err
	}
	if err := json.Unmarshal([]byte(raw), &s); err != nil {
		return s, err
	}
	return s, nil
}

// CreateSnapshotRevisionTx creates a new PENDING revision from current DB tables.
func (r *Repository) CreateSnapshotRevisionTx(ctx context.Context, actor, summary string) (contracts.ConfigurationRevision, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return contracts.ConfigurationRevision{}, err
	}
	defer func() { _ = tx.Rollback() }()
	rev, err := r.insertRevisionInTx(ctx, tx, actor, summary, map[string]string{"summary": summary})
	if err != nil {
		return contracts.ConfigurationRevision{}, err
	}
	if err := tx.Commit(); err != nil {
		return contracts.ConfigurationRevision{}, err
	}
	return rev, nil
}

func (r *Repository) insertRevisionInTx(ctx context.Context, tx *sql.Tx, actor, summary string, diff any) (contracts.ConfigurationRevision, error) {
	var prevRev int64
	_ = tx.QueryRowContext(ctx, `SELECT active_revision FROM configuration_state WHERE id=1`).Scan(&prevRev)

	snap, err := loadSnapshotTx(ctx, tx)
	if err != nil {
		return contracts.ConfigurationRevision{}, err
	}
	snapBytes, _ := json.Marshal(snap)
	diffBytes, _ := json.Marshal(diff)
	now := time.Now().UTC()

	res, err := tx.ExecContext(ctx, `
		INSERT INTO configuration_revisions (
			previous_revision, changed_by, changed_at, summary, diff_json, snapshot_json,
			activation_succeeded, rollback_required, activation_error, status
		) VALUES (?,?,?,?,?,?,0,0,'','PENDING')`,
		prevRev, actor, now.Format(time.RFC3339Nano), summary, string(diffBytes), string(snapBytes),
	)
	if err != nil {
		return contracts.ConfigurationRevision{}, err
	}
	revID, _ := res.LastInsertId()
	return contracts.ConfigurationRevision{
		Revision:         revID,
		PreviousRevision: prevRev,
		ChangedBy:        actor,
		ChangedAt:        now,
		Summary:          summary,
		DiffJSON:         string(diffBytes),
		SnapshotJSON:     string(snapBytes),
		Status:           "PENDING",
	}, nil
}

func loadSnapshotTx(ctx context.Context, tx *sql.Tx) (ConfigSnapshot, error) {
	var snap ConfigSnapshot
	rows, err := tx.QueryContext(ctx, `
		SELECT id, name, description, path, os, enabled, recursive, symlink_policy, mount_boundary_policy,
		       exclusion_rules_json, operation_policies_json, alert_policies_json, created_at, updated_at, config_version
		FROM monitoring_profiles ORDER BY name ASC`)
	if err != nil {
		return snap, err
	}
	for rows.Next() {
		p, err := scanProfile(rows)
		if err != nil {
			_ = rows.Close()
			return snap, err
		}
		snap.Profiles = append(snap.Profiles, p)
	}
	_ = rows.Close()

	var setRaw string
	snap.Settings = contracts.DefaultSystemSettings()
	if err := tx.QueryRowContext(ctx, `SELECT settings_json FROM system_settings WHERE id=1`).Scan(&setRaw); err == nil {
		_ = json.Unmarshal([]byte(setRaw), &snap.Settings)
	}
	return snap, nil
}

// MarkRevisionActivated promotes rev as the active configuration in SQLite after live service confirmation.
func (r *Repository) MarkRevisionActivated(ctx context.Context, rev int64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now().UTC().Format(time.RFC3339Nano)
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `UPDATE configuration_revisions SET activation_succeeded=1, rollback_required=0, activation_error='', status='ACTIVE' WHERE revision=?`, rev); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE configuration_state SET active_revision=?, status='ACTIVE', last_activated_at=?, last_error='', updated_at=? WHERE id=1`, rev, now, now, now); err != nil {
		return err
	}
	return tx.Commit()
}

// MarkRevisionRolledBack records an activation failure and restores monitoring_profiles & system_settings
// to the previous successfully activated snapshot so failed edits never leak into active state!
func (r *Repository) MarkRevisionRolledBack(ctx context.Context, failedRev, prevRev int64, reason string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now().UTC().Format(time.RFC3339Nano)
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, `UPDATE configuration_revisions SET activation_succeeded=0, rollback_required=1, activation_error=?, status='ROLLED_BACK' WHERE revision=?`, reason, failedRev); err != nil {
		return err
	}

	if prevRev > 0 {
		var snapRaw string
		if err := tx.QueryRowContext(ctx, `SELECT snapshot_json FROM configuration_revisions WHERE revision=?`, prevRev).Scan(&snapRaw); err == nil {
			var snap ConfigSnapshot
			if json.Unmarshal([]byte(snapRaw), &snap) == nil {
				if err := restoreSnapshotTx(ctx, tx, snap); err != nil {
					return err
				}
			}
		}
		_, _ = tx.ExecContext(ctx, `UPDATE configuration_state SET active_revision=?, status='ROLLED_BACK', last_error=?, updated_at=? WHERE id=1`, prevRev, reason, now)
	} else {
		// No prior active snapshot existed; restore clean empty state
		_, _ = tx.ExecContext(ctx, `DELETE FROM monitoring_profiles`)
		_, _ = tx.ExecContext(ctx, `UPDATE configuration_state SET active_revision=0, status='ROLLED_BACK', last_error=?, updated_at=? WHERE id=1`, reason, now)
	}
	return tx.Commit()
}

func restoreSnapshotTx(ctx context.Context, tx *sql.Tx, snap ConfigSnapshot) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM monitoring_profiles`); err != nil {
		return err
	}
	for _, p := range snap.Profiles {
		exJSON, _ := json.Marshal(p.ExclusionRules)
		opJSON, _ := json.Marshal(p.OperationPolicies)
		alJSON, _ := json.Marshal(p.AlertPolicies)
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO monitoring_profiles (
				id, name, description, path, os, enabled, recursive, symlink_policy, mount_boundary_policy,
				exclusion_rules_json, operation_policies_json, alert_policies_json, created_at, updated_at, config_version
			) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			p.ID, p.Name, p.Description, p.Path, p.OS, boolInt(p.Enabled), boolInt(p.Recursive),
			string(p.SymlinkPolicy), string(p.MountBoundaryPolicy), string(exJSON), string(opJSON), string(alJSON),
			p.CreatedAt.UTC().Format(time.RFC3339Nano), p.UpdatedAt.UTC().Format(time.RFC3339Nano), p.ConfigVersion,
		); err != nil {
			return err
		}
		if err := syncNormalizedProfileTablesTx(ctx, tx, p); err != nil {
			return err
		}
	}
	setBytes, _ := json.Marshal(snap.Settings)
	_, err := tx.ExecContext(ctx, `UPDATE system_settings SET settings_json=?, updated_at=? WHERE id=1`,
		string(setBytes), time.Now().UTC().Format(time.RFC3339Nano))
	return err
}

func syncNormalizedProfileTablesTx(ctx context.Context, tx *sql.Tx, p contracts.MonitoringProfile) error {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	exJSON, _ := json.Marshal(p.ExclusionRules)
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO monitoring_roots (
			id, profile_id, path, recursive, monitor_new_subdirs, symlink_policy, mount_boundary_policy, exclusion_rules_json, enabled, updated_at
		) VALUES (?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET
			profile_id=excluded.profile_id, path=excluded.path, recursive=excluded.recursive,
			monitor_new_subdirs=excluded.monitor_new_subdirs, symlink_policy=excluded.symlink_policy,
			mount_boundary_policy=excluded.mount_boundary_policy, exclusion_rules_json=excluded.exclusion_rules_json,
			enabled=excluded.enabled, updated_at=excluded.updated_at`,
		p.ID, p.ID, p.Path, boolInt(p.Recursive), boolInt(p.OperationPolicies.MonitorNewSubdirs),
		string(p.SymlinkPolicy), string(p.MountBoundaryPolicy), string(exJSON), boolInt(p.Enabled), now,
	); err != nil {
		return err
	}

	op := p.OperationPolicies
	perOpJSON, _ := json.Marshal(op.PerOperation)
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO operation_policies (
			profile_id, open_attempt, read_attempt, write_attempt, execute_attempt, list_attempt, traverse_attempt,
			metadata_read_attempt, file_create, folder_create, file_modify, file_append, file_truncate, file_replace,
			file_delete, folder_delete, file_rename, folder_rename, file_move, folder_move, file_copy, folder_copy, file_clone,
			permission_change, owner_change, group_change, acl_change, extended_attribute_change, timestamp_change, attribute_change,
			symlink_create, symlink_modify, hardlink_create, per_operation_json, updated_at
		) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(profile_id) DO UPDATE SET
			open_attempt=excluded.open_attempt, read_attempt=excluded.read_attempt, write_attempt=excluded.write_attempt,
			execute_attempt=excluded.execute_attempt, list_attempt=excluded.list_attempt, traverse_attempt=excluded.traverse_attempt,
			metadata_read_attempt=excluded.metadata_read_attempt, file_create=excluded.file_create, folder_create=excluded.folder_create,
			file_modify=excluded.file_modify, file_append=excluded.file_append, file_truncate=excluded.file_truncate,
			file_replace=excluded.file_replace, file_delete=excluded.file_delete, folder_delete=excluded.folder_delete,
			file_rename=excluded.file_rename, folder_rename=excluded.folder_rename, file_move=excluded.file_move,
			folder_move=excluded.folder_move, file_copy=excluded.file_copy, folder_copy=excluded.folder_copy,
			file_clone=excluded.file_clone, permission_change=excluded.permission_change, owner_change=excluded.owner_change,
			group_change=excluded.group_change, acl_change=excluded.acl_change, extended_attribute_change=excluded.extended_attribute_change,
			timestamp_change=excluded.timestamp_change, attribute_change=excluded.attribute_change, symlink_create=excluded.symlink_create,
			symlink_modify=excluded.symlink_modify, hardlink_create=excluded.hardlink_create, per_operation_json=excluded.per_operation_json,
			updated_at=excluded.updated_at`,
		p.ID, boolInt(op.OpenAttempt), boolInt(op.ReadAttempt), boolInt(op.WriteAttempt), boolInt(op.ExecuteAttempt),
		boolInt(op.ListAttempt), boolInt(op.TraverseAttempt), boolInt(op.MetadataReadAttempt),
		boolInt(op.FileCreate), boolInt(op.FolderCreate), boolInt(op.FileModify), boolInt(op.FileAppend), boolInt(op.FileTruncate), boolInt(op.FileReplace),
		boolInt(op.FileDelete), boolInt(op.FolderDelete), boolInt(op.FileRename), boolInt(op.FolderRename),
		boolInt(op.FileMove), boolInt(op.FolderMove), boolInt(op.FileCopy), boolInt(op.FolderCopy), boolInt(op.FileClone),
		boolInt(op.PermissionChange), boolInt(op.OwnerChange), boolInt(op.GroupChange), boolInt(op.ACLChange),
		boolInt(op.ExtendedAttributeChange), boolInt(op.TimestampChange), boolInt(op.AttributeChange),
		boolInt(op.SymlinkCreate), boolInt(op.SymlinkModify), boolInt(op.HardlinkCreate), string(perOpJSON), now,
	); err != nil {
		return err
	}

	ap := p.AlertPolicies
	_, err := tx.ExecContext(ctx, `
		INSERT INTO alert_policies (
			profile_id, enabled, alert_allowed, alert_denied, alert_failed, alert_unknown, severity, group_window_sec, rate_limit_per_min, updated_at
		) VALUES (?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(profile_id) DO UPDATE SET
			enabled=excluded.enabled, alert_allowed=excluded.alert_allowed, alert_denied=excluded.alert_denied,
			alert_failed=excluded.alert_failed, alert_unknown=excluded.alert_unknown, severity=excluded.severity,
			group_window_sec=excluded.group_window_sec, rate_limit_per_min=excluded.rate_limit_per_min, updated_at=excluded.updated_at`,
		p.ID, boolInt(ap.Enabled), boolInt(ap.AlertAllowed), boolInt(ap.AlertDenied), boolInt(ap.AlertFailed), boolInt(ap.AlertUnknown),
		string(ap.Severity), ap.GroupWindowSec, ap.RateLimitPerMin, now,
	)
	return err
}

// GetActiveSnapshot returns the last successfully activated ConfigSnapshot and revision ID.
func (r *Repository) GetActiveSnapshot(ctx context.Context) (ConfigSnapshot, contracts.ConfigurationStatus, error) {
	var snap ConfigSnapshot
	var st contracts.ConfigurationStatus
	var lastAct sql.NullString
	err := r.db.QueryRowContext(ctx, `SELECT active_revision, status, last_activated_at, last_error FROM configuration_state WHERE id=1`).
		Scan(&st.ActiveRevision, &st.State, &lastAct, &st.LastError)
	if err != nil {
		return snap, st, err
	}
	if lastAct.Valid && lastAct.String != "" {
		t, _ := time.Parse(time.RFC3339Nano, lastAct.String)
		st.LastActivatedAt = &t
	}
	var adminCount int
	_ = r.db.QueryRowContext(ctx, `SELECT COUNT(1) FROM control_users WHERE role='administrator' AND disabled=0`).Scan(&adminCount)
	st.SetupCompleted = adminCount > 0 && st.ActiveRevision > 0
	if st.ActiveRevision > 0 {
		var snapRaw string
		if err := r.db.QueryRowContext(ctx, `SELECT snapshot_json FROM configuration_revisions WHERE revision=? AND activation_succeeded=1`, st.ActiveRevision).Scan(&snapRaw); err == nil {
			if err := json.Unmarshal([]byte(snapRaw), &snap); err != nil {
				return snap, st, fmt.Errorf("corrupt active configuration revision %d: %w", st.ActiveRevision, err)
			}
			for _, p := range snap.Profiles {
				if p.Enabled {
					st.ActiveProfileCount++
				}
			}
			return snap, st, nil
		}
		return snap, st, fmt.Errorf("active revision %d not found or not activated", st.ActiveRevision)
	}
	snap.Settings = contracts.DefaultSystemSettings()
	return snap, st, nil
}

// PrepareRollbackRevision restores targetRev's snapshot into tables as a new PENDING revision ready for activation.
func (r *Repository) PrepareRollbackRevision(ctx context.Context, targetRev int64, actor string) (contracts.ConfigurationRevision, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return contracts.ConfigurationRevision{}, err
	}
	defer func() { _ = tx.Rollback() }()

	var snapRaw string
	if err := tx.QueryRowContext(ctx, `SELECT snapshot_json FROM configuration_revisions WHERE revision=? AND activation_succeeded=1`, targetRev).Scan(&snapRaw); err != nil {
		return contracts.ConfigurationRevision{}, fmt.Errorf("revision %d not found or was never active: %w", targetRev, err)
	}
	var snap ConfigSnapshot
	if err := json.Unmarshal([]byte(snapRaw), &snap); err != nil {
		return contracts.ConfigurationRevision{}, err
	}
	if err := restoreSnapshotTx(ctx, tx, snap); err != nil {
		return contracts.ConfigurationRevision{}, err
	}
	rev, err := r.insertRevisionInTx(ctx, tx, actor, fmt.Sprintf("ROLLBACK_TO_REVISION_%d", targetRev), map[string]int64{"target_revision": targetRev})
	if err != nil {
		return contracts.ConfigurationRevision{}, err
	}
	if err := tx.Commit(); err != nil {
		return contracts.ConfigurationRevision{}, err
	}
	return rev, nil
}

// ListRevisions returns configuration revision history newest first.
func (r *Repository) ListRevisions(ctx context.Context, limit int) ([]contracts.ConfigurationRevision, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := r.db.QueryContext(ctx, `
		SELECT revision, previous_revision, changed_by, changed_at, summary, diff_json,
		       activation_succeeded, rollback_required, activation_error, status
		FROM configuration_revisions ORDER BY revision DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []contracts.ConfigurationRevision
	for rows.Next() {
		var rev contracts.ConfigurationRevision
		var ts string
		var okInt, rbInt int
		if err := rows.Scan(&rev.Revision, &rev.PreviousRevision, &rev.ChangedBy, &ts, &rev.Summary, &rev.DiffJSON,
			&okInt, &rbInt, &rev.ActivationError, &rev.Status); err != nil {
			return nil, err
		}
		rev.ChangedAt, _ = time.Parse(time.RFC3339Nano, ts)
		rev.ActivationSucceeded = okInt != 0
		rev.RollbackRequired = rbInt != 0
		out = append(out, rev)
	}
	return out, rows.Err()
}

// InsertAuditRecord appends an administrative or authentication audit record.
func (r *Repository) InsertAuditRecord(ctx context.Context, rec contracts.AuditRecord) error {
	if rec.AuditID == "" {
		rec.AuditID = uuid.NewString()
	}
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = time.Now().UTC()
	}
	_, err := r.db.ExecContext(ctx, `
		INSERT INTO configuration_audit (
			audit_id, username, role, action, target, before_json, after_json, source_ip, result, revision, created_at
		) VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
		rec.AuditID, rec.Username, string(rec.Role), rec.Action, rec.Target,
		rec.Before, rec.After, rec.SourceIP, rec.Result, rec.Revision, rec.CreatedAt.UTC().Format(time.RFC3339Nano),
	)
	return err
}

// ListAuditRecords lists administrative audit log entries newest first.
func (r *Repository) ListAuditRecords(ctx context.Context, limit int) ([]contracts.AuditRecord, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := r.db.QueryContext(ctx, `
		SELECT audit_id, username, role, action, target, before_json, after_json, source_ip, result, revision, created_at
		FROM configuration_audit ORDER BY created_at DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []contracts.AuditRecord
	for rows.Next() {
		var rec contracts.AuditRecord
		var ts string
		if err := rows.Scan(&rec.AuditID, &rec.Username, &rec.Role, &rec.Action, &rec.Target,
			&rec.Before, &rec.After, &rec.SourceIP, &rec.Result, &rec.Revision, &ts); err != nil {
			return nil, err
		}
		rec.CreatedAt, _ = time.Parse(time.RFC3339Nano, ts)
		out = append(out, rec)
	}
	return out, rows.Err()
}

// BuildAgentConfig materializes an AgentConfig from SQLite snapshot & state dir (zero YAML dependency).
func BuildAgentConfig(dbPath, stateDir string, snap ConfigSnapshot) contracts.AgentConfig {
	cfg := contracts.DefaultConfig()
	if stateDir != "" {
		cfg.Agent.StateDir = stateDir
	}
	if dbPath != "" {
		cfg.Storage.Path = dbPath
	}
	cfg.Storage.WALMode = true
	cfg.Storage.RetentionDays = snap.Settings.RetentionDays
	if snap.Settings.AlertThrottlePerMin > 0 {
		cfg.Alerts.RateLimitPerMin = snap.Settings.AlertThrottlePerMin
	}
	if snap.Settings.EventGroupWindowSec > 0 {
		cfg.Alerts.GroupWindow = contracts.Duration{Duration: time.Duration(snap.Settings.EventGroupWindowSec) * time.Second}
	}
	cfg.Alerts.Email = contracts.SMTPConfig{
		Enabled:     snap.Settings.EmailEnabled,
		Host:        snap.Settings.SMTPHost,
		Port:        snap.Settings.SMTPPort,
		Username:    snap.Settings.SMTPUsername,
		Password:    snap.Settings.SMTPPassword,
		From:        snap.Settings.SMTPFrom,
		Recipients:  splitNonEmpty(snap.Settings.SMTPRecipients),
		UseTLS:      snap.Settings.SMTPUseTLS,
		UseSTARTTLS: !snap.Settings.SMTPUseTLS,
	}
	cfg.Alerts.Webhook = contracts.WebhookConfig{
		Enabled:    snap.Settings.WebhookEnabled,
		URL:        snap.Settings.WebhookURL,
		HMACSecret: snap.Settings.WebhookSecret,
	}
	cfg.Alerts.Syslog = contracts.SyslogConfig{
		Enabled:   snap.Settings.SyslogEnabled,
		Address:   snap.Settings.SyslogAddress,
		Transport: snap.Settings.SyslogTransport,
		Facility:  10,
		AppName:   "fswatch-agent",
	}

	roots := make([]contracts.ProtectedRootConfig, 0, len(snap.Profiles))
	for _, p := range snap.Profiles {
		roots = append(roots, p.ToProtectedRootConfig())
	}
	cfg.Monitoring.ProtectedPaths = roots
	return cfg
}

// ExportYAML writes active SQLite snapshot as YAML for optional backup/migration only.
func (r *Repository) ExportYAML(ctx context.Context) ([]byte, error) {
	profiles, err := r.ListProfiles(ctx)
	if err != nil {
		return nil, err
	}
	settings, err := r.GetSystemSettings(ctx)
	if err != nil {
		return nil, err
	}
	// Never dump plaintext SMTP/Webhook secrets into exported YAML.
	settings.SMTPPassword = ""
	settings.WebhookSecret = ""
	return yaml.Marshal(ConfigSnapshot{Profiles: profiles, Settings: settings})
}

// ImportYAML parses a backup YAML snapshot and stores it into SQLite as a new PENDING revision.
func (r *Repository) ImportYAML(ctx context.Context, raw []byte, actor string) (contracts.ConfigurationRevision, error) {
	var snap ConfigSnapshot
	if err := yaml.Unmarshal(raw, &snap); err != nil {
		return contracts.ConfigurationRevision{}, fmt.Errorf("parse YAML backup: %w", err)
	}
	for i := range snap.Profiles {
		if snap.Profiles[i].ID == "" {
			snap.Profiles[i].ID = uuid.NewString()
		}
		if err := ValidateProfile(snap.Profiles[i]); err != nil {
			return contracts.ConfigurationRevision{}, fmt.Errorf("profile[%d]: %w", i, err)
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return contracts.ConfigurationRevision{}, err
	}
	defer func() { _ = tx.Rollback() }()
	if err := restoreSnapshotTx(ctx, tx, snap); err != nil {
		return contracts.ConfigurationRevision{}, err
	}
	rev, err := r.insertRevisionInTx(ctx, tx, actor, "IMPORT_YAML_BACKUP", map[string]int{"profiles": len(snap.Profiles)})
	if err != nil {
		return contracts.ConfigurationRevision{}, err
	}
	if err := tx.Commit(); err != nil {
		return contracts.ConfigurationRevision{}, err
	}
	return rev, nil
}

func splitNonEmpty(csv string) []string {
	var out []string
	for _, s := range strings.Split(csv, ",") {
		s = strings.TrimSpace(s)
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
