package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/fswatch-agent/contracts"
	"github.com/fswatch-agent/core"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Store implements all PostgreSQL data access. Tenant data is only reached through WithOrgTx.
type Store struct {
	db *DB
}

// NewStore wraps db.
func NewStore(db *DB) *Store { return &Store{db: db} }

// Role is an API principal role.
type Role string

const (
	RoleAdmin   Role = "ADMIN"
	RoleAnalyst Role = "ANALYST"
	RoleViewer  Role = "VIEWER"
)

// Principal is an authenticated API caller, always bound to one organization.
type Principal struct {
	OrgID string
	Name  string
	Role  Role
}

// Errors surfaced to callers.
var (
	ErrNotFound      = errors.New("not found")
	ErrUnauthorized  = errors.New("unauthorized")
	ErrForbidden     = errors.New("forbidden")
	ErrAgentRevoked  = errors.New("agent identity is revoked")
	ErrAgentExists   = errors.New("agent identity already registered")
	ErrTokenInvalid  = errors.New("invalid, expired or already used enrollment token")
	ErrOrgDisabled   = errors.New("organization is disabled")
	ErrInvalidStatus = errors.New("invalid alert status")
	// ErrInvalidTransition is returned for status changes the shared alert lifecycle forbids.
	ErrInvalidTransition = errors.New("alert status transition not permitted")
)

var (
	// Agent and org IDs become NATS subject tokens, so '.', '*', '>' and whitespace are excluded.
	validAgentID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{7,63}$`)
	validOrgID   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{2,62}$`)
	validRuleID  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
)

func hashToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func newSecret(prefix string) string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return prefix + base64.RawURLEncoding.EncodeToString(b)
}

// ---------------------------------------------------------------- organizations & tokens

// CreateOrganization creates a tenant.
func (s *Store) CreateOrganization(ctx context.Context, name string) (contracts.Organization, error) {
	o := contracts.Organization{OrgID: "org-" + strings.ReplaceAll(uuid.NewString(), "-", "")[:20], Name: strings.TrimSpace(name), CreatedAt: time.Now().UTC()}
	if o.Name == "" {
		return o, errors.New("organization name is required")
	}
	_, err := s.db.Pool.Exec(ctx, `INSERT INTO organizations (org_id, name, created_at) VALUES ($1,$2,$3)`, o.OrgID, o.Name, o.CreatedAt)
	return o, err
}

// CreateAPIToken issues a bearer token for an organization. Only its hash is stored.
func (s *Store) CreateAPIToken(ctx context.Context, orgID, name string, role Role) (string, error) {
	switch role {
	case RoleAdmin, RoleAnalyst, RoleViewer:
	default:
		return "", fmt.Errorf("invalid role %q", role)
	}
	raw := newSecret("fsw_api_")
	_, err := s.db.Pool.Exec(ctx, `INSERT INTO api_tokens (token_hash, org_id, name, role) VALUES ($1,$2,$3,$4)`, hashToken(raw), orgID, name, string(role))
	return raw, err
}

// AuthenticateAPIToken resolves a bearer token to a principal.
func (s *Store) AuthenticateAPIToken(ctx context.Context, raw string) (Principal, error) {
	var p Principal
	var disabled bool
	err := s.db.Pool.QueryRow(ctx, `SELECT t.org_id, t.name, t.role, o.disabled FROM api_tokens t JOIN organizations o ON o.org_id=t.org_id
		WHERE t.token_hash=$1 AND t.revoked_at IS NULL`, hashToken(raw)).Scan(&p.OrgID, &p.Name, &p.Role, &disabled)
	if errors.Is(err, pgx.ErrNoRows) {
		return p, ErrUnauthorized
	}
	if err != nil {
		return p, err
	}
	if disabled {
		return p, ErrOrgDisabled
	}
	return p, nil
}

// CreateEnrollmentToken issues a one-time enrollment token bound to an organization.
func (s *Store) CreateEnrollmentToken(ctx context.Context, orgID, createdBy string, ttl time.Duration, groupIDs []string) (string, time.Time, error) {
	if ttl <= 0 || ttl > 30*24*time.Hour {
		ttl = 24 * time.Hour
	}
	if groupIDs == nil {
		groupIDs = []string{}
	}
	raw := newSecret("fsw_enroll_")
	exp := time.Now().UTC().Add(ttl)
	err := s.db.WithOrgTx(ctx, orgID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO enrollment_tokens (token_hash, org_id, group_ids, created_by, expires_at) VALUES ($1,$2,$3,$4,$5)`,
			hashToken(raw), orgID, groupIDs, createdBy, exp); err != nil {
			return err
		}
		return audit(ctx, tx, orgID, createdBy, "CREATE_ENROLLMENT_TOKEN", "", map[string]any{"expires_at": exp, "group_ids": groupIDs})
	})
	return raw, exp, err
}

func audit(ctx context.Context, tx pgx.Tx, orgID, actor, action, target string, detail any) error {
	raw, _ := json.Marshal(detail)
	_, err := tx.Exec(ctx, `INSERT INTO audit_log (org_id, actor, action, target, detail) VALUES ($1,$2,$3,$4,$5)`, orgID, actor, action, target, raw)
	return err
}

// ---------------------------------------------------------------- enrollment & agent identity

// EnrollAgent atomically consumes a one-time token, registers the agent and records its first
// certificate. Revoked identities can never re-enroll; existing identities must use Renew.
func (s *Store) EnrollAgent(ctx context.Context, req *contracts.EnrollRequest, issue func(orgID string) (IssuedCert, error)) (string, IssuedCert, error) {
	var orgID string
	var cert IssuedCert
	err := pgx.BeginFunc(ctx, s.db.Pool, func(tx pgx.Tx) error {
		var groups []string
		var disabled bool
		err := tx.QueryRow(ctx, `SELECT t.org_id, t.group_ids, o.disabled FROM enrollment_tokens t JOIN organizations o ON o.org_id=t.org_id
			WHERE t.token_hash=$1 AND t.used_at IS NULL AND t.expires_at > now() FOR UPDATE OF t`, hashToken(req.EnrollmentToken)).Scan(&orgID, &groups, &disabled)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrTokenInvalid
		}
		if err != nil {
			return err
		}
		if disabled {
			return ErrOrgDisabled
		}
		if _, err := tx.Exec(ctx, `SELECT set_config('fswatch.org_id', $1, true)`, orgID); err != nil {
			return err
		}
		var revoked bool
		err = tx.QueryRow(ctx, `SELECT revoked FROM agents WHERE agent_id=$1`, req.AgentID).Scan(&revoked)
		switch {
		case err == nil && revoked:
			return ErrAgentRevoked
		case err == nil:
			return ErrAgentExists
		case !errors.Is(err, pgx.ErrNoRows):
			return err
		}
		cert, err = issue(orgID)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO agents (agent_id, org_id, hostname, os, arch, agent_version, group_ids) VALUES ($1,$2,$3,$4,$5,$6,$7)`,
			req.AgentID, orgID, req.Hostname, req.OS, req.Arch, req.AgentVersion, groups); err != nil {
			var pe *pgconn.PgError
			if errors.As(err, &pe) && pe.Code == "23505" {
				return ErrAgentExists // registered in another organization; do not reveal details
			}
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO agent_certificates (serial, org_id, agent_id, not_before, not_after) VALUES ($1,$2,$3,$4,$5)`,
			cert.Serial, orgID, req.AgentID, cert.NotBefore, cert.NotAfter); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE enrollment_tokens SET used_at=now(), used_by_agent=$2 WHERE token_hash=$1`, hashToken(req.EnrollmentToken), req.AgentID); err != nil {
			return err
		}
		return audit(ctx, tx, orgID, "agent:"+req.AgentID, "AGENT_ENROLLED", req.AgentID, map[string]any{"hostname": req.Hostname, "os": req.OS, "cert_serial": cert.Serial})
	})
	return orgID, cert, err
}

// AuthorizeAgentCert verifies that the agent and the specific certificate are registered, active
// and not revoked. Called on every session start and periodically during the session.
func (s *Store) AuthorizeAgentCert(ctx context.Context, orgID, agentID, serial string) error {
	return s.db.WithOrgTx(ctx, orgID, func(tx pgx.Tx) error {
		var agentRevoked, certRevoked, disabled bool
		var notAfter time.Time
		err := tx.QueryRow(ctx, `SELECT a.revoked, c.revoked, c.not_after, o.disabled
			FROM agents a JOIN agent_certificates c ON c.org_id=a.org_id AND c.agent_id=a.agent_id
			JOIN organizations o ON o.org_id=a.org_id
			WHERE a.agent_id=$1 AND c.serial=$2`, agentID, serial).Scan(&agentRevoked, &certRevoked, &notAfter, &disabled)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrUnauthorized
		}
		if err != nil {
			return err
		}
		if disabled {
			return ErrOrgDisabled
		}
		if agentRevoked || certRevoked {
			return ErrAgentRevoked
		}
		if time.Now().After(notAfter) {
			return ErrUnauthorized
		}
		return nil
	})
}

// RecordRenewedCert stores a rotated certificate for an authorized agent.
func (s *Store) RecordRenewedCert(ctx context.Context, orgID, agentID string, cert IssuedCert) error {
	return s.db.WithOrgTx(ctx, orgID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO agent_certificates (serial, org_id, agent_id, not_before, not_after) VALUES ($1,$2,$3,$4,$5)`,
			cert.Serial, orgID, agentID, cert.NotBefore, cert.NotAfter); err != nil {
			return err
		}
		return audit(ctx, tx, orgID, "agent:"+agentID, "AGENT_CERT_RENEWED", agentID, map[string]any{"cert_serial": cert.Serial, "not_after": cert.NotAfter})
	})
}

// RevokeAgent revokes the agent identity and all of its certificates.
func (s *Store) RevokeAgent(ctx context.Context, orgID, agentID, actor, reason string) error {
	return s.db.WithOrgTx(ctx, orgID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE agents SET revoked=TRUE, revoked_at=now(), revoked_reason=$2 WHERE agent_id=$1`, agentID, reason)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		if _, err := tx.Exec(ctx, `UPDATE agent_certificates SET revoked=TRUE, revoked_at=now() WHERE agent_id=$1 AND NOT revoked`, agentID); err != nil {
			return err
		}
		return audit(ctx, tx, orgID, actor, "AGENT_REVOKED", agentID, map[string]any{"reason": reason})
	})
}

// RecordHello updates agent descriptive fields at session start and returns the durable sequence.
func (s *Store) RecordHello(ctx context.Context, orgID string, h *contracts.AgentHello) (int64, []string, error) {
	var durable int64
	var groups []string
	err := s.db.WithOrgTx(ctx, orgID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `UPDATE agents SET hostname=$2, os=$3, arch=$4, agent_version=$5, last_boot_id=$6, last_seen_at=now()
			WHERE agent_id=$1 RETURNING durable_seq, group_ids`, h.AgentID, h.Hostname, h.OS, h.Arch, h.AgentVersion, h.BootID).Scan(&durable, &groups)
	})
	return durable, groups, err
}

// RecordHeartbeat stores the latest agent status.
func (s *Store) RecordHeartbeat(ctx context.Context, orgID, agentID string, st *contracts.AgentStatus) error {
	raw, err := json.Marshal(st)
	if err != nil {
		return err
	}
	return s.db.WithOrgTx(ctx, orgID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE agents SET status_json=$2, status_reported_at=now(), last_seen_at=now() WHERE agent_id=$1`, agentID, raw)
		return err
	})
}

// AgentView is the fleet view of one agent.
type AgentView struct {
	contracts.Agent
	Online      bool                      `json:"online"`
	DurableSeq  int64                     `json:"durable_seq"`
	Status      *contracts.AgentStatus    `json:"status,omitempty"`
	StatusAt    *time.Time                `json:"status_reported_at,omitempty"`
	PolicyState *contracts.PolicyRevision `json:"policy_state,omitempty"`
}

// OnlineWindow is how recently an agent must have been seen to be considered online.
const OnlineWindow = 45 * time.Second

// ListAgents returns the organization's fleet.
func (s *Store) ListAgents(ctx context.Context, orgID string) ([]AgentView, error) {
	out := []AgentView{}
	err := s.db.WithOrgTx(ctx, orgID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT a.agent_id, a.org_id, a.hostname, a.os, a.arch, a.agent_version, a.group_ids, a.enrolled_at,
			a.revoked, a.revoked_at, a.revoked_reason, a.last_seen_at, a.last_boot_id, a.durable_seq, a.status_json, a.status_reported_at,
			COALESCE(p.desired_policy_id,''), COALESCE(p.desired_version,0), COALESCE(p.applied_policy_id,''), COALESCE(p.applied_version,0),
			COALESCE(p.lkg_policy_id,''), COALESCE(p.lkg_version,0), COALESCE(p.last_state,''), COALESCE(p.last_error,'')
			FROM agents a LEFT JOIN policy_states p ON p.org_id=a.org_id AND p.agent_id=a.agent_id ORDER BY a.hostname, a.agent_id`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var v AgentView
			var statusRaw []byte
			var ps contracts.PolicyRevision
			if err := rows.Scan(&v.AgentID, &v.OrgID, &v.Hostname, &v.OS, &v.Arch, &v.AgentVersion, &v.GroupIDs, &v.EnrolledAt,
				&v.Revoked, &v.RevokedAt, &v.RevokedReason, &v.LastSeenAt, &v.LastBootID, &v.DurableSeq, &statusRaw, &v.StatusAt,
				&ps.Desired.PolicyID, &ps.Desired.Version, &ps.Applied.PolicyID, &ps.Applied.Version,
				&ps.LastKnownGood.PolicyID, &ps.LastKnownGood.Version, &ps.LastState, &ps.LastError); err != nil {
				return err
			}
			if len(statusRaw) > 0 {
				var st contracts.AgentStatus
				if json.Unmarshal(statusRaw, &st) == nil {
					v.Status = &st
				}
			}
			if ps.LastState != "" {
				ps.OrgID, ps.AgentID = v.OrgID, v.AgentID
				v.PolicyState = &ps
			}
			v.Online = !v.Revoked && v.LastSeenAt != nil && time.Since(*v.LastSeenAt) < OnlineWindow
			out = append(out, v)
		}
		return rows.Err()
	})
	return out, err
}

// ---------------------------------------------------------------- event ingestion

// IngestResult summarizes one committed batch.
type IngestResult struct {
	Inserted    int
	Duplicates  int
	Quarantined []contracts.RejectedEvent
}

// EventRef is the outbox / JetStream message body for an ingested event.
type EventRef struct {
	OrgID    string `json:"org_id"`
	AgentID  string `json:"agent_id"`
	EventID  string `json:"event_id"`
	EventPK  int64  `json:"event_pk"`
	AgentSeq int64  `json:"agent_seq"`
}

// EventSubject is the JetStream subject for an organization's agent events.
func EventSubject(orgID, agentID string) string { return "fswatch.events." + orgID + "." + agentID }

func validateIngestEvent(ev contracts.Event) error {
	if strings.TrimSpace(ev.EventID) == "" || len(ev.EventID) > 128 {
		return errors.New("event_id missing or longer than 128 bytes")
	}
	if len(ev.CurrentPath) > 32768 {
		return errors.New("current_path exceeds 32 KiB")
	}
	return core.ValidateEvent(ev)
}

// IngestBatch persists a batch and its outbox records in ONE transaction. Duplicate event IDs are
// ignored (idempotent at-least-once delivery); invalid events are quarantined, not dropped. The
// caller acknowledges the agent only after this returns nil (i.e. after COMMIT).
func (s *Store) IngestBatch(ctx context.Context, orgID, agentID string, b *contracts.EventBatch) (IngestResult, error) {
	var res IngestResult
	err := s.db.WithOrgTx(ctx, orgID, func(tx pgx.Tx) error {
		res = IngestResult{}
		// ops records the queued statements in order so results can be read back positionally.
		type op struct {
			quarantine bool
			se         contracts.SequencedEvent
		}
		var ops []op
		qb := &pgx.Batch{}
		for _, se := range b.Events {
			raw, mErr := json.Marshal(se.Event)
			reason := ""
			switch {
			case mErr != nil:
				reason = "unencodable event: " + mErr.Error()
			case bytes.Contains(raw, []byte(`\u0000`)):
				reason = "event contains NUL characters (not storable as PostgreSQL text)"
			default:
				if vErr := validateIngestEvent(se.Event); vErr != nil {
					reason = vErr.Error()
				}
			}
			if reason != "" {
				res.Quarantined = append(res.Quarantined, contracts.RejectedEvent{Seq: se.Seq, EventID: se.Event.EventID, Reason: reason})
				qb.Queue(`INSERT INTO quarantined_events (org_id, agent_id, agent_seq, event_id, reason, payload) VALUES ($1,$2,$3,$4,$5,$6)
					ON CONFLICT (org_id, agent_id, agent_seq) DO NOTHING`, orgID, agentID, se.Seq, se.Event.EventID, reason, raw)
				ops = append(ops, op{quarantine: true, se: se})
				continue
			}
			ev := se.Event
			var attemptTS *time.Time
			if !ev.AttemptTimestamp.IsZero() {
				t := ev.AttemptTimestamp.UTC()
				attemptTS = &t
			} else if !ev.CollectionTimestamp.IsZero() {
				t := ev.CollectionTimestamp.UTC()
				attemptTS = &t
			}
			qb.Queue(`INSERT INTO events (org_id, agent_id, agent_seq, event_id, correlation_id, host_id, os, event_phase, operation, outcome,
				current_path, actor_username, remote_ip, attempt_ts, payload)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)
				ON CONFLICT (org_id, event_id) DO NOTHING RETURNING id`,
				orgID, agentID, se.Seq, ev.EventID, ev.CorrelationID, ev.HostID, ev.OS, string(ev.EventPhase), string(ev.Operation),
				string(ev.Outcome), ev.CurrentPath, ev.Actor.Username, ev.Session.RemoteIP, attemptTS, raw)
			ops = append(ops, op{se: se})
		}
		br := tx.SendBatch(ctx, qb)
		var refs []EventRef
		for _, o := range ops {
			if o.quarantine {
				if _, err := br.Exec(); err != nil {
					_ = br.Close()
					return fmt.Errorf("quarantine event seq %d: %w", o.se.Seq, err)
				}
				continue
			}
			var pk int64
			err := br.QueryRow().Scan(&pk)
			if errors.Is(err, pgx.ErrNoRows) {
				res.Duplicates++
				continue
			}
			if err != nil {
				_ = br.Close()
				return fmt.Errorf("insert event seq %d: %w", o.se.Seq, err)
			}
			res.Inserted++
			refs = append(refs, EventRef{OrgID: orgID, AgentID: agentID, EventID: o.se.Event.EventID, EventPK: pk, AgentSeq: o.se.Seq})
		}
		if err := br.Close(); err != nil {
			return err
		}
		if len(refs) > 0 {
			ob := &pgx.Batch{}
			for _, r := range refs {
				payload, _ := json.Marshal(r)
				ob.Queue(`INSERT INTO outbox (org_id, kind, subject, msg_id, payload) VALUES ($1,'event.ingested',$2,$3,$4)`,
					orgID, EventSubject(orgID, agentID), "event:"+orgID+":"+r.EventID, payload)
			}
			if err := tx.SendBatch(ctx, ob).Close(); err != nil {
				return fmt.Errorf("write outbox: %w", err)
			}
		}
		_, err := tx.Exec(ctx, `UPDATE agents SET durable_seq=GREATEST(durable_seq, $2), last_seen_at=now() WHERE agent_id=$1`, agentID, b.LastSeq)
		return err
	})
	return res, err
}

// GetEvent loads one event by event_id within an organization.
func (s *Store) GetEvent(ctx context.Context, orgID, eventID string) (contracts.Event, string, error) {
	var ev contracts.Event
	var agentID string
	err := s.db.WithOrgTx(ctx, orgID, func(tx pgx.Tx) error {
		var raw []byte
		if err := tx.QueryRow(ctx, `SELECT agent_id, payload FROM events WHERE event_id=$1`, eventID).Scan(&agentID, &raw); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		return json.Unmarshal(raw, &ev)
	})
	return ev, agentID, err
}

// ListEvents returns recent events for an organization (optionally one agent).
func (s *Store) ListEvents(ctx context.Context, orgID, agentID string, limit int) ([]contracts.Event, error) {
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	out := []contracts.Event{}
	err := s.db.WithOrgTx(ctx, orgID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT payload FROM events WHERE ($1='' OR agent_id=$1) ORDER BY id DESC LIMIT $2`, agentID, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var raw []byte
			if err := rows.Scan(&raw); err != nil {
				return err
			}
			var ev contracts.Event
			if err := json.Unmarshal(raw, &ev); err != nil {
				return err
			}
			out = append(out, ev)
		}
		return rows.Err()
	})
	return out, err
}

// ---------------------------------------------------------------- policies

// CreatePolicyVersion stores a new immutable policy version and marks it DESIRED for every agent
// matching its assignment. It returns the affected agent IDs.
func (s *Store) CreatePolicyVersion(ctx context.Context, orgID, actor string, p contracts.MonitoringPolicy) (contracts.MonitoringPolicy, []string, error) {
	var targets []string
	err := s.db.WithOrgTx(ctx, orgID, func(tx pgx.Tx) error {
		targets = nil
		p.OrgID = orgID
		if p.PolicyID == "" {
			p.PolicyID = "pol-" + uuid.NewString()
		}
		var maxV int64
		if err := tx.QueryRow(ctx, `SELECT COALESCE(MAX(version),0) FROM policies WHERE policy_id=$1`, p.PolicyID).Scan(&maxV); err != nil {
			return err
		}
		now := time.Now().UTC()
		p.Version = maxV + 1
		if p.CreatedAt.IsZero() {
			p.CreatedAt = now
		}
		p.UpdatedAt = now
		p.CreatedBy = actor
		if err := p.Validate(); err != nil {
			return err
		}
		body, err := json.Marshal(p)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO policies (org_id, policy_id, version, name, body, created_by) VALUES ($1,$2,$3,$4,$5,$6)`,
			orgID, p.PolicyID, p.Version, p.Name, body, actor); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT agent_id, group_ids FROM agents WHERE NOT revoked`)
		if err != nil {
			return err
		}
		for rows.Next() {
			var id string
			var groups []string
			if err := rows.Scan(&id, &groups); err != nil {
				rows.Close()
				return err
			}
			if p.Assignment.Matches(id, groups) {
				targets = append(targets, id)
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for _, id := range targets {
			if _, err := tx.Exec(ctx, `INSERT INTO policy_states (org_id, agent_id, desired_policy_id, desired_version, desired_at, last_state, updated_at)
				VALUES ($1,$2,$3,$4,now(),'DESIRED',now())
				ON CONFLICT (org_id, agent_id) DO UPDATE SET desired_policy_id=excluded.desired_policy_id, desired_version=excluded.desired_version,
				desired_at=now(), last_state='DESIRED', last_error='', updated_at=now()`, orgID, id, p.PolicyID, p.Version); err != nil {
				return err
			}
		}
		return audit(ctx, tx, orgID, actor, "POLICY_VERSION_CREATED", p.Ref().String(), map[string]any{"targets": targets})
	})
	return p, targets, err
}

// GetPolicy loads one policy version.
func (s *Store) GetPolicy(ctx context.Context, orgID string, ref contracts.PolicyRef) (contracts.MonitoringPolicy, error) {
	var p contracts.MonitoringPolicy
	err := s.db.WithOrgTx(ctx, orgID, func(tx pgx.Tx) error {
		var raw []byte
		if err := tx.QueryRow(ctx, `SELECT body FROM policies WHERE policy_id=$1 AND version=$2`, ref.PolicyID, ref.Version).Scan(&raw); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		return json.Unmarshal(raw, &p)
	})
	return p, err
}

// PolicyState returns the desired/delivered/applied/LKG state for one agent.
func (s *Store) PolicyState(ctx context.Context, orgID, agentID string) (contracts.PolicyRevision, error) {
	st := contracts.PolicyRevision{OrgID: orgID, AgentID: agentID}
	err := s.db.WithOrgTx(ctx, orgID, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT desired_policy_id, desired_version, desired_at, delivered_policy_id, delivered_version, delivered_at,
			applied_policy_id, applied_version, applied_at, lkg_policy_id, lkg_version, last_state, last_error, updated_at
			FROM policy_states WHERE agent_id=$1`, agentID).Scan(
			&st.Desired.PolicyID, &st.Desired.Version, &st.DesiredAt, &st.Delivered.PolicyID, &st.Delivered.Version, &st.DeliveredAt,
			&st.Applied.PolicyID, &st.Applied.Version, &st.AppliedAt, &st.LastKnownGood.PolicyID, &st.LastKnownGood.Version,
			&st.LastState, &st.LastError, &st.UpdatedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	})
	return st, err
}

// ListPolicyStates returns per-agent policy states for an organization.
func (s *Store) ListPolicyStates(ctx context.Context, orgID string) ([]contracts.PolicyRevision, error) {
	out := []contracts.PolicyRevision{}
	err := s.db.WithOrgTx(ctx, orgID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT agent_id, desired_policy_id, desired_version, desired_at, delivered_policy_id, delivered_version, delivered_at,
			applied_policy_id, applied_version, applied_at, lkg_policy_id, lkg_version, last_state, last_error, updated_at
			FROM policy_states ORDER BY agent_id`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			st := contracts.PolicyRevision{OrgID: orgID}
			if err := rows.Scan(&st.AgentID, &st.Desired.PolicyID, &st.Desired.Version, &st.DesiredAt, &st.Delivered.PolicyID, &st.Delivered.Version, &st.DeliveredAt,
				&st.Applied.PolicyID, &st.Applied.Version, &st.AppliedAt, &st.LastKnownGood.PolicyID, &st.LastKnownGood.Version,
				&st.LastState, &st.LastError, &st.UpdatedAt); err != nil {
				return err
			}
			out = append(out, st)
		}
		return rows.Err()
	})
	return out, err
}

// MarkPolicyDelivered records transmission (which does NOT imply application).
func (s *Store) MarkPolicyDelivered(ctx context.Context, orgID, agentID string, ref contracts.PolicyRef, deliveryID string) error {
	return s.db.WithOrgTx(ctx, orgID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE policy_states SET delivered_policy_id=$2, delivered_version=$3, delivered_at=now(), delivery_id=$4,
			last_state='DELIVERED', updated_at=now() WHERE agent_id=$1`, agentID, ref.PolicyID, ref.Version, deliveryID)
		return err
	})
}

// RecordPolicyAck records the agent's real apply outcome.
func (s *Store) RecordPolicyAck(ctx context.Context, orgID, agentID string, ack *contracts.PolicyAck) error {
	return s.db.WithOrgTx(ctx, orgID, func(tx pgx.Tx) error {
		var err error
		switch ack.State {
		case contracts.PolicyApplied:
			_, err = tx.Exec(ctx, `UPDATE policy_states SET applied_policy_id=$2, applied_version=$3, applied_at=now(),
				lkg_policy_id=$2, lkg_version=$3, last_state='APPLIED', last_error='', updated_at=now() WHERE agent_id=$1`,
				agentID, ack.PolicyID, ack.Version)
		case contracts.PolicyFailed:
			_, err = tx.Exec(ctx, `UPDATE policy_states SET lkg_policy_id=$2, lkg_version=$3, last_state='FAILED', last_error=$4, updated_at=now() WHERE agent_id=$1`,
				agentID, ack.LastKnownGood.PolicyID, ack.LastKnownGood.Version, ack.Error)
		default:
			return fmt.Errorf("invalid policy ack state %q", ack.State)
		}
		if err != nil {
			return err
		}
		return audit(ctx, tx, orgID, "agent:"+agentID, "POLICY_"+string(ack.State), fmt.Sprintf("%s@v%d", ack.PolicyID, ack.Version), map[string]any{"error": ack.Error, "config_revision": ack.ConfigRevision})
	})
}

// ---------------------------------------------------------------- alert rules

// UpsertAlertRule stores an organization-level alert rule evaluated by the central engine.
func (s *Store) UpsertAlertRule(ctx context.Context, orgID, actor, ruleID string, r contracts.AlertRuleConfig) error {
	if !validRuleID.MatchString(ruleID) {
		return errors.New("rule id must be 1-64 characters of letters, digits, '-', '_' or '.'")
	}
	r.RuleID = ruleID
	if err := r.Validate(); err != nil {
		return err
	}
	raw, _ := json.Marshal(r)
	return s.db.WithOrgTx(ctx, orgID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO alert_rules (org_id, rule_id, rule, enabled, created_by) VALUES ($1,$2,$3,$4,$5)
			ON CONFLICT (org_id, rule_id) DO UPDATE SET rule=excluded.rule, enabled=excluded.enabled, updated_at=now()`,
			orgID, ruleID, raw, r.Enabled, actor); err != nil {
			return err
		}
		return audit(ctx, tx, orgID, actor, "ALERT_RULE_SAVED", ruleID, r)
	})
}

// ListAlertRules returns an organization's alert rules.
func (s *Store) ListAlertRules(ctx context.Context, orgID string) ([]contracts.AlertRuleConfig, error) {
	out := []contracts.AlertRuleConfig{}
	err := s.db.WithOrgTx(ctx, orgID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT rule FROM alert_rules ORDER BY rule_id`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var raw []byte
			if err := rows.Scan(&raw); err != nil {
				return err
			}
			var r contracts.AlertRuleConfig
			if err := json.Unmarshal(raw, &r); err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

// ---------------------------------------------------------------- alerts & UI events

// Alert workflow statuses (mirror the Security Center contract's AlertStatus values).

// CentralAlert is a persisted central alert (reuses contracts.Alert).
type CentralAlert struct {
	contracts.Alert
	OrgID       string    `json:"org_id"`
	AgentID     string    `json:"agent_id"`
	Status      string    `json:"status"`
	UpdatedAt   time.Time `json:"updated_at"`
	LastEventAt time.Time `json:"last_event_at"`
}

// UIEvent is one durable browser notification (SSE id = ID).
type UIEvent struct {
	ID      int64           `json:"id"`
	Kind    string          `json:"kind"`
	RefID   string          `json:"ref_id"`
	Payload json.RawMessage `json:"payload"`
}

// insertUIEvent appends a durable UI event. The per-organization advisory transaction lock makes
// ui_events ids commit in increasing order within an organization, so an SSE reader that has seen
// id N can never later miss a smaller id.
func insertUIEvent(ctx context.Context, tx pgx.Tx, orgID, kind, refID string, payload any) (int64, error) {
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('fswatch-ui:' || $1))`, orgID); err != nil {
		return 0, err
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return 0, err
	}
	var id int64
	err = tx.QueryRow(ctx, `INSERT INTO ui_events (org_id, kind, ref_id, payload) VALUES ($1,$2,$3,$4) RETURNING id`, orgID, kind, refID, raw).Scan(&id)
	return id, err
}

const alertColumns = `alert_id, rule_name, severity, status, agent_id, correlation_id, event_ids, grouped_count, summary, path,
	operation, outcome, actor, remote_ip, created_at, updated_at, last_event_at, org_id`

func scanAlert(row pgx.Row) (CentralAlert, error) {
	var a CentralAlert
	var sev, op, out string
	err := row.Scan(&a.AlertID, &a.RuleName, &sev, &a.Status, &a.AgentID, &a.CorrelationID, &a.EventIDs, &a.GroupedCount, &a.Summary, &a.Path,
		&op, &out, &a.Actor, &a.RemoteIP, &a.CreatedAt, &a.UpdatedAt, &a.LastEventAt, &a.OrgID)
	a.Severity, a.Operation, a.Outcome = contracts.Severity(sev), contracts.Operation(op), contracts.Outcome(out)
	return a, err
}

// ListAlerts returns recent alerts for the organization.
func (s *Store) ListAlerts(ctx context.Context, orgID, status string, limit int) ([]CentralAlert, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	out := []CentralAlert{}
	err := s.db.WithOrgTx(ctx, orgID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+alertColumns+` FROM alerts WHERE ($1='' OR status=$1) ORDER BY id DESC LIMIT $2`, status, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			a, err := scanAlert(rows)
			if err != nil {
				return err
			}
			out = append(out, a)
		}
		return rows.Err()
	})
	return out, err
}

// GetAlert returns one alert of the organization.
func (s *Store) GetAlert(ctx context.Context, orgID, alertID string) (CentralAlert, error) {
	var a CentralAlert
	err := s.db.WithOrgTx(ctx, orgID, func(tx pgx.Tx) error {
		var err error
		a, err = scanAlert(tx.QueryRow(ctx, `SELECT `+alertColumns+` FROM alerts WHERE alert_id=$1`, alertID))
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return err
	})
	return a, err
}

// TransitionAlert persists a status change, its history row and a durable UI event in one
// transaction; the broadcast happens only after commit.
func (s *Store) TransitionAlert(ctx context.Context, orgID, alertID, toStatus, actor, reason string) (CentralAlert, int64, error) {
	toStatus = strings.ToUpper(strings.TrimSpace(toStatus))
	if !contracts.AlertStatus(toStatus).IsValid() {
		return CentralAlert{}, 0, ErrInvalidStatus
	}
	var a CentralAlert
	var uiID int64
	err := s.db.WithOrgTx(ctx, orgID, func(tx pgx.Tx) error {
		var from string
		if err := tx.QueryRow(ctx, `SELECT status FROM alerts WHERE alert_id=$1 FOR UPDATE`, alertID).Scan(&from); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if !contracts.AlertStatus(from).CanTransitionTo(contracts.AlertStatus(toStatus)) {
			return fmt.Errorf("%w: %s -> %s", ErrInvalidTransition, from, toStatus)
		}
		var err error
		a, err = scanAlert(tx.QueryRow(ctx, `UPDATE alerts SET status=$2, updated_at=now() WHERE alert_id=$1 RETURNING `+alertColumns, alertID, toStatus))
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO alert_history (org_id, alert_id, from_status, to_status, changed_by, reason) VALUES ($1,$2,$3,$4,$5,$6)`,
			orgID, alertID, from, toStatus, actor, reason); err != nil {
			return err
		}
		if uiID, err = insertUIEvent(ctx, tx, orgID, "alert.updated", alertID, a); err != nil {
			return err
		}
		return audit(ctx, tx, orgID, actor, "ALERT_STATUS_CHANGED", alertID, map[string]string{"from": from, "to": toStatus, "reason": reason})
	})
	return a, uiID, err
}

// ListUIEventsAfter returns durable UI events with id > after, oldest first.
func (s *Store) ListUIEventsAfter(ctx context.Context, orgID string, after int64, limit int) ([]UIEvent, error) {
	if limit <= 0 || limit > 1000 {
		limit = 500
	}
	var out []UIEvent
	err := s.db.WithOrgTx(ctx, orgID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id, kind, ref_id, payload FROM ui_events WHERE id > $1 ORDER BY id LIMIT $2`, after, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var e UIEvent
			if err := rows.Scan(&e.ID, &e.Kind, &e.RefID, &e.Payload); err != nil {
				return err
			}
			out = append(out, e)
		}
		return rows.Err()
	})
	return out, err
}

// MaxUIEventID returns the highest committed ui_events id for the organization.
func (s *Store) MaxUIEventID(ctx context.Context, orgID string) (int64, error) {
	var id int64
	err := s.db.WithOrgTx(ctx, orgID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT COALESCE(MAX(id),0) FROM ui_events`).Scan(&id)
	})
	return id, err
}
