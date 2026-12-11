package configuration

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/fswatch-agent/contracts"
	"github.com/google/uuid"
	"golang.org/x/crypto/argon2"
)

const (
	argonMemoryKB = 64 * 1024
	argonTime     = 2
	argonThreads  = 4
	argonKeyLen   = 32
)

// WebSession represents a validated authenticated browser session.
type WebSession struct {
	TokenHash   string             `json:"-"`
	UserID      string             `json:"user_id"`
	Username    string             `json:"username"`
	Role        contracts.UserRole `json:"role"`
	CSRFToken   string             `json:"csrf_token"`
	MFAVerified bool               `json:"mfa_verified"`
	SourceIP    string             `json:"source_ip"`
	CreatedAt   time.Time          `json:"created_at"`
	ExpiresAt   time.Time          `json:"expires_at"`
}

// HashPasswordArgon2id hashes a plaintext password with a 16-byte CSPRNG salt using Argon2id.
func HashPasswordArgon2id(password string) (string, error) {
	if len(password) < 8 {
		return "", errors.New("password must be at least 8 characters")
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	hash := argon2.IDKey([]byte(password), salt, argonTime, argonMemoryKB, argonThreads, argonKeyLen)
	return fmt.Sprintf("$argon2id$v=19$m=%d,t=%d,p=%d$%s$%s",
		argonMemoryKB, argonTime, argonThreads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(hash),
	), nil
}

// VerifyPasswordArgon2id verifies password against a stored PHC Argon2id string in constant time.
func VerifyPasswordArgon2id(password, encoded string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false
	}
	var mem, t uint32
	var threads uint8
	for _, kv := range strings.Split(parts[3], ",") {
		switch {
		case strings.HasPrefix(kv, "m="):
			v, _ := strconv.ParseUint(strings.TrimPrefix(kv, "m="), 10, 32)
			mem = uint32(v)
		case strings.HasPrefix(kv, "t="):
			v, _ := strconv.ParseUint(strings.TrimPrefix(kv, "t="), 10, 32)
			t = uint32(v)
		case strings.HasPrefix(kv, "p="):
			v, _ := strconv.ParseUint(strings.TrimPrefix(kv, "p="), 10, 8)
			threads = uint8(v)
		}
	}
	salt, err1 := base64.RawStdEncoding.DecodeString(parts[4])
	wantHash, err2 := base64.RawStdEncoding.DecodeString(parts[5])
	if err1 != nil || err2 != nil || len(wantHash) == 0 || mem == 0 || t == 0 || threads == 0 {
		return false
	}
	gotHash := argon2.IDKey([]byte(password), salt, t, mem, threads, uint32(len(wantHash)))
	return subtle.ConstantTimeCompare(gotHash, wantHash) == 1
}

// GenerateTOTPSecret creates a base32-encoded 160-bit CSPRNG secret for RFC 6238 TOTP MFA.
func GenerateTOTPSecret() (string, error) {
	raw := make([]byte, 20)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw), nil
}

// VerifyTOTPCode validates a 6-digit RFC 6238 TOTP code at now (+/-1 step of 30s).
func VerifyTOTPCode(secretBase32, code string, now time.Time) bool {
	code = strings.TrimSpace(code)
	if len(code) != 6 || secretBase32 == "" {
		return false
	}
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(strings.TrimSpace(secretBase32)))
	if err != nil {
		return false
	}
	step := now.UTC().Unix() / 30
	for _, delta := range []int64{-1, 0, 1} {
		if hotpCode(key, uint64(step+delta)) == code {
			return true
		}
	}
	return false
}

func hotpCode(key []byte, counter uint64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)
	mac := hmac.New(sha1.New, key)
	_, _ = mac.Write(msg[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	bin := (int(sum[off]&0x7f) << 24) |
		(int(sum[off+1]&0xff) << 16) |
		(int(sum[off+2]&0xff) << 8) |
		int(sum[off+3]&0xff)
	return fmt.Sprintf("%06d", bin%1000000)
}

// BootstrapAdmin creates the initial Administrator account via local administrative command.
func (r *Repository) BootstrapAdmin(ctx context.Context, username, password string) (contracts.UserAccount, error) {
	username = strings.TrimSpace(username)
	if username == "" {
		return contracts.UserAccount{}, errors.New("admin username is required")
	}
	if len(password) < 12 {
		return contracts.UserAccount{}, errors.New("bootstrap administrator password must be at least 12 characters")
	}
	var adminCount int
	if err := r.db.QueryRowContext(ctx, `SELECT COUNT(1) FROM control_users WHERE role = 'administrator'`).Scan(&adminCount); err != nil {
		return contracts.UserAccount{}, err
	}
	if adminCount > 0 {
		return contracts.UserAccount{}, errors.New("administrator already bootstrapped; create additional accounts via web UI")
	}
	acc, err := r.CreateUser(ctx, username, password, contracts.RoleAdministrator)
	if err != nil {
		return acc, err
	}
	_ = r.InsertAuditRecord(ctx, contracts.AuditRecord{
		Username: username,
		Role:     contracts.RoleAdministrator,
		Action:   "ADMIN_BOOTSTRAP",
		Target:   username,
		Result:   "SUCCESS",
	})
	return acc, nil
}

// BootstrapAdminWithSetupToken creates the first administrator in the browser setup wizard using a
// one-time <stateDir>/setup.token verified in constant time, then immediately invalidates the token.
func (r *Repository) BootstrapAdminWithSetupToken(ctx context.Context, stateDir, setupToken, username, password string) (contracts.UserAccount, error) {
	if !VerifySetupToken(stateDir, setupToken) {
		return contracts.UserAccount{}, errors.New("invalid or missing one-time setup token")
	}
	acc, err := r.BootstrapAdmin(ctx, username, password)
	if err != nil {
		return acc, err
	}
	ConsumeSetupToken(stateDir)
	return acc, nil
}

// HasAnyAdmin reports whether at least one active administrator user exists in control_users.
func (r *Repository) HasAnyAdmin(ctx context.Context) (bool, error) {
	var n int
	err := r.db.QueryRowContext(ctx, `SELECT COUNT(1) FROM control_users WHERE role='administrator' AND disabled=0`).Scan(&n)
	return n > 0, err
}

// CreateUser creates an RBAC user account with Argon2id password hash in control_users.
func (r *Repository) CreateUser(ctx context.Context, username, password string, role contracts.UserRole) (contracts.UserAccount, error) {
	username = strings.TrimSpace(username)
	if username == "" {
		return contracts.UserAccount{}, errors.New("username must not be empty")
	}
	if !role.IsValid() {
		return contracts.UserAccount{}, fmt.Errorf("invalid role %q", role)
	}
	hash, err := HashPasswordArgon2id(password)
	if err != nil {
		return contracts.UserAccount{}, err
	}
	now := time.Now().UTC()
	u := contracts.UserAccount{
		UserID:       uuid.NewString(),
		Username:     username,
		Role:         role,
		PasswordHash: hash,
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	_, err = r.db.ExecContext(ctx, `
		INSERT INTO control_users (user_id, username, role, password_hash, mfa_enabled, mfa_secret, disabled, failed_attempts, created_at, updated_at)
		VALUES (?,?,?,?,0,'',0,0,?,?)`,
		u.UserID, u.Username, string(u.Role), u.PasswordHash,
		now.Format(time.RFC3339Nano), now.Format(time.RFC3339Nano),
	)
	if err != nil {
		return contracts.UserAccount{}, err
	}
	return u, nil
}

// ListUsers returns all RBAC user accounts without exposing password hashes or MFA secrets.
func (r *Repository) ListUsers(ctx context.Context) ([]contracts.UserAccount, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT user_id, username, role, mfa_enabled, disabled, failed_attempts, locked_until, last_login_at, created_at, updated_at
		FROM control_users ORDER BY username ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []contracts.UserAccount
	for rows.Next() {
		var u contracts.UserAccount
		var mfa, dis int
		var lockStr, lastStr sql.NullString
		var cr, up string
		if err := rows.Scan(&u.UserID, &u.Username, &u.Role, &mfa, &dis, &u.FailedAttempts, &lockStr, &lastStr, &cr, &up); err != nil {
			return nil, err
		}
		u.MFAEnabled = mfa != 0
		u.Disabled = dis != 0
		if lockStr.Valid && lockStr.String != "" {
			t, _ := time.Parse(time.RFC3339Nano, lockStr.String)
			u.LockedUntil = &t
		}
		if lastStr.Valid && lastStr.String != "" {
			t, _ := time.Parse(time.RFC3339Nano, lastStr.String)
			u.LastLoginAt = &t
		}
		u.CreatedAt, _ = time.Parse(time.RFC3339Nano, cr)
		u.UpdatedAt, _ = time.Parse(time.RFC3339Nano, up)
		out = append(out, u)
	}
	return out, rows.Err()
}

// UpdateUserRoleOrDisabled updates RBAC role or disabled state in control_users.
func (r *Repository) UpdateUserRoleOrDisabled(ctx context.Context, userID string, role contracts.UserRole, disabled bool) error {
	if !role.IsValid() {
		return fmt.Errorf("invalid role %q", role)
	}
	_, err := r.db.ExecContext(ctx, `UPDATE control_users SET role=?, disabled=?, updated_at=? WHERE user_id=?`,
		string(role), boolInt(disabled), time.Now().UTC().Format(time.RFC3339Nano), userID)
	return err
}

// SetUserMFA enables or disables optional TOTP MFA for a user account.
func (r *Repository) SetUserMFA(ctx context.Context, userID string, enabled bool, secret string) error {
	if enabled && strings.TrimSpace(secret) == "" {
		return errors.New("MFA secret required when enabling MFA")
	}
	_, err := r.db.ExecContext(ctx, `UPDATE control_users SET mfa_enabled=?, mfa_secret=?, updated_at=? WHERE user_id=?`,
		boolInt(enabled), secret, time.Now().UTC().Format(time.RFC3339Nano), userID)
	return err
}

// Authenticate verifies username + password (requiring no MFA unless enabled).
func (r *Repository) Authenticate(ctx context.Context, username, password, sourceIP string) (rawToken string, sess WebSession, err error) {
	return r.AuthenticateWithMFA(ctx, username, password, "", sourceIP)
}

// AuthenticateWithMFA verifies Argon2id password, optional TOTP code when MFA is enabled,
// lockouts, and issues CSPRNG session/CSRF tokens in control_sessions.
func (r *Repository) AuthenticateWithMFA(ctx context.Context, username, password, totpCode, sourceIP string) (rawToken string, sess WebSession, err error) {
	settings, _ := r.GetSystemSettings(ctx)
	maxFail := settings.MaxFailedLogins
	if maxFail <= 0 {
		maxFail = 5
	}
	lockMins := settings.LockoutMinutes
	if lockMins <= 0 {
		lockMins = 15
	}
	ttlMins := settings.SessionTTLMinutes
	if ttlMins <= 0 {
		ttlMins = 60
	}

	var u contracts.UserAccount
	var mfa, dis int
	var lockStr sql.NullString
	err = r.db.QueryRowContext(ctx, `
		SELECT user_id, username, role, password_hash, mfa_enabled, mfa_secret, disabled, failed_attempts, locked_until
		FROM control_users WHERE username=?`, strings.TrimSpace(username)).
		Scan(&u.UserID, &u.Username, &u.Role, &u.PasswordHash, &mfa, &u.MFASecret, &dis, &u.FailedAttempts, &lockStr)
	if err != nil {
		_ = r.InsertAuditRecord(ctx, contracts.AuditRecord{
			Username: username, Action: "LOGIN", Target: "session", SourceIP: sourceIP, Result: "FAILED_UNKNOWN_USER",
		})
		return "", WebSession{}, errors.New("invalid credentials")
	}
	u.MFAEnabled = mfa != 0
	u.Disabled = dis != 0
	now := time.Now().UTC()

	if u.Disabled {
		_ = r.InsertAuditRecord(ctx, contracts.AuditRecord{
			Username: u.Username, Role: u.Role, Action: "LOGIN", Target: "session", SourceIP: sourceIP, Result: "DENIED_DISABLED",
		})
		return "", WebSession{}, errors.New("account disabled")
	}
	if lockStr.Valid && lockStr.String != "" {
		lockedUntil, _ := time.Parse(time.RFC3339Nano, lockStr.String)
		if lockedUntil.After(now) {
			_ = r.InsertAuditRecord(ctx, contracts.AuditRecord{
				Username: u.Username, Role: u.Role, Action: "LOGIN", Target: "session", SourceIP: sourceIP, Result: "LOCKED_OUT",
			})
			return "", WebSession{}, errors.New("account temporarily locked due to failed logins")
		}
	}

	if !VerifyPasswordArgon2id(password, u.PasswordHash) {
		fails := u.FailedAttempts + 1
		var newLock sql.NullString
		result := "FAILED_BAD_PASSWORD"
		if fails >= maxFail {
			until := now.Add(time.Duration(lockMins) * time.Minute)
			newLock = sql.NullString{String: until.Format(time.RFC3339Nano), Valid: true}
			result = "LOCKED_AFTER_FAILURES"
		}
		_, _ = r.db.ExecContext(ctx, `UPDATE control_users SET failed_attempts=?, locked_until=?, updated_at=? WHERE user_id=?`,
			fails, newLock, now.Format(time.RFC3339Nano), u.UserID)
		_ = r.InsertAuditRecord(ctx, contracts.AuditRecord{
			Username: u.Username, Role: u.Role, Action: "LOGIN", Target: "session", SourceIP: sourceIP, Result: result,
		})
		return "", WebSession{}, errors.New("invalid credentials")
	}

	mfaVerified := !u.MFAEnabled
	if u.MFAEnabled {
		if !VerifyTOTPCode(u.MFASecret, totpCode, now) {
			_ = r.InsertAuditRecord(ctx, contracts.AuditRecord{
				Username: u.Username, Role: u.Role, Action: "LOGIN", Target: "session", SourceIP: sourceIP, Result: "FAILED_MFA_CODE",
			})
			return "", WebSession{}, errors.New("valid MFA verification code required")
		}
		mfaVerified = true
	}

	_, _ = r.db.ExecContext(ctx, `UPDATE control_users SET failed_attempts=0, locked_until=NULL, last_login_at=?, updated_at=? WHERE user_id=?`,
		now.Format(time.RFC3339Nano), now.Format(time.RFC3339Nano), u.UserID)

	rawToken = randomHexToken(32)
	csrf := randomHexToken(24)
	tokHash := hashToken(rawToken)
	exp := now.Add(time.Duration(ttlMins) * time.Minute)

	_, err = r.db.ExecContext(ctx, `
		INSERT INTO control_sessions (token_hash, user_id, username, role, csrf_token, mfa_verified, source_ip, created_at, expires_at)
		VALUES (?,?,?,?,?,?,?,?,?)`,
		tokHash, u.UserID, u.Username, string(u.Role), csrf, boolInt(mfaVerified), sourceIP,
		now.Format(time.RFC3339Nano), exp.Format(time.RFC3339Nano),
	)
	if err != nil {
		return "", WebSession{}, err
	}

	_ = r.InsertAuditRecord(ctx, contracts.AuditRecord{
		Username: u.Username, Role: u.Role, Action: "LOGIN", Target: "session", SourceIP: sourceIP, Result: "SUCCESS",
	})

	return rawToken, WebSession{
		TokenHash:   tokHash,
		UserID:      u.UserID,
		Username:    u.Username,
		Role:        u.Role,
		CSRFToken:   csrf,
		MFAVerified: mfaVerified,
		SourceIP:    sourceIP,
		CreatedAt:   now,
		ExpiresAt:   exp,
	}, nil
}

// ValidateSession validates a session token against SQLite control_sessions and active control_users.
func (r *Repository) ValidateSession(ctx context.Context, rawToken string) (WebSession, error) {
	if strings.TrimSpace(rawToken) == "" {
		return WebSession{}, errors.New("missing session token")
	}
	tokHash := hashToken(rawToken)
	var s WebSession
	var mfaInt int
	var cr, exp string
	err := r.db.QueryRowContext(ctx, `
		SELECT s.token_hash, s.user_id, s.username, s.role, s.csrf_token, s.mfa_verified, s.source_ip, s.created_at, s.expires_at
		FROM control_sessions s
		JOIN control_users u ON s.user_id = u.user_id
		WHERE s.token_hash = ? AND u.disabled = 0`, tokHash).
		Scan(&s.TokenHash, &s.UserID, &s.Username, &s.Role, &s.CSRFToken, &mfaInt, &s.SourceIP, &cr, &exp)
	if err != nil {
		return WebSession{}, errors.New("invalid session")
	}
	s.MFAVerified = mfaInt != 0
	s.CreatedAt, _ = time.Parse(time.RFC3339Nano, cr)
	s.ExpiresAt, _ = time.Parse(time.RFC3339Nano, exp)
	if !s.ExpiresAt.After(time.Now().UTC()) {
		_, _ = r.db.ExecContext(ctx, `DELETE FROM control_sessions WHERE token_hash = ?`, tokHash)
		return WebSession{}, errors.New("session expired")
	}
	return s, nil
}

// RevokeSession removes a session on logout.
func (r *Repository) RevokeSession(ctx context.Context, rawToken string) error {
	if rawToken == "" {
		return nil
	}
	_, err := r.db.ExecContext(ctx, `DELETE FROM control_sessions WHERE token_hash = ?`, hashToken(rawToken))
	return err
}

func randomHexToken(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func hashToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}
