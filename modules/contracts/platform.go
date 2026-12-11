package contracts

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// This file defines the authoritative agent <-> server platform contracts (fleet identity,
// signed monitoring policies, sync envelopes). It deliberately reuses Event, MonitoringProfile,
// OperationPolicy, AlertRuleConfig, PlatformCapabilities, HealthStatus and ConfigurationStatus
// instead of redefining them. Changes must stay backward compatible: add optional fields only
// and bump ProtocolVersion for any breaking change (see docs/adr).

// ProtocolVersion is the agent <-> server wire protocol version carried in every MessageEnvelope.
const ProtocolVersion = 1

// MinSupportedProtocolVersion is the oldest protocol version a server/agent accepts.
const MinSupportedProtocolVersion = 1

// HealthFailed marks a critical component that is unavailable. Platform health uses the
// HEALTHY / DEGRADED / FAILED triad and must never report HEALTHY while a critical part is down.
const HealthFailed HealthState = "FAILED"

// WorstHealth returns the most severe of the given platform health states.
func WorstHealth(states ...HealthState) HealthState {
	rank := func(s HealthState) int {
		switch s {
		case HealthHealthy:
			return 0
		case HealthFailed, HealthStopped, HealthDisconnected:
			return 2
		case "":
			return 2 // unknown is never healthy
		default:
			return 1 // DEGRADED, GAP_DETECTED and any other partial state
		}
	}
	worst := HealthHealthy
	for _, s := range states {
		if rank(s) > rank(worst) {
			worst = s
		}
	}
	switch rank(worst) {
	case 0:
		return HealthHealthy
	case 1:
		return HealthDegraded
	default:
		return HealthFailed
	}
}

// Organization is an isolated tenant. Every tenant-owned record carries OrgID.
type Organization struct {
	OrgID     string    `json:"org_id"`
	Name      string    `json:"name"`
	Disabled  bool      `json:"disabled"`
	CreatedAt time.Time `json:"created_at"`
}

// Agent is a registered monitoring agent identity. AgentID is bound to exactly one OrgID and to
// the client certificate(s) issued at enrollment; credentials are never shared between agents.
type Agent struct {
	AgentID       string     `json:"agent_id"`
	OrgID         string     `json:"org_id"`
	Hostname      string     `json:"hostname"`
	OS            string     `json:"os"`
	Arch          string     `json:"arch,omitempty"`
	AgentVersion  string     `json:"agent_version,omitempty"`
	GroupIDs      []string   `json:"group_ids,omitempty"`
	CertSerial    string     `json:"cert_serial,omitempty"`
	CertNotAfter  *time.Time `json:"cert_not_after,omitempty"`
	EnrolledAt    time.Time  `json:"enrolled_at"`
	Revoked       bool       `json:"revoked"`
	RevokedAt     *time.Time `json:"revoked_at,omitempty"`
	RevokedReason string     `json:"revoked_reason,omitempty"`
	LastSeenAt    *time.Time `json:"last_seen_at,omitempty"`
	LastBootID    string     `json:"last_boot_id,omitempty"`
}

// PolicyRef identifies one immutable policy version.
type PolicyRef struct {
	PolicyID string `json:"policy_id"`
	Version  int64  `json:"version"`
}

// IsZero reports whether the reference is empty.
func (r PolicyRef) IsZero() bool { return r.PolicyID == "" && r.Version == 0 }

func (r PolicyRef) String() string {
	if r.IsZero() {
		return "none"
	}
	return fmt.Sprintf("%s@v%d", r.PolicyID, r.Version)
}

// StorageHealth reports local SQLite / disk state on the agent (offline reliability, quota).
type StorageHealth struct {
	State           HealthState `json:"state"`
	DBPath          string      `json:"db_path,omitempty"`
	DBBytes         int64       `json:"db_bytes"`
	FreeBytes       uint64      `json:"free_bytes"`
	TotalBytes      uint64      `json:"total_bytes"`
	MinFreeBytes    uint64      `json:"min_free_bytes"`
	MaxDBBytes      int64       `json:"max_db_bytes,omitempty"`
	Message         string      `json:"message,omitempty"`
	EventLossNotice string      `json:"event_loss_notice,omitempty"`
}

// AgentStatus is the heartbeat an agent reports. The server stores the latest one per agent.
type AgentStatus struct {
	AgentID       string               `json:"agent_id"`
	OrgID         string               `json:"org_id"`
	BootID        string               `json:"boot_id"`
	Hostname      string               `json:"hostname"`
	OS            string               `json:"os"`
	AgentVersion  string               `json:"agent_version,omitempty"`
	State         HealthState          `json:"state"` // HEALTHY | DEGRADED | FAILED (worst of parts)
	Collector     *HealthStatus        `json:"collector,omitempty"`
	Configuration *ConfigurationStatus `json:"configuration,omitempty"`
	AppliedPolicy PolicyRef            `json:"applied_policy"`
	LastKnownGood PolicyRef            `json:"last_known_good_policy"`
	LocalSeq      int64                `json:"local_seq"`
	LastAckedSeq  int64                `json:"last_acked_seq"`
	PendingEvents int64                `json:"pending_events"`
	LastSyncAt    *time.Time           `json:"last_sync_at,omitempty"`
	Storage       StorageHealth        `json:"storage"`
	// ProcessMemoryBytes is Go runtime memory obtained from the OS (runtime.MemStats.Sys).
	ProcessMemoryBytes uint64                `json:"process_memory_bytes,omitempty"`
	GoRoutines         int                   `json:"goroutines,omitempty"`
	ReportedAt         time.Time             `json:"reported_at"`
	Capabilities       *PlatformCapabilities `json:"capabilities,omitempty"`
}

// PolicyAssignment selects which agents receive a policy (explicit agents and/or groups).
type PolicyAssignment struct {
	AgentIDs []string `json:"agent_ids,omitempty"`
	GroupIDs []string `json:"group_ids,omitempty"`
}

// Matches reports whether the assignment targets the agent.
func (a PolicyAssignment) Matches(agentID string, groupIDs []string) bool {
	for _, id := range a.AgentIDs {
		if id == agentID {
			return true
		}
	}
	for _, g := range a.GroupIDs {
		for _, mine := range groupIDs {
			if g == mine {
				return true
			}
		}
	}
	return false
}

// CapabilityRequirement declares that a policy depends on a platform capability being available.
type CapabilityRequirement struct {
	Operation Operation `json:"operation"`
	// Required=true makes the agent reject (FAILED) the policy if the capability is unavailable;
	// Required=false only reports a monitoring gap.
	Required bool `json:"required"`
}

// MonitoringPolicy is the central, versioned, organization-scoped monitoring policy. Protected
// roots, selected operations, access-attempt settings and per-root alert settings are carried by
// the reused MonitoringProfile/OperationPolicy/AlertPolicy contracts.
type MonitoringPolicy struct {
	PolicyID               string                  `json:"policy_id"`
	Version                int64                   `json:"version"`
	OrgID                  string                  `json:"org_id"`
	Name                   string                  `json:"name"`
	Description            string                  `json:"description,omitempty"`
	Assignment             PolicyAssignment        `json:"assignment"`
	Profiles               []MonitoringProfile     `json:"profiles"`
	AlertRules             []AlertRuleConfig       `json:"alert_rules,omitempty"`
	CapabilityRequirements []CapabilityRequirement `json:"capability_requirements,omitempty"`
	CreatedBy              string                  `json:"created_by,omitempty"`
	CreatedAt              time.Time               `json:"created_at"`
	UpdatedAt              time.Time               `json:"updated_at"`
}

// Ref returns the policy reference.
func (p MonitoringPolicy) Ref() PolicyRef { return PolicyRef{PolicyID: p.PolicyID, Version: p.Version} }

// Validate checks policy invariants that do not require OS access.
func (p MonitoringPolicy) Validate() error {
	if strings.TrimSpace(p.PolicyID) == "" {
		return errors.New("policy_id is required")
	}
	if p.Version <= 0 {
		return errors.New("policy version must be positive")
	}
	if strings.TrimSpace(p.OrgID) == "" {
		return errors.New("org_id is required")
	}
	seen := map[string]bool{}
	for i, prof := range p.Profiles {
		if strings.TrimSpace(prof.ID) == "" {
			return fmt.Errorf("profiles[%d]: id is required", i)
		}
		if seen[prof.ID] {
			return fmt.Errorf("profiles[%d]: duplicate profile id %q", i, prof.ID)
		}
		seen[prof.ID] = true
		if strings.TrimSpace(prof.Path) == "" {
			return fmt.Errorf("profiles[%d]: path is required", i)
		}
	}
	for i, r := range p.AlertRules {
		if err := r.Validate(); err != nil {
			return fmt.Errorf("alert_rules[%d]: %w", i, err)
		}
	}
	for i, r := range p.CapabilityRequirements {
		if !r.Operation.IsValid() {
			return fmt.Errorf("capability_requirements[%d]: invalid operation %q", i, r.Operation)
		}
	}
	return nil
}

// PolicyDelivery binds one policy version to one agent identity and organization. It is the
// exact object that is signed, so a policy signed for agent A cannot be replayed to agent B.
type PolicyDelivery struct {
	Policy        MonitoringPolicy `json:"policy"`
	TargetAgentID string           `json:"target_agent_id"`
	TargetOrgID   string           `json:"target_org_id"`
	IssuedAt      time.Time        `json:"issued_at"`
	DeliveryID    string           `json:"delivery_id"`
}

// SignedPolicy carries the signed canonical payload bytes. The agent verifies the signature over
// Payload exactly as received and only then decodes it, so no re-serialization canonicalization
// is ever needed (see docs/adr/0002).
type SignedPolicy struct {
	KeyID     string          `json:"key_id"`
	Algorithm string          `json:"alg"` // "Ed25519"
	Payload   json.RawMessage `json:"payload"`
	Signature []byte          `json:"signature"`
}

const policySignatureDomain = "fswatch-policy-delivery-v1\x00"

// PolicyKeyID derives a stable identifier for an Ed25519 public key.
func PolicyKeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:8])
}

// SignPolicyDelivery canonically encodes and signs a delivery with Ed25519.
func SignPolicyDelivery(d PolicyDelivery, priv ed25519.PrivateKey) (SignedPolicy, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return SignedPolicy{}, errors.New("invalid ed25519 private key")
	}
	if err := d.Policy.Validate(); err != nil {
		return SignedPolicy{}, fmt.Errorf("refusing to sign invalid policy: %w", err)
	}
	if d.TargetAgentID == "" || d.TargetOrgID == "" {
		return SignedPolicy{}, errors.New("policy delivery requires target agent and organization")
	}
	if d.TargetOrgID != d.Policy.OrgID {
		return SignedPolicy{}, errors.New("policy organization does not match delivery target organization")
	}
	payload, err := json.Marshal(d)
	if err != nil {
		return SignedPolicy{}, err
	}
	pub := priv.Public().(ed25519.PublicKey)
	sig := ed25519.Sign(priv, append([]byte(policySignatureDomain), payload...))
	return SignedPolicy{KeyID: PolicyKeyID(pub), Algorithm: "Ed25519", Payload: payload, Signature: sig}, nil
}

// Policy verification errors.
var (
	ErrPolicySignature   = errors.New("policy signature verification failed")
	ErrPolicyWrongTarget = errors.New("policy is not addressed to this agent/organization")
)

// VerifyPolicyDelivery verifies the signature with the pinned public key, decodes the payload, and
// enforces that the delivery targets this agent and organization.
func VerifyPolicyDelivery(sp SignedPolicy, pub ed25519.PublicKey, agentID, orgID string) (PolicyDelivery, error) {
	var d PolicyDelivery
	if len(pub) != ed25519.PublicKeySize {
		return d, fmt.Errorf("%w: no valid pinned policy key", ErrPolicySignature)
	}
	if sp.Algorithm != "Ed25519" {
		return d, fmt.Errorf("%w: unsupported algorithm %q", ErrPolicySignature, sp.Algorithm)
	}
	if sp.KeyID != PolicyKeyID(pub) {
		return d, fmt.Errorf("%w: unknown key id %q", ErrPolicySignature, sp.KeyID)
	}
	if !ed25519.Verify(pub, append([]byte(policySignatureDomain), sp.Payload...), sp.Signature) {
		return d, ErrPolicySignature
	}
	// Unknown fields are tolerated for backward compatibility; semantic changes bump ProtocolVersion.
	if err := json.Unmarshal(sp.Payload, &d); err != nil {
		return d, fmt.Errorf("decode signed policy payload: %w", err)
	}
	if d.TargetAgentID != agentID || d.TargetOrgID != orgID || d.Policy.OrgID != orgID {
		return d, ErrPolicyWrongTarget
	}
	if err := d.Policy.Validate(); err != nil {
		return d, fmt.Errorf("signed policy is invalid: %w", err)
	}
	return d, nil
}

// PolicyState is the lifecycle state of a policy version for one agent.
type PolicyState string

const (
	PolicyDesired       PolicyState = "DESIRED"
	PolicyDelivered     PolicyState = "DELIVERED" // transmitted, NOT yet applied
	PolicyApplied       PolicyState = "APPLIED"
	PolicyFailed        PolicyState = "FAILED"
	PolicyLastKnownGood PolicyState = "LAST_KNOWN_GOOD"
)

// PolicyRevision tracks desired / applied / last-known-good policy state for one agent.
type PolicyRevision struct {
	OrgID         string      `json:"org_id"`
	AgentID       string      `json:"agent_id"`
	Desired       PolicyRef   `json:"desired"`
	DesiredAt     *time.Time  `json:"desired_at,omitempty"`
	Delivered     PolicyRef   `json:"delivered"`
	DeliveredAt   *time.Time  `json:"delivered_at,omitempty"`
	Applied       PolicyRef   `json:"applied"`
	AppliedAt     *time.Time  `json:"applied_at,omitempty"`
	LastKnownGood PolicyRef   `json:"last_known_good"`
	LastState     PolicyState `json:"last_state"`
	LastError     string      `json:"last_error,omitempty"`
	UpdatedAt     time.Time   `json:"updated_at"`
}

// InSync reports whether the agent has applied the desired policy.
func (r PolicyRevision) InSync() bool { return !r.Desired.IsZero() && r.Desired == r.Applied }

// MessageType enumerates explicitly defined protocol operations. There is intentionally no
// "execute command" message: the server can only send policies and acknowledgements.
type MessageType string

const (
	MsgHello      MessageType = "HELLO"
	MsgHelloAck   MessageType = "HELLO_ACK"
	MsgEventBatch MessageType = "EVENT_BATCH"
	MsgEventAck   MessageType = "EVENT_ACK"
	MsgHeartbeat  MessageType = "HEARTBEAT"
	MsgPolicy     MessageType = "POLICY_DELIVERY"
	MsgPolicyAck  MessageType = "POLICY_ACK"
	MsgError      MessageType = "ERROR"
)

// AgentHello opens a sync session.
type AgentHello struct {
	AgentID       string                `json:"agent_id"`
	OrgID         string                `json:"org_id"`
	BootID        string                `json:"boot_id"`
	Hostname      string                `json:"hostname"`
	OS            string                `json:"os"`
	Arch          string                `json:"arch,omitempty"`
	AgentVersion  string                `json:"agent_version,omitempty"`
	LastAckedSeq  int64                 `json:"last_acked_seq"`
	AppliedPolicy PolicyRef             `json:"applied_policy"`
	LastKnownGood PolicyRef             `json:"last_known_good_policy"`
	Capabilities  *PlatformCapabilities `json:"capabilities,omitempty"`
}

// HelloAck confirms the session and tells the agent the server's durable view.
type HelloAck struct {
	ServerTime        time.Time `json:"server_time"`
	DurableThroughSeq int64     `json:"durable_through_seq"`
	HeartbeatSeconds  int       `json:"heartbeat_seconds"`
	MaxBatchEvents    int       `json:"max_batch_events"`
}

// SequencedEvent pairs an Event with its local agent sequence (agent SQLite events.id).
type SequencedEvent struct {
	Seq   int64 `json:"seq"`
	Event Event `json:"event"`
}

// EventBatch carries contiguous locally persisted events in ascending sequence order.
type EventBatch struct {
	BatchID  string           `json:"batch_id"`
	FirstSeq int64            `json:"first_seq"`
	LastSeq  int64            `json:"last_seq"`
	Events   []SequencedEvent `json:"events"`
}

// RejectedEvent reports an event the server quarantined (persisted, but not ingested) instead
// of silently dropping it.
type RejectedEvent struct {
	Seq     int64  `json:"seq"`
	EventID string `json:"event_id"`
	Reason  string `json:"reason"`
}

// EventAck is sent only after the server transaction containing the batch has committed.
type EventAck struct {
	BatchID         string          `json:"batch_id"`
	AckedThroughSeq int64           `json:"acked_through_seq"`
	Inserted        int             `json:"inserted"`
	Duplicates      int             `json:"duplicates"`
	Quarantined     []RejectedEvent `json:"quarantined,omitempty"`
}

// PolicyAck reports the agent's real outcome after validating and applying a policy.
type PolicyAck struct {
	PolicyID       string      `json:"policy_id"`
	Version        int64       `json:"version"`
	DeliveryID     string      `json:"delivery_id,omitempty"`
	State          PolicyState `json:"state"` // APPLIED or FAILED
	Error          string      `json:"error,omitempty"`
	ConfigRevision int64       `json:"config_revision,omitempty"`
	LastKnownGood  PolicyRef   `json:"last_known_good"`
	AppliedAt      time.Time   `json:"applied_at"`
}

// ProtocolError is a terminal or advisory error notification.
type ProtocolError struct {
	Code      string `json:"code"`
	Message   string `json:"message"`
	Retryable bool   `json:"retryable"`
}

// MessageEnvelope is the single versioned frame exchanged on the agent stream.
type MessageEnvelope struct {
	ProtocolVersion int            `json:"protocol_version"`
	MessageID       string         `json:"message_id"`
	Type            MessageType    `json:"type"`
	SentAt          time.Time      `json:"sent_at"`
	Hello           *AgentHello    `json:"hello,omitempty"`
	HelloAck        *HelloAck      `json:"hello_ack,omitempty"`
	EventBatch      *EventBatch    `json:"event_batch,omitempty"`
	EventAck        *EventAck      `json:"event_ack,omitempty"`
	Heartbeat       *AgentStatus   `json:"heartbeat,omitempty"`
	Policy          *SignedPolicy  `json:"policy,omitempty"`
	PolicyAck       *PolicyAck     `json:"policy_ack,omitempty"`
	Error           *ProtocolError `json:"error,omitempty"`
}

// ValidateEnvelope checks the protocol version and that exactly the payload matching Type is set.
func ValidateEnvelope(m MessageEnvelope) error {
	if m.ProtocolVersion < MinSupportedProtocolVersion || m.ProtocolVersion > ProtocolVersion {
		return fmt.Errorf("unsupported protocol_version %d (supported %d..%d)", m.ProtocolVersion, MinSupportedProtocolVersion, ProtocolVersion)
	}
	set := 0
	var ok bool
	count := func(present bool, want MessageType) {
		if present {
			set++
			if m.Type == want {
				ok = true
			}
		}
	}
	count(m.Hello != nil, MsgHello)
	count(m.HelloAck != nil, MsgHelloAck)
	count(m.EventBatch != nil, MsgEventBatch)
	count(m.EventAck != nil, MsgEventAck)
	count(m.Heartbeat != nil, MsgHeartbeat)
	count(m.Policy != nil, MsgPolicy)
	count(m.PolicyAck != nil, MsgPolicyAck)
	count(m.Error != nil, MsgError)
	if set != 1 || !ok {
		return fmt.Errorf("envelope type %q must carry exactly its matching payload", m.Type)
	}
	if m.EventBatch != nil {
		b := m.EventBatch
		if len(b.Events) == 0 {
			return errors.New("event batch is empty")
		}
		prev := int64(0)
		for i, se := range b.Events {
			if se.Seq <= prev {
				return fmt.Errorf("event batch sequence not strictly ascending at index %d", i)
			}
			prev = se.Seq
		}
		if b.FirstSeq != b.Events[0].Seq || b.LastSeq != prev {
			return errors.New("event batch first_seq/last_seq do not match contents")
		}
	}
	return nil
}

// CertificateURI encodes the agent identity bound into its client certificate URI SAN.
func CertificateURI(orgID, agentID string) string {
	return "fswatch://org/" + orgID + "/agent/" + agentID
}

// ParseCertificateURI extracts org and agent IDs from a certificate URI SAN.
func ParseCertificateURI(uri string) (orgID, agentID string, err error) {
	const prefix = "fswatch://org/"
	if !strings.HasPrefix(uri, prefix) {
		return "", "", fmt.Errorf("not an fswatch agent identity URI: %q", uri)
	}
	rest := strings.TrimPrefix(uri, prefix)
	parts := strings.Split(rest, "/")
	if len(parts) != 3 || parts[1] != "agent" || parts[0] == "" || parts[2] == "" {
		return "", "", fmt.Errorf("malformed fswatch agent identity URI: %q", uri)
	}
	return parts[0], parts[2], nil
}

// EnrollRequest is sent once with a one-time enrollment token and a PKCS#10 CSR (PEM).
type EnrollRequest struct {
	EnrollmentToken string `json:"enrollment_token"`
	AgentID         string `json:"agent_id"`
	Hostname        string `json:"hostname"`
	OS              string `json:"os"`
	Arch            string `json:"arch,omitempty"`
	AgentVersion    string `json:"agent_version,omitempty"`
	CSRPEM          string `json:"csr_pem"`
}

// EnrollResponse returns the agent certificate, the CA chain, and the pinned policy signing key.
type EnrollResponse struct {
	AgentID             string    `json:"agent_id"`
	OrgID               string    `json:"org_id"`
	CertificatePEM      string    `json:"certificate_pem"`
	CAPEM               string    `json:"ca_pem"`
	PolicyPublicKey     []byte    `json:"policy_public_key"`
	PolicyKeyID         string    `json:"policy_key_id"`
	CertificateNotAfter time.Time `json:"certificate_not_after"`
}

// RenewRequest rotates the agent certificate over an existing authenticated mTLS connection.
type RenewRequest struct {
	CSRPEM string `json:"csr_pem"`
}
