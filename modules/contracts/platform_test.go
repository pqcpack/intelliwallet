package contracts

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"testing"
	"time"
)

func testPolicy() MonitoringPolicy {
	now := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	return MonitoringPolicy{
		PolicyID: "pol-1", Version: 3, OrgID: "org-a", Name: "baseline",
		Assignment: PolicyAssignment{AgentIDs: []string{"agent-1"}},
		Profiles: []MonitoringProfile{{
			ID: "prof-etc", Name: "etc", Path: "/etc", Enabled: true, Recursive: true,
			OperationPolicies: DefaultOperationPolicy(),
		}},
		AlertRules: []AlertRuleConfig{{Name: "denied", Enabled: true, Severity: SeverityHigh, Outcomes: []Outcome{OutcomeDenied}}},
		CreatedAt:  now, UpdatedAt: now,
	}
}

func TestSignVerifyPolicyDelivery(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	d := PolicyDelivery{Policy: testPolicy(), TargetAgentID: "agent-1", TargetOrgID: "org-a", IssuedAt: time.Now().UTC(), DeliveryID: "d1"}
	sp, err := SignPolicyDelivery(d, priv)
	if err != nil {
		t.Fatal(err)
	}
	// Survives a JSON round trip of the envelope (the wire path).
	raw, _ := json.Marshal(sp)
	var wire SignedPolicy
	if err := json.Unmarshal(raw, &wire); err != nil {
		t.Fatal(err)
	}
	got, err := VerifyPolicyDelivery(wire, pub, "agent-1", "org-a")
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if got.Policy.Ref() != (PolicyRef{PolicyID: "pol-1", Version: 3}) || len(got.Policy.Profiles) != 1 {
		t.Fatalf("unexpected decoded policy: %+v", got.Policy.Ref())
	}

	// Tampered payload must fail.
	tampered := wire
	tampered.Payload = append(json.RawMessage(nil), wire.Payload...)
	for i := range tampered.Payload {
		if tampered.Payload[i] == '/' { // flip the protected path
			tampered.Payload[i] = '_'
			break
		}
	}
	if _, err := VerifyPolicyDelivery(tampered, pub, "agent-1", "org-a"); !errors.Is(err, ErrPolicySignature) {
		t.Fatalf("tampered payload accepted: %v", err)
	}

	// Wrong agent / org must fail even with a valid signature.
	if _, err := VerifyPolicyDelivery(wire, pub, "agent-2", "org-a"); !errors.Is(err, ErrPolicyWrongTarget) {
		t.Fatalf("delivery for agent-1 accepted by agent-2: %v", err)
	}
	if _, err := VerifyPolicyDelivery(wire, pub, "agent-1", "org-b"); !errors.Is(err, ErrPolicyWrongTarget) {
		t.Fatalf("delivery for org-a accepted by org-b: %v", err)
	}

	// Signature by a different key must fail.
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := VerifyPolicyDelivery(wire, otherPub, "agent-1", "org-a"); !errors.Is(err, ErrPolicySignature) {
		t.Fatalf("foreign key accepted: %v", err)
	}
}

func TestSignRejectsCrossOrgDelivery(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	d := PolicyDelivery{Policy: testPolicy(), TargetAgentID: "agent-1", TargetOrgID: "org-b"}
	if _, err := SignPolicyDelivery(d, priv); err == nil {
		t.Fatal("expected refusal to sign org-a policy for org-b target")
	}
}

func TestValidateEnvelope(t *testing.T) {
	ok := MessageEnvelope{ProtocolVersion: ProtocolVersion, Type: MsgEventBatch, EventBatch: &EventBatch{
		BatchID: "b", FirstSeq: 2, LastSeq: 5, Events: []SequencedEvent{{Seq: 2}, {Seq: 5}},
	}}
	if err := ValidateEnvelope(ok); err != nil {
		t.Fatalf("valid envelope rejected: %v", err)
	}
	bad := []MessageEnvelope{
		{ProtocolVersion: 99, Type: MsgHeartbeat, Heartbeat: &AgentStatus{}},
		{ProtocolVersion: ProtocolVersion, Type: MsgHeartbeat},
		{ProtocolVersion: ProtocolVersion, Type: MsgHeartbeat, Heartbeat: &AgentStatus{}, Hello: &AgentHello{}},
		{ProtocolVersion: ProtocolVersion, Type: MsgHello, Heartbeat: &AgentStatus{}},
		{ProtocolVersion: ProtocolVersion, Type: MsgEventBatch, EventBatch: &EventBatch{FirstSeq: 1, LastSeq: 1, Events: []SequencedEvent{{Seq: 3}, {Seq: 2}}}},
		{ProtocolVersion: ProtocolVersion, Type: MsgEventBatch, EventBatch: &EventBatch{FirstSeq: 1, LastSeq: 9, Events: []SequencedEvent{{Seq: 1}}}},
	}
	for i, m := range bad {
		if err := ValidateEnvelope(m); err == nil {
			t.Fatalf("bad envelope %d accepted", i)
		}
	}
}

func TestWorstHealthNeverHealthyWhenComponentDown(t *testing.T) {
	if WorstHealth(HealthHealthy, HealthHealthy) != HealthHealthy {
		t.Fatal("all healthy should be healthy")
	}
	if WorstHealth(HealthHealthy, HealthGapDetected) != HealthDegraded {
		t.Fatal("gap should degrade")
	}
	if WorstHealth(HealthHealthy, HealthFailed, HealthDegraded) != HealthFailed {
		t.Fatal("failed component must fail overall")
	}
	if WorstHealth(HealthHealthy, "") != HealthFailed {
		t.Fatal("unknown state must not be healthy")
	}
}

func TestCertificateURI(t *testing.T) {
	org, ag, err := ParseCertificateURI(CertificateURI("org-a", "agent-1"))
	if err != nil || org != "org-a" || ag != "agent-1" {
		t.Fatalf("roundtrip failed: %q %q %v", org, ag, err)
	}
	for _, bad := range []string{"https://x", "fswatch://org//agent/x", "fswatch://org/a/agent/b/c", "fswatch://org/a/host/b"} {
		if _, _, err := ParseCertificateURI(bad); err == nil {
			t.Fatalf("malformed URI %q accepted", bad)
		}
	}
}
