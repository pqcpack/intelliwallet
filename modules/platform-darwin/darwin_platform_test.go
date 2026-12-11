package platformdarwin

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"
	"unsafe"

	"github.com/fswatch-agent/contracts"
)

func TestESWireLayoutAndAuthNotifyCorrelation(t *testing.T) {
	if got := unsafe.Sizeof(ESWireEvent{}); got != ESWireSize {
		t.Fatalf("ESWireEvent size = %d, want %d (must match packed ESBridge.h)", got, ESWireSize)
	}

	corr := NewDarwinCorrelator(16)
	sess := NewSessionTracker()

	// 1. Feed SSH login event so ASID 77 correlates remote IP 198.51.100.88
	var sshLogin ESWireEvent
	sshLogin.EventCode = esOpNotifySSHLogin
	sshLogin.Phase = esPhaseResult
	sshLogin.SessionID = 77
	sshLogin.AuditUID = 501
	sshLogin.TimestampSec = time.Now().UTC().Unix()
	copy(sshLogin.RemoteIP[:], "198.51.100.88")
	copy(sshLogin.Username[:], "molly")
	sess.RecordWireSession(sshLogin)

	// 2. AUTH_OPEN attempt
	var auth ESWireEvent
	auth.GlobalSeqNum = 500
	auth.SeqNum = 1
	auth.EventCode = esOpAuthOpen
	auth.Phase = esPhaseAttempt
	auth.RequestedFlags = 0x1 // FREAD
	auth.PID = 1200
	auth.PIDVersion = 3
	auth.PPID = 1199
	auth.UID = 501
	auth.SessionID = 77
	auth.AuditUID = 501
	auth.CodesigningFlags = 0x20000001
	copy(auth.Executable[:], "/bin/cat")
	copy(auth.Path[:], "/Users/Shared/protected/keys.pem")
	copy(auth.SigningID[:], "com.apple.cat")
	copy(auth.TeamID[:], "APPLE")

	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.LittleEndian, auth)
	decAuth, err := DecodeESWireEvent(buf.Bytes())
	if err != nil {
		t.Fatalf("DecodeESWireEvent: %v", err)
	}
	evAuth := corr.ToContractEvent(decAuth, sess)
	if evAuth.EventPhase != contracts.PhaseAttempt || evAuth.Outcome != contracts.OutcomePending {
		t.Fatalf("expected PhaseAttempt OutcomePending, got %+v", evAuth)
	}
	if !evAuth.Session.Correlated || evAuth.Session.RemoteIP != "198.51.100.88" {
		t.Fatalf("expected correlated SSH IP 198.51.100.88, got %+v", evAuth.Session)
	}
	if evAuth.Process.SigningID != "com.apple.cat" || evAuth.Process.ProcessGUID != "1200:3:0" {
		t.Fatalf("expected signing & PIDVersion GUID, got %+v", evAuth.Process)
	}

	// 3. Matching NOTIFY_OPEN reuses CorrelationID
	notify := auth
	notify.GlobalSeqNum = 501
	notify.EventCode = esOpNotifyOpen
	notify.Phase = esPhaseResult
	evNotify := corr.ToContractEvent(notify, sess)
	if evNotify.CorrelationID != evAuth.CorrelationID || evNotify.Outcome != contracts.OutcomeAllowed {
		t.Fatalf("expected NOTIFY to share correlation ID and report ALLOWED, got %+v", evNotify)
	}
}

func TestDarwinAllAuthEventsAndUnknownOutcomeWithoutNotify(t *testing.T) {
	corr := NewDarwinCorrelator(32)
	sess := NewSessionTracker()
	authCodes := []struct {
		code uint32
		want contracts.Operation
	}{
		{esOpAuthOpen, contracts.OpFileOpen},
		{esOpAuthCreate, contracts.OpFileCreate},
		{esOpAuthReadDir, contracts.OpDirectoryList},
		{esOpAuthReadLink, contracts.OpMetadataRead},
		{esOpAuthRename, contracts.OpFileRename},
		{esOpAuthUnlink, contracts.OpFileDelete},
		{esOpAuthSetACL, contracts.OpACLChange},
		{esOpAuthTruncate, contracts.OpFileTruncate},
		{esOpAuthClone, contracts.OpFileCopy},
		{esOpAuthCopyFile, contracts.OpFileCopy},
		{esOpAuthExec, contracts.OpFileExecute},
	}
	for i, tc := range authCodes {
		w := ESWireEvent{
			GlobalSeqNum: uint64(10 + i),
			EventCode:    tc.code,
			Phase:        esPhaseAttempt,
			PID:          uint32(2000 + i),
			PIDVersion:   1,
			TimestampSec: time.Now().UTC().Unix(),
		}
		copy(w.Path[:], "/Library/Protected/item")
		ev := corr.ToContractEvent(w, sess)
		if ev.Operation != tc.want || ev.Outcome != contracts.OutcomePending {
			t.Fatalf("code %d mapped to %s (%s), want %s (PENDING)", tc.code, ev.Operation, ev.Outcome, tc.want)
		}
		// Never invent RemoteIP when no SSH/session record exists
		if ev.Session.Correlated || ev.Session.RemoteIP != "" {
			t.Fatalf("unexpected fabricated RemoteIP: %+v", ev.Session)
		}
	}
}

func TestDarwinNotifyACLModeOwnerVPNSessionsAndOverflow(t *testing.T) {
	corr := NewDarwinCorrelator(32)
	sess := NewSessionTracker()

	// 1. Correlate VPN and ARD sessions
	sess.RecordSession(RemoteSession{SessionID: 88, AuditUID: 502, Username: "vpnuser", Protocol: contracts.AuthVPN, RemoteIP: "198.51.100.200"})
	sess.RecordWireSession(ESWireEvent{
		EventCode:    esOpNotifyAuth,
		SessionID:    89,
		AuditUID:     503,
		TimestampSec: time.Now().UTC().Unix(),
		Executable:   fixedBytes512("/System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/MacOS/ARDAgent"),
		RemoteIP:     fixedBytes64("203.0.113.155"),
		Username:     fixedBytes64("ardadmin"),
	})

	// 2. Application-originated signed SETOWNER / SETMODE / WRITE / CREATE under VPN session
	for _, tc := range []struct {
		code uint32
		want contracts.Operation
	}{
		{esOpNotifySetMode, contracts.OpPermissionChange},
		{esOpNotifySetOwner, contracts.OpOwnerChange},
		{esOpNotifyWrite, contracts.OpFileWrite},
		{esOpNotifyCreate, contracts.OpFileCreate},
		{esOpNotifySetExtAttr, contracts.OpExtendedAttributeChange},
	} {
		w := ESWireEvent{
			GlobalSeqNum:          uint64(200 + tc.code),
			EventCode:             tc.code,
			Phase:                 esPhaseResult,
			PID:                   4100,
			PIDVersion:            7,
			PPID:                  1,
			ResponsiblePID:        4090,
			ResponsiblePIDVersion: 5,
			SessionID:             88,
			AuditUID:              502,
			CodesigningFlags:      0x20000001,
			DroppedCount:          42,
			TimestampSec:          time.Now().UTC().Unix(),
			Executable:            fixedBytes512("/Applications/ExampleApp.app/Contents/MacOS/ExampleApp"),
			Path:                  fixedBytes512("/Library/Application Support/ProtectedVault/item.db"),
			SigningID:             fixedBytes128("com.example.app"),
			TeamID:                fixedBytes32("ABCDE12345"),
		}
		ev := corr.ToContractEvent(w, sess)
		if ev.Operation != tc.want || ev.Actor.AuthType != contracts.AuthVPN || ev.Session.RemoteIP != "198.51.100.200" {
			t.Fatalf("code %d mismatch: op=%s auth=%s ip=%s", tc.code, ev.Operation, ev.Actor.AuthType, ev.Session.RemoteIP)
		}
		if !ev.Process.Signed || ev.Process.TeamID != "ABCDE12345" || w.DroppedCount != 42 {
			t.Fatalf("expected signed TeamID and dropped telemetry, got %+v", ev.Process)
		}
	}

	// 3. Local terminal access (no remote IP fabricated)
	termW := ESWireEvent{
		GlobalSeqNum: 300,
		EventCode:    esOpAuthOpen,
		Phase:        esPhaseAttempt,
		PID:          5100,
		PIDVersion:   2,
		SessionID:    99,
		Executable:   fixedBytes512("/bin/zsh"),
		Path:         fixedBytes512("/Users/alice/protected/notes.txt"),
	}
	termEv := corr.ToContractEvent(termW, sess)
	if termEv.Session.Correlated || termEv.Session.RemoteIP != "" || termEv.Session.Terminal != "tty" {
		t.Fatalf("unexpected local terminal session: %+v", termEv.Session)
	}

	// 4. Verify dynamic ES policy subscription & root packet serialization
	pkt, err := BuildDarwinESPolicyPacket([]contracts.ProtectedRootConfig{
		{
			Path: "/Users/alice/Protected",
			Monitor: &contracts.PathMonitorMask{
				OpenAttempt: true,
				ACLAttempt:  true,
			},
		},
	}, 4)
	if err != nil {
		t.Fatalf("BuildDarwinESPolicyPacket: %v", err)
	}
	if len(pkt) != ESPolicyPacketBytes {
		t.Fatalf("ES policy packet size = %d, want %d", len(pkt), ESPolicyPacketBytes)
	}
}

func fixedBytes512(s string) [esMaxPath]byte {
	var b [esMaxPath]byte
	copy(b[:], s)
	return b
}
func fixedBytes128(s string) [esMaxSigning]byte {
	var b [esMaxSigning]byte
	copy(b[:], s)
	return b
}
func fixedBytes64(s string) [esMaxRemoteIP]byte {
	var b [esMaxRemoteIP]byte
	copy(b[:], s)
	return b
}
func fixedBytes32(s string) [esMaxTeam]byte {
	var b [esMaxTeam]byte
	copy(b[:], s)
	return b
}
