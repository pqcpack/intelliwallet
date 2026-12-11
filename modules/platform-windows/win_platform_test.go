package platformwindows

import (
	"bytes"
	"encoding/binary"
	"testing"
	"unicode/utf16"
	"unsafe"

	"github.com/fswatch-agent/contracts"
)

func encodeUTF16Fixed(dst []uint16, s string) {
	u := utf16.Encode([]rune(s))
	copy(dst, u)
}

func TestWireStructExactSizeAndRoundTrip(t *testing.T) {
	if got := unsafe.Sizeof(WireEvent{}); got != WireEventSize {
		t.Fatalf("WireEvent size = %d, want %d (must match packed C struct)", got, WireEventSize)
	}

	vm := NewVolumeMapper(map[string]string{`\Device\HarddiskVolume3`: `C:`})

	var pre WireEvent
	pre.CorrelationID = 9001
	pre.Timestamp100ns = 133000000000000000
	pre.PID = 4444
	pre.SessionID = 2
	pre.LogonIDLow = 0x12345
	pre.LogonIDHigh = 0
	pre.Operation = winOpCreate
	pre.Phase = winPhaseAttempt
	pre.DesiredAccess = 0x00000001 | 0x00010000 // FILE_READ_DATA | DELETE
	pre.CreateDisposition = 1                   // FILE_OPEN
	copy(pre.UserSID[:], "S-1-5-21-1000-2000-3000-1001")
	encodeUTF16Fixed(pre.VolumeID[:], `\Device\HarddiskVolume3`)
	encodeUTF16Fixed(pre.FilePath[:], `\Device\HarddiskVolume3\Protected\secret.txt:ads:$DATA`)

	var preBuf bytes.Buffer
	_ = binary.Write(&preBuf, binary.LittleEndian, pre)
	decPre, err := DecodeWireEvent(preBuf.Bytes())
	if err != nil {
		t.Fatalf("DecodeWireEvent pre: %v", err)
	}
	evPre := decPre.ToContractEvent(vm)
	if evPre.EventPhase != contracts.PhaseAttempt || evPre.Outcome != contracts.OutcomePending {
		t.Fatalf("unexpected pre-op event: %+v", evPre)
	}
	if evPre.ObjectType != contracts.ObjectAlternateDataStream || evPre.CurrentPath != `C:/Protected/secret.txt:ads:$DATA` {
		t.Fatalf("unexpected ADS/DOS path mapping: type=%s path=%q", evPre.ObjectType, evPre.CurrentPath)
	}

	// Corresponding post-op STATUS_ACCESS_DENIED (0xC0000022)
	post := pre
	post.Phase = winPhaseResult
	post.NtStatus = -1073741790 // int32(0xC0000022)
	var postBuf bytes.Buffer
	_ = binary.Write(&postBuf, binary.LittleEndian, post)
	decPost, _ := DecodeWireEvent(postBuf.Bytes())
	evPost := decPost.ToContractEvent(vm)
	if evPost.Outcome != contracts.OutcomeDenied || evPost.NativeStatus.Name != "STATUS_ACCESS_DENIED" {
		t.Fatalf("expected OutcomeDenied STATUS_ACCESS_DENIED, got %s %+v", evPost.Outcome, evPost.NativeStatus)
	}
}

func TestSMBImpersonationAndSecurityEventAttribution(t *testing.T) {
	cache := NewAttributionCache(0)
	smbXML := `<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <EventID>5145</EventID>
    <TimeCreated SystemTime="2026-12-10T10:00:00.000000Z"/>
  </System>
  <EventData>
    <Data Name="SubjectUserSid">S-1-5-21-555-666-777-1005</Data>
    <Data Name="SubjectUserName">smb_auditor</Data>
    <Data Name="SubjectDomainName">CORP</Data>
    <Data Name="SubjectLogonId">0x1a2b3c</Data>
    <Data Name="IpAddress">192.0.2.50</Data>
    <Data Name="IpPort">49812</Data>
    <Data Name="ShareName">\\*\Finance</Data>
  </EventData>
</Event>`

	rec, _, err := ParseWindowsSecurityEventXML(smbXML)
	if err != nil {
		t.Fatalf("ParseWindowsSecurityEventXML: %v", err)
	}
	cache.RecordLogon(rec)

	// Simulate kernel minifilter observing SMB worker (PID 4 = System, impersonating remote SID)
	ev := contracts.Event{
		Actor: contracts.Actor{
			WindowsSID: "S-1-5-21-555-666-777-1005",
		},
		Process: contracts.ProcessIdentity{
			PID:        4,
			Executable: "System",
		},
		Session: contracts.SessionContext{
			LogonID: "0x0:001a2b3c",
		},
	}
	cache.EnrichEvent(&ev, winFlagImpersonating)
	if ev.Actor.Username != `CORP\smb_auditor` {
		t.Fatalf("SMB operation must be attributed to CORP\\smb_auditor, got %q", ev.Actor.Username)
	}
	if !ev.Session.Correlated || ev.Session.Protocol != contracts.AuthSMB || ev.Session.RemoteIP != "192.0.2.50" {
		t.Fatalf("expected correlated SMB session IP 192.0.2.50, got %+v", ev.Session)
	}
}

func TestUSNJournalParserReconciliation(t *testing.T) {
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.LittleEndian, uint64(0x2000)) // next USN

	nameUTF16 := utf16.Encode([]rune("budget.xlsx"))
	recLen := 60 + len(nameUTF16)*2
	rec := make([]byte, recLen)
	binary.LittleEndian.PutUint32(rec[0:4], uint32(recLen))
	binary.LittleEndian.PutUint16(rec[4:6], 2) // V2
	binary.LittleEndian.PutUint64(rec[8:16], 0x112233)
	binary.LittleEndian.PutUint64(rec[24:32], 0x1800)
	binary.LittleEndian.PutUint64(rec[32:40], 133000000000000000)
	binary.LittleEndian.PutUint32(rec[40:44], usnReasonSecurityChange)
	binary.LittleEndian.PutUint16(rec[56:58], uint16(len(nameUTF16)*2))
	binary.LittleEndian.PutUint16(rec[58:60], 60)
	for i, c := range nameUTF16 {
		binary.LittleEndian.PutUint16(rec[60+i*2:60+i*2+2], c)
	}
	buf.Write(rec)

	nextUSN, records, err := ParseUSNJournalBuffer(buf.Bytes())
	if err != nil || nextUSN != 0x2000 || len(records) != 1 {
		t.Fatalf("ParseUSNJournalBuffer failed: next=%x len=%d err=%v", nextUSN, len(records), err)
	}
	ev := records[0].ToReconciliationEvent("C:/Finance", "vol0")
	if ev.Operation != contracts.OpACLChange || ev.EventPhase != contracts.PhaseReconciliation || ev.ObservedDirectly {
		t.Fatalf("unexpected reconciled USN event: %+v", ev)
	}
}

func TestWindowsAllSecurityScenariosAndAttribution(t *testing.T) {
	vm := NewVolumeMapper(map[string]string{`\Device\HarddiskVolume3`: `C:`})

	scenarios := []struct {
		name     string
		op       uint32
		sub      uint32
		disp     uint32
		desired  uint32
		flags    uint32
		status   int32
		rawPath  string
		wantOp   contracts.Operation
		wantOut  contracts.Outcome
		wantCode string
	}{
		{"success_open", winOpCreate, 0, 1, 0x00000001, 0, 0, `\Device\HarddiskVolume3\Protected\doc.txt`, contracts.OpFileOpen, contracts.OutcomeAllowed, "STATUS_SUCCESS"},
		{"denied_open", winOpCreate, 0, 1, 0x00000001, 0, -1073741790, `\Device\HarddiskVolume3\Protected\doc.txt`, contracts.OpFileOpen, contracts.OutcomeDenied, "STATUS_ACCESS_DENIED"},
		{"denied_read", winOpRead, 0, 0, 0x00000001, 0, -1073741790, `\Device\HarddiskVolume3\Protected\doc.txt`, contracts.OpFileRead, contracts.OutcomeDenied, "STATUS_ACCESS_DENIED"},
		{"denied_write", winOpWrite, 0, 0, 0x00000002, 0, -1073741790, `\Device\HarddiskVolume3\Protected\doc.txt`, contracts.OpFileWrite, contracts.OutcomeDenied, "STATUS_ACCESS_DENIED"},
		{"sharing_violation", winOpCreate, 0, 1, 0x00000002, 0, -1073741757, `\Device\HarddiskVolume3\Protected\locked.db`, contracts.OpFileOpen, contracts.OutcomeFailed, "STATUS_SHARING_VIOLATION"},
		{"unauth_dir_list", winOpDirControl, winSubQueryDir, 0, 0, winFlagIsDirectory, -1073741790, `\Device\HarddiskVolume3\Protected\Restricted`, contracts.OpDirectoryList, contracts.OutcomeDenied, "STATUS_ACCESS_DENIED"},
		{"unauth_exec", winOpCreate, 0, 1, 0x00000020, 0, -1073741790, `\Device\HarddiskVolume3\Protected\tool.exe`, contracts.OpFileExecute, contracts.OutcomeDenied, "STATUS_ACCESS_DENIED"},
		{"acl_change", winOpSetSecurity, winSubDACL, 0, 0x00040000, 0, 0, `\Device\HarddiskVolume3\Protected\doc.txt`, contracts.OpACLChange, contracts.OutcomeCompleted, "STATUS_SUCCESS"},
		{"owner_change_denied", winOpSetSecurity, winSubOwner, 0, 0x00080000, 0, -1073741727, `\Device\HarddiskVolume3\Protected\doc.txt`, contracts.OpOwnerChange, contracts.OutcomeDenied, "STATUS_PRIVILEGE_NOT_HELD"},
		{"delete_denied", winOpSetInfo, winSubDelete, 0, 0x00010000, 0, -1073741535, `\Device\HarddiskVolume3\Protected\doc.txt`, contracts.OpFileDelete, contracts.OutcomeDenied, "STATUS_CANNOT_DELETE"},
		{"rename_attempt", winOpSetInfo, winSubRename, 0, 0, 0, 0, `\Device\HarddiskVolume3\Protected\doc.txt`, contracts.OpFileRename, contracts.OutcomeCompleted, "STATUS_SUCCESS"},
		{"unc_junction", winOpCreate, 0, 1, 0x00000001, winFlagUNCPath | winFlagIsJunction, 0, `\Device\Mup\filesrv\share\link`, contracts.OpFileOpen, contracts.OutcomeAllowed, "STATUS_SUCCESS"},
	}

	for _, sc := range scenarios {
		pre := WireEvent{
			CorrelationID: 100, Operation: sc.op, SubOperation: sc.sub,
			Phase: winPhaseAttempt, CreateDisposition: sc.disp, DesiredAccess: sc.desired, Flags: sc.flags,
		}
		encodeUTF16Fixed(pre.FilePath[:], sc.rawPath)
		preEv := pre.ToContractEvent(vm)
		if preEv.Operation != sc.wantOp || preEv.EventPhase != contracts.PhaseAttempt || preEv.Outcome != contracts.OutcomePending {
			t.Fatalf("%s pre-op mismatch: op=%s phase=%s out=%s", sc.name, preEv.Operation, preEv.EventPhase, preEv.Outcome)
		}

		post := pre
		post.Phase = winPhaseResult
		post.NtStatus = sc.status
		postEv := post.ToContractEvent(vm)
		if postEv.Outcome != sc.wantOut || postEv.NativeStatus.Name != sc.wantCode {
			t.Fatalf("%s post-op mismatch: out=%s status=%+v", sc.name, postEv.Outcome, postEv.NativeStatus)
		}
	}

	// Verify RDP (LogonType 10), Scheduled Task (LogonType 4), Service (LogonType 5), and WinRM (wsmprovhost)
	attr := NewAttributionCache(0)
	attr.RecordLogon(SecurityLogonRecord{EventID: 4624, LogonID: "0xaa01", LogonType: 10, Username: "rdpuser", Domain: "CORP", RemoteIP: "203.0.113.77", RemotePort: 51111})
	attr.RecordLogon(SecurityLogonRecord{EventID: 4624, LogonID: "0xaa02", LogonType: 4, Username: "svc_sched", Domain: "CORP"})
	attr.RecordLogon(SecurityLogonRecord{EventID: 4624, LogonID: "0xaa03", LogonType: 5, Username: "svc_app", Domain: "CORP"})
	attr.RecordLogon(SecurityLogonRecord{EventID: 4624, LogonID: "0xaa04", LogonType: 3, Username: "winrm_admin", Domain: "CORP", RemoteIP: "198.51.100.44"})

	evRDP := contracts.Event{Session: contracts.SessionContext{LogonID: "0xaa01"}}
	attr.EnrichEvent(&evRDP, 0)
	if evRDP.Actor.AuthType != contracts.AuthRDP || evRDP.Session.RemoteIP != "203.0.113.77" {
		t.Fatalf("RDP attribution failed: %+v", evRDP)
	}

	evTask := contracts.Event{Session: contracts.SessionContext{LogonID: "0xaa02"}}
	attr.EnrichEvent(&evTask, 0)
	if evTask.Actor.AuthType != contracts.AuthScheduledTask {
		t.Fatalf("Scheduled task attribution failed: %+v", evTask)
	}

	evSvc := contracts.Event{Session: contracts.SessionContext{LogonID: "0xaa03"}, Process: contracts.ProcessIdentity{Executable: `C:\Apps\worker.exe`}}
	attr.EnrichEvent(&evSvc, 0)
	if evSvc.Actor.AuthType != contracts.AuthService || evSvc.Actor.ServiceIdentity == "" {
		t.Fatalf("Service attribution failed: %+v", evSvc)
	}

	evWinRM := contracts.Event{Session: contracts.SessionContext{LogonID: "0xaa04"}, Process: contracts.ProcessIdentity{Executable: `C:\Windows\System32\wsmprovhost.exe`}}
	attr.EnrichEvent(&evWinRM, 0)
	if evWinRM.Actor.AuthType != contracts.AuthRemoteMgmt || evWinRM.Session.RemoteIP != "198.51.100.44" {
		t.Fatalf("WinRM attribution failed: %+v", evWinRM)
	}

	// Path sanitizer checks (DOS, UNC, traversal, raw device prefix)
	if got, err := SanitizeWindowsDirPath(`c:\Protected\Finance\..\Secrets`); err == nil || got != "" {
		t.Fatalf("expected Windows '..' traversal rejection, got %q", got)
	}
	if got, err := SanitizeWindowsDirPath(`\\filesrv\audit\logs\`); err != nil || got != `\\filesrv\audit\logs` {
		t.Fatalf("UNC sanitization unexpected: %q err=%v", got, err)
	}
	if _, err := SanitizeWindowsDirPath(`\Device\HarddiskVolume3\Windows`); err == nil {
		t.Fatal("expected raw \\Device\\ path to be rejected in UI browser")
	}
	if caps := WindowsCapabilitiesBaseline(false, true); len(caps) != 24 || caps[0].Status != contracts.CapRequiresPrivilege {
		t.Fatalf("unexpected Windows capability baseline: %+v", caps[0])
	}

	// Verify dynamic Minifilter policy serialization & IRP bitmask mapping
	roots := []contracts.ProtectedRootConfig{
		{
			Path: `C:\Sensitive`,
			Monitor: &contracts.PathMonitorMask{
				OpenAttempt: true,
				ACLAttempt:  true,
			},
		},
	}
	pkt, err := BuildWindowsPolicyPacket(roots, 7)
	if err != nil {
		t.Fatalf("BuildWindowsPolicyPacket: %v", err)
	}
	const expectedBytes = 16 + MaxPolicyRoots*MaxPolicyPathChars*2
	if len(pkt) != expectedBytes {
		t.Fatalf("policy packet size = %d, want %d", len(pkt), expectedBytes)
	}
	if cmd := binary.LittleEndian.Uint32(pkt[0:4]); cmd != CmdSetPolicy {
		t.Fatalf("unexpected cmd %d", cmd)
	}
	if ver := binary.LittleEndian.Uint32(pkt[4:8]); ver != 7 {
		t.Fatalf("unexpected version %d", ver)
	}
	wantMask := PolicyOpCreate | PolicyOpSetSec
	if gotMask := binary.LittleEndian.Uint32(pkt[8:12]); gotMask != wantMask {
		t.Fatalf("unexpected IRP mask 0x%x, want 0x%x", gotMask, wantMask)
	}
	if rc := binary.LittleEndian.Uint32(pkt[12:16]); rc != 1 {
		t.Fatalf("unexpected root count %d", rc)
	}
}
