package platformlinux

import (
	"bytes"
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fswatch-agent/contracts"
)

func TestEBPFDecoderPreservesDenialsAndAttempts(t *testing.T) {
	var rec EBPFEventRecord
	rec.TimestampNs = 1_000_000_000
	rec.CorrelationID = 0xdeadbeef
	rec.ProcStartNs = 500_000_000
	rec.Inode = 12345
	rec.Dev = 2049
	rec.TGID = 4321
	rec.PID = 4321
	rec.PPID = 1000
	rec.UID = 1001
	rec.GID = 1001
	rec.EUID = 1001
	rec.EGID = 1001
	rec.LoginUID = 1001
	rec.SessionID = 7
	rec.OpCode = 1     // open
	rec.Phase = 2      // result
	rec.Flags = 0      // O_RDONLY
	rec.RetErrno = -13 // -EACCES
	copy(rec.Comm[:], "cat")
	copy(rec.Path[:], "/protected/secret.key")

	var buf bytes.Buffer
	if err := binary.Write(&buf, binary.LittleEndian, rec); err != nil {
		t.Fatalf("encode record: %v", err)
	}
	decoded, err := DecodeEBPFRecord(buf.Bytes())
	if err != nil {
		t.Fatalf("DecodeEBPFRecord: %v", err)
	}
	ev := decoded.ToContractEvent(time.Now().UTC(), time.Unix(1700000000, 0).UTC())
	if ev.Outcome != contracts.OutcomeDenied {
		t.Fatalf("expected OutcomeDenied for -13, got %s", ev.Outcome)
	}
	if ev.NativeStatus.Name != "EACCES" || ev.NativeStatus.Code != -13 {
		t.Fatalf("unexpected native status: %+v", ev.NativeStatus)
	}
	if ev.CurrentPath != "/protected/secret.key" || ev.Process.PID != 4321 {
		t.Fatalf("unexpected decoded metadata: path=%q pid=%d", ev.CurrentPath, ev.Process.PID)
	}
}

func TestAuditParserCorrelatesDenialsAndSSHIP(t *testing.T) {
	sample := strings.Join([]string{
		`type=USER_LOGIN msg=audit(1700000000.100:10): pid=900 uid=0 auid=1001 ses=42 msg='op=login id=1001 exe="/usr/sbin/sshd" hostname=198.51.100.25 addr=198.51.100.25 terminal=pts/0 res=success' acct="alice"`,
		`type=SYSCALL msg=audit(1700000005.200:11): arch=c000003e syscall=257 success=no exit=-13 a0=ffffff9c a1=5555 a2=0 a3=0 items=1 ppid=900 pid=910 auid=1001 uid=1001 gid=1001 euid=1001 egid=1001 tty=pts0 ses=42 comm="cat" exe="/usr/bin/cat" subj=unconfined`,
		`type=CWD msg=audit(1700000005.200:11): cwd="/home/alice"`,
		`type=PATH msg=audit(1700000005.200:11): item=0 name="/protected/vault.db" inode=99 dev=08:01 mode=0100600 ouid=0 ogid=0`,
		`type=SYSCALL msg=audit(1700000006.300:12): arch=c000003e syscall=316 success=yes exit=0 items=2 ppid=900 pid=910 auid=1001 uid=1001 gid=1001 euid=1001 egid=1001 tty=pts0 ses=42 comm="mv" exe="/usr/bin/mv"`,
		`type=CWD msg=audit(1700000006.300:12): cwd="/protected"`,
		`type=PATH msg=audit(1700000006.300:12): item=0 name="a.txt"`,
		`type=PATH msg=audit(1700000006.300:12): item=1 name="b.txt"`,
	}, "\n")

	p := NewAuditParser()
	events, err := p.ParseReader(strings.NewReader(sample))
	if err != nil {
		t.Fatalf("ParseReader: %v", err)
	}
	if len(events) != 2 {
		t.Fatalf("expected 2 audit events, got %d", len(events))
	}
	denied := events[0]
	if denied.Outcome != contracts.OutcomeDenied || denied.NativeStatus.Name != "EACCES" {
		t.Fatalf("expected DENIED EACCES event, got %+v", denied)
	}
	if !denied.Session.Correlated || denied.Session.RemoteIP != "198.51.100.25" {
		t.Fatalf("expected correlated SSH IP 198.51.100.25, got %+v", denied.Session)
	}
	rename := events[1]
	if rename.Operation != contracts.OpFileRename || rename.OldPath != "/protected/a.txt" || rename.NewPath != "/protected/b.txt" {
		t.Fatalf("unexpected rename event: %+v", rename)
	}
}

func TestFanotifyDecoderDetectsPermAndOverflow(t *testing.T) {
	var buf bytes.Buffer
	m1 := FanotifyEventMeta{EventLen: 24, Vers: 3, MetadataLen: 24, Mask: fanOpenPerm | fanOnDir, FD: 5, PID: 1234}
	m2 := FanotifyEventMeta{EventLen: 24, Vers: 3, MetadataLen: 24, Mask: fanQOverflow, FD: -1, PID: 0}
	_ = binary.Write(&buf, binary.LittleEndian, m1)
	_ = binary.Write(&buf, binary.LittleEndian, m2)

	frames, err := DecodeFanotifyBuffer(buf.Bytes())
	if err != nil {
		t.Fatalf("DecodeFanotifyBuffer: %v", err)
	}
	if len(frames) != 2 {
		t.Fatalf("expected 2 frames, got %d", len(frames))
	}
	if !frames[0].RequiresPerm || !frames[1].Overflow {
		t.Fatalf("unexpected frame flags: %+v", frames)
	}
	ev := FanotifyFrameToEvent(frames[0], "/protected/dir", time.Now().UTC())
	if ev.EventPhase != contracts.PhaseAttempt || ev.ObjectType != contracts.ObjectDirectory {
		t.Fatalf("unexpected event: %+v", ev)
	}
}

func TestProcAndSessionHelpers(t *testing.T) {
	statLine := "1234 (my worker) S 888 1234 1234 0 -1 4194304 10 0 0 0 1 1 0 0 20 0 1 0 987654 100 10"
	st, ok := ParseProcStat(statLine)
	if !ok || st.PPID != 888 || st.StartTicks != 987654 {
		t.Fatalf("ParseProcStat failed: %+v ok=%v", st, ok)
	}
	if svc := ParseSystemdService("0::/system.slice/postgresql.service\n"); svc != "postgresql.service" {
		t.Fatalf("unexpected systemd service: %q", svc)
	}
	if ip, port, ok := ParseSSHConnection("203.0.113.5 52122 10.0.0.5 22"); !ok || ip != "203.0.113.5" || port != 52122 {
		t.Fatalf("unexpected SSH connection parse: %s:%d ok=%v", ip, port, ok)
	}
}

func TestTraverseACLMoveMmapAndMountChanges(t *testing.T) {
	now := time.Now().UTC()
	boot := now.Add(-time.Hour)

	// 1. Directory traversal, ACL change, and writable mmap events
	for _, tc := range []struct {
		opCode uint32
		want   contracts.Operation
	}{
		{17, contracts.OpDirectoryTraverse},
		{18, contracts.OpACLChange},
		{19, contracts.OpFileMove},
		{20, contracts.OpFileWrite},
	} {
		rec := EBPFEventRecord{
			TimestampNs:   1000,
			CorrelationID: uint64(tc.opCode),
			TGID:          555,
			PID:           555,
			OpCode:        tc.opCode,
			Phase:         1,
		}
		copy(rec.Path[:], "/srv/protected/item")
		ev := rec.ToContractEvent(now, boot)
		if ev.Operation != tc.want {
			t.Fatalf("opCode %d got %s, want %s", tc.opCode, ev.Operation, tc.want)
		}
		if tc.opCode == 20 && !strings.Contains(ev.Notes, "mmap") {
			t.Fatalf("expected mmap limitation note on OpCode 20, got %q", ev.Notes)
		}
	}

	// 2. Audit parser cross-directory move vs same-directory rename + LSM/EPERM denial
	sample := strings.Join([]string{
		`type=SYSCALL msg=audit(1700000010.000:21): arch=c000003e syscall=316 success=yes exit=0 items=2 ppid=100 pid=200 auid=1000 uid=1000 gid=1000 euid=1000 egid=1000 ses=1 comm="mv" exe="/usr/bin/mv"`,
		`type=CWD msg=audit(1700000010.000:21): cwd="/srv/protected"`,
		`type=PATH msg=audit(1700000010.000:21): item=0 name="/srv/protected/dirA/doc.txt"`,
		`type=PATH msg=audit(1700000010.000:21): item=1 name="/srv/protected/dirB/doc.txt"`,
		`type=SYSCALL msg=audit(1700000011.000:22): arch=c000003e syscall=257 success=no exit=-1 items=1 ppid=100 pid=201 auid=1000 uid=1000 gid=1000 euid=1000 egid=1000 ses=1 comm="cat" exe="/usr/bin/cat"`,
		`type=CWD msg=audit(1700000011.000:22): cwd="/srv/protected"`,
		`type=PATH msg=audit(1700000011.000:22): item=0 name="/srv/protected/selinux_blocked.key"`,
	}, "\n")
	events, err := NewAuditParser().ParseReader(strings.NewReader(sample))
	if err != nil || len(events) != 2 {
		t.Fatalf("ParseReader unexpected: len=%d err=%v", len(events), err)
	}
	if events[0].Operation != contracts.OpFileMove {
		t.Fatalf("expected cross-dir renameat2 to map to OpFileMove, got %s", events[0].Operation)
	}
	if events[1].Outcome != contracts.OutcomeDenied || events[1].NativeStatus.Name != "EPERM" {
		t.Fatalf("expected EPERM denial, got %+v", events[1])
	}

	// 3. Mount/unmount detection under protected path
	prev := ParseMountInfo(strings.NewReader("21 1 8:1 / / rw,relatime - ext4 /dev/sda1 rw\n"))
	curr := ParseMountInfo(strings.NewReader("21 1 8:1 / / rw,relatime - ext4 /dev/sda1 rw\n35 21 8:2 / /srv/protected/vault rw - ext4 /dev/sdb1 rw\n"))
	mounted, unmounted := DetectMountChanges(prev, curr, []string{"/srv/protected"})
	if len(mounted) != 1 || mounted[0].MountPoint != "/srv/protected/vault" || len(unmounted) != 0 {
		t.Fatalf("unexpected mount diff: mounted=%+v unmounted=%+v", mounted, unmounted)
	}
	_, unmounted2 := DetectMountChanges(curr, prev, []string{"/srv/protected"})
	if len(unmounted2) != 1 || unmounted2[0].MountPoint != "/srv/protected/vault" {
		t.Fatalf("expected unmount detection, got %+v", unmounted2)
	}
}

func TestLinuxDirectoryBrowserSafetyAndDynamicCapabilities(t *testing.T) {
	tmp := t.TempDir()
	subA := filepath.Join(tmp, "alpha")
	subB := filepath.Join(tmp, "beta")
	_ = os.MkdirAll(subA, 0o750)
	_ = os.MkdirAll(subB, 0o750)
	_ = os.WriteFile(filepath.Join(tmp, "secret.txt"), []byte("hidden"), 0o600)
	_ = os.Symlink(subA, filepath.Join(tmp, "symdir"))

	b := NewDirectoryBrowser()
	ctx := context.Background()

	// Traversal & symlink rejection
	if _, _, err := b.List(ctx, tmp+"/../etc", "", 0, 50); err == nil {
		t.Fatal("expected '..' traversal to be rejected")
	}
	if _, err := b.ValidatePath(ctx, filepath.Join(tmp, "symdir")); err == nil {
		t.Fatal("expected symlink directory to be rejected")
	}

	// Regular files must never appear in listing; symlinks are non-selectable
	entries, total, err := b.List(ctx, tmp, "", 0, 50)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if total != 3 { // alpha, beta, symdir (secret.txt excluded!)
		t.Fatalf("expected 3 dir/symlink entries (secret.txt hidden), got %d: %+v", total, entries)
	}
	for _, e := range entries {
		if e.Name == "secret.txt" {
			t.Fatal("regular file exposed in directory browser")
		}
		if e.Name == "symdir" && e.Selectable {
			t.Fatal("symlink entry must not be selectable")
		}
	}

	// DynamicCapabilities must honestly reflect unprivileged sandbox status
	col, _ := NewCollector(contracts.DefaultConfig())
	dcp := col.(contracts.DynamicCapabilityProvider)
	caps := dcp.DynamicCapabilities(ctx)
	if len(caps.OperationCapabilities) != 24 {
		t.Fatalf("expected 24 dynamic operation capabilities, got %d", len(caps.OperationCapabilities))
	}
}
