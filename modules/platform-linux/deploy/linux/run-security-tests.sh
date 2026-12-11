#!/usr/bin/env bash
set -euo pipefail

# Native Linux security validation script (requires root / CAP_BPF / CAP_SYS_ADMIN / auditd).
TEST_ROOT="${1:-/tmp/fswatch-linux-protected}"
echo "=== Linux Native Security & Access-Attempt Validation ==="
mkdir -p "$TEST_ROOT/sub"

# 1. Successful open & read
echo "top-secret" > "$TEST_ROOT/secret.txt"
chmod 0644 "$TEST_ROOT/secret.txt"
cat "$TEST_ROOT/secret.txt" > /dev/null

# 2. DAC-denied open/read/write/list/traverse/exec
chmod 0600 "$TEST_ROOT/secret.txt"
chmod 0700 "$TEST_ROOT/sub"
echo "nested" > "$TEST_ROOT/sub/inner.txt"
echo "#!/bin/sh\necho ok" > "$TEST_ROOT/denied.sh"
chmod 0600 "$TEST_ROOT/denied.sh"

if id nobody >/dev/null 2>&1; then
  su -s /bin/sh nobody -c "cat '$TEST_ROOT/secret.txt'" 2>&1 || true
  su -s /bin/sh nobody -c "ls '$TEST_ROOT/sub'" 2>&1 || true
  su -s /bin/sh nobody -c "cat '$TEST_ROOT/sub/inner.txt'" 2>&1 || true
  su -s /bin/sh nobody -c "'$TEST_ROOT/denied.sh'" 2>&1 || true
fi

# 3. POSIX ACL test if setfacl installed
if command -v setfacl >/dev/null 2>&1; then
  setfacl -m u:nobody:r "$TEST_ROOT/secret.txt" || true
  setfacl -x u:nobody "$TEST_ROOT/secret.txt" || true
fi

# 4. mmap / msync modification test via python3
python3 - <<PY
import mmap, os
p = os.path.join("$TEST_ROOT", "mmap.dat")
with open(p, "w+b") as f:
    f.write(b"A" * 4096)
    f.flush()
    mm = mmap.mmap(f.fileno(), 4096, mmap.MAP_SHARED, mmap.PROT_WRITE | mmap.PROT_READ)
    mm[0:5] = b"HELLO"
    mm.flush()
    mm.close()
PY

# 5. Nested directory creation race test & rename/move
mkdir -p "$TEST_ROOT/newdir/deep"
touch "$TEST_ROOT/newdir/deep/early.txt"
mv "$TEST_ROOT/newdir/deep/early.txt" "$TEST_ROOT/moved.txt"

echo "Linux workload complete. Verify SQLite WAL events, access_attempts, and alerts."
