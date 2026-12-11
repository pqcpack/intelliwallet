#!/usr/bin/env bash
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "Run as root (sudo)." >&2
  exit 1
fi

systemctl disable --now fswatch-agent.service || true
rm -f /etc/systemd/system/fswatch-agent.service
rm -f /usr/local/bin/fswatch-agent /usr/local/lib/fswatch-agent/fswatch.bpf.o
rm -f /etc/audit/rules.d/90-fswatch-agent.rules
systemctl daemon-reload
echo "fswatch-agent removed (SQLite DB under /var/lib/fswatch-agent preserved)."
