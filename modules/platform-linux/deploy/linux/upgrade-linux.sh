#!/usr/bin/env bash
set -euo pipefail

BIN_SRC="${1:-./fswatch-agent}"
BPF_SRC="${2:-./modules/platform-linux/ebpf/fswatch.bpf.o}"

if [[ $EUID -ne 0 ]]; then
  echo "Run as root (sudo)." >&2
  exit 1
fi

echo "Stopping fswatch-agent.service for upgrade..."
systemctl stop fswatch-agent.service || true

install -m 0755 "$BIN_SRC" /usr/local/bin/fswatch-agent
if [[ -f "$BPF_SRC" ]]; then
  install -m 0644 "$BPF_SRC" /usr/local/lib/fswatch-agent/fswatch.bpf.o
fi
install -m 0644 "$(dirname "$0")/fswatch-agent.service" /etc/systemd/system/fswatch-agent.service

systemctl daemon-reload
systemctl start fswatch-agent.service
systemctl status --no-pager fswatch-agent.service || true
