#!/usr/bin/env bash
set -euo pipefail

BIN_SRC="${1:-./fswatch-agent}"
BPF_SRC="${2:-./modules/platform-linux/ebpf/fswatch.bpf.o}"

if [[ $EUID -ne 0 ]]; then
  echo "Run as root (sudo)." >&2
  exit 1
fi

install -d -m 0750 /etc/fswatch-agent /var/lib/fswatch-agent /var/log/fswatch-agent /usr/local/lib/fswatch-agent
install -m 0755 "$BIN_SRC" /usr/local/bin/fswatch-agent

if [[ -f "$BPF_SRC" ]]; then
  install -m 0644 "$BPF_SRC" /usr/local/lib/fswatch-agent/fswatch.bpf.o
else
  echo "WARNING: eBPF object $BPF_SRC not found; compile in modules/platform-linux/ebpf first." >&2
fi

install -m 0644 "$(dirname "$0")/fswatch-agent.service" /etc/systemd/system/fswatch-agent.service
install -m 0644 "$(dirname "$0")/fswatch-agent-ui.service" /etc/systemd/system/fswatch-agent-ui.service

if [[ -d /etc/audit/rules.d ]]; then
  install -m 0640 "$(dirname "$0")/audit-rules.rules" /etc/audit/rules.d/90-fswatch-agent.rules
  command -v augenrules >/dev/null && augenrules --load || true
fi

systemctl daemon-reload
systemctl enable --now fswatch-agent.service fswatch-agent-ui.service
systemctl status --no-pager fswatch-agent.service fswatch-agent-ui.service || true
echo "One-time first-run setup token (if no admin exists yet): /var/lib/fswatch-agent/setup.token"
