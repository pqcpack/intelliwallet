#!/usr/bin/env bash
set -euo pipefail
if [[ $EUID -ne 0 ]]; then
  echo "Run with sudo on macOS." >&2
  exit 1
fi

BIN_SRC="${1:-./fswatch-agent}"

install -d -m 0750 "/Library/Application Support/fswatch-agent" /var/run/fswatch-agent /var/log/fswatch-agent
install -m 0755 "$BIN_SRC" /usr/local/bin/fswatch-agent

install -m 0644 "$(dirname "$0")/com.fswatch-agent.daemon.plist" /Library/LaunchDaemons/com.fswatch-agent.daemon.plist
install -m 0644 "$(dirname "$0")/com.fswatch-agent.ui.plist" /Library/LaunchDaemons/com.fswatch-agent.ui.plist

launchctl bootstrap system /Library/LaunchDaemons/com.fswatch-agent.daemon.plist || \
  launchctl kickstart -k system/com.fswatch-agent.daemon
launchctl bootstrap system /Library/LaunchDaemons/com.fswatch-agent.ui.plist || \
  launchctl kickstart -k system/com.fswatch-agent.ui

echo "Installed fswatch-agent service + UI cleanly (SQLite authoritative storage)."
echo "Ensure System Extension is approved & Full Disk Access granted."
echo "One-time first-run setup token (if no admin exists): /Library/Application Support/fswatch-agent/setup.token"
