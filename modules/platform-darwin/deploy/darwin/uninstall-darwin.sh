#!/usr/bin/env bash
set -euo pipefail
if [[ $EUID -ne 0 ]]; then
  echo "Run with sudo on macOS." >&2
  exit 1
fi
launchctl bootout system /Library/LaunchDaemons/com.fswatch-agent.daemon.plist || true
rm -f /Library/LaunchDaemons/com.fswatch-agent.daemon.plist /usr/local/bin/fswatch-agent
echo "Removed fswatch-agent launchd daemon. Audit DB preserved under /Library/Application Support/fswatch-agent."
