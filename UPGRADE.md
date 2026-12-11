# Upgrade & Removal Guide

## Upgrade Procedures

### Linux
```bash
sudo ./modules/platform-linux/deploy/linux/upgrade-linux.sh ./fswatch-agent ./modules/platform-linux/ebpf/fswatch.bpf.o
```

### Windows
```powershell
.\modules\platform-windows\deploy\windows\upgrade.ps1 -NewBinaryPath .\fswatch-agent.exe -NewInfPath .\fswatch_minifilter.inf
```
The upgrade script stops `FSWatchAgent`, unloads and updates `fswatch_minifilter`, replaces `fswatch-agent.exe`, and restarts the service while preserving `C:\ProgramData\fswatch-agent\fswatch-agent.db`.

### macOS
```bash
sudo launchctl bootout system /Library/LaunchDaemons/com.fswatch-agent.daemon.plist
sudo install -m 0755 ./fswatch-agent /usr/local/bin/fswatch-agent
sudo launchctl bootstrap system /Library/LaunchDaemons/com.fswatch-agent.daemon.plist
```

## Safe Removal

- **Linux**: `sudo ./modules/platform-linux/deploy/linux/uninstall-linux.sh` (preserves SQLite audit history under `/var/lib/fswatch-agent`).
- **Windows**: `.\modules\platform-windows\deploy\windows\uninstall.ps1` (preserves `C:\ProgramData\fswatch-agent`).
- **macOS**: `sudo ./modules/platform-darwin/deploy/darwin/uninstall-darwin.sh` (preserves `/Library/Application Support/fswatch-agent`).

Schema migrations run idempotently on startup (`schema_migrations` table in SQLite WAL). Back up the `.db`, `.db-wal`, and `.db-shm` files before major upgrades.
