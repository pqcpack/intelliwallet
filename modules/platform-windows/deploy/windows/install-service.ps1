param(
    [string]$BinaryPath = "$PSScriptRoot\fswatch-agent.exe",
    [string]$StateDir = "C:\ProgramData\fswatch-agent",
    [string]$ServiceName = "FSWatchAgent",
    [string]$UIServiceName = "FSWatchAgentUI",
    [string]$BindAddr = "127.0.0.1:8787"
)
$ErrorActionPreference = "Stop"

New-Item -ItemType Directory -Force -Path "C:\Program Files\fswatch-agent" | Out-Null
New-Item -ItemType Directory -Force -Path $StateDir | Out-Null
Copy-Item $BinaryPath "C:\Program Files\fswatch-agent\fswatch-agent.exe" -Force

# Restrict ProgramData ACL to SYSTEM and Administrators only (protects SQLite DB, ipc.token, setup.token).
& icacls $StateDir /inheritance:r /grant "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F"

$dbPath = Join-Path $StateDir "activity.db"
$binCmd = "`"C:\Program Files\fswatch-agent\fswatch-agent.exe`" service --state-dir `"$StateDir`" --db `"$dbPath`""
if (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) {
    & sc.exe config $ServiceName binPath= $binCmd start= auto
} else {
    & sc.exe create $ServiceName binPath= $binCmd start= auto DisplayName= "fswatch-agent Filesystem Security Service"
    & sc.exe description $ServiceName "Monitor-only cross-platform filesystem access-attempt and SQLite audit service"
}
& sc.exe failure $ServiceName reset= 86400 actions= restart/5000/restart/5000/restart/10000
Start-Service -Name $ServiceName
Get-Service -Name $ServiceName

$uiCmd = "`"C:\Program Files\fswatch-agent\fswatch-agent.exe`" ui --state-dir `"$StateDir`" --db `"$dbPath`" --bind `"$BindAddr`""
if (Get-Service -Name $UIServiceName -ErrorAction SilentlyContinue) {
    & sc.exe config $UIServiceName binPath= $uiCmd start= auto
} else {
    & sc.exe create $UIServiceName binPath= $uiCmd start= auto depend= $ServiceName DisplayName= "fswatch-agent Web Control Plane"
}
Start-Service -Name $UIServiceName -ErrorAction SilentlyContinue
Write-Host "One-time first-run setup token (if no admin exists): $StateDir\setup.token"
