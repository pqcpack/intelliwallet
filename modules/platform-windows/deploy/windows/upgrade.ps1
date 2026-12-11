param(
    [Parameter(Mandatory=$true)][string]$NewBinaryPath,
    [string]$NewInfPath,
    [string]$ServiceName = "FSWatchAgent"
)
$ErrorActionPreference = "Stop"

Write-Host "Stopping $ServiceName..."
Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
if ($NewInfPath) {
    & fltmc unload fswatch_minifilter
    & rundll32.exe setupapi.dll,InstallHinfSection DefaultInstall 132 (Resolve-Path $NewInfPath)
    & fltmc load fswatch_minifilter
}
Copy-Item $NewBinaryPath "C:\Program Files\fswatch-agent\fswatch-agent.exe" -Force
Start-Service -Name $ServiceName
Get-Service -Name $ServiceName
