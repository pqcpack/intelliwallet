param(
    [string]$ServiceName = "FSWatchAgent",
    [string]$InfPath = "$PSScriptRoot\..\..\driver\fswatch_minifilter.inf"
)
$ErrorActionPreference = "Stop"

Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
& sc.exe delete $ServiceName
& fltmc unload fswatch_minifilter
if (Test-Path $InfPath) {
    & rundll32.exe setupapi.dll,InstallHinfSection DefaultUninstall 132 (Resolve-Path $InfPath)
}
Remove-Item "C:\Program Files\fswatch-agent" -Recurse -Force -ErrorAction SilentlyContinue
Write-Host "Removed service and minifilter. Audit database in C:\ProgramData\fswatch-agent preserved."
