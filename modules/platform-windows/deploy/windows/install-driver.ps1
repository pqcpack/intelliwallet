param(
    [string]$InfPath = "$PSScriptRoot\..\..\driver\x64\Release\fswatch_minifilter\fswatch_minifilter.inf"
)
$ErrorActionPreference = "Stop"

Write-Host "Installing fswatch_minifilter via PnPUtil / Rundll32..."
& rundll32.exe setupapi.dll,InstallHinfSection DefaultInstall 132 (Resolve-Path $InfPath)
Write-Host "Loading Minifilter with fltmc..."
& fltmc load fswatch_minifilter
& fltmc filters
