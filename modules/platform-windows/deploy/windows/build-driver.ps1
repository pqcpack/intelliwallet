param(
    [string]$Configuration = "Release",
    [string]$Platform = "x64"
)
$ErrorActionPreference = "Stop"

$driverDir = Join-Path $PSScriptRoot "..\..\driver"
$proj = Join-Path $driverDir "fswatch_minifilter.vcxproj"

Write-Host "Building Windows Minifilter driver with WDK MSBuild..."
msbuild $proj /p:Configuration=$Configuration /p:Platform=$Platform /m
Write-Host "Build completed. Validate EV/Microsoft attestation signing before enabling HVCI/Secure Boot."
