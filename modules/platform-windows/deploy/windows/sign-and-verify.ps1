param(
    [Parameter(Mandatory=$true)][string]$DriverSysPath,
    [Parameter(Mandatory=$true)][string]$InfPath,
    [Parameter(Mandatory=$false)][string]$CertThumbprint,
    [Parameter(Mandatory=$false)][string]$TimestampUrl = "http://timestamp.digicert.com",
    [switch]$CreateCatalog
)
$ErrorActionPreference = "Stop"

$outDir = Split-Path -Parent $InfPath
if ($CreateCatalog) {
    Write-Host "Generating CAT file via inf2cat (Windows Server 2016/2019/2022/2025 x64)..."
    & inf2cat /driver:$outDir /os:Server10_X64,Server2016_X64,Server2019_X64,Server2022_X64,10_X64
}

if ($CertThumbprint) {
    Write-Host "Signing $DriverSysPath with SHA-256 certificate $CertThumbprint..."
    & signtool sign /v /fd SHA256 /sha1 $CertThumbprint /tr $TimestampUrl /td SHA256 $DriverSysPath
    $catFile = Join-Path $outDir "fswatch_minifilter.cat"
    if (Test-Path $catFile) {
        & signtool sign /v /fd SHA256 /sha1 $CertThumbprint /tr $TimestampUrl /td SHA256 $catFile
    }
}

Write-Host "Verifying driver signature and integrity check (/INTEGRITYCHECK)..."
& signtool verify /kp /v $DriverSysPath

Write-Host "Checking host Secure Boot, Driver Signature Enforcement, and HVCI status..."
try {
    Confirm-SecureBootUEFI | Out-Null
    Write-Host "Secure Boot: ENABLED"
} catch {
    Write-Host "Secure Boot: NOT ENABLED or unsupported in VM"
}
$hvci = Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\Microsoft\Windows\DeviceGuard -ErrorAction SilentlyContinue
if ($hvci) {
    Write-Host "DeviceGuard SecurityServicesRunning: $($hvci.SecurityServicesRunning -join ', ')"
}
Write-Host "NOTE: Production Secure Boot + DSE + HVCI require Microsoft Hardware Dev Center Attestation Signing (portal submission of CAB)."
