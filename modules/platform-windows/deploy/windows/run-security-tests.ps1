param(
    [string]$TestRoot = "C:\fswatch-test-protected",
    [string]$SqliteDb = "C:\ProgramData\fswatch-agent\fswatch-agent.db"
)
$ErrorActionPreference = "Stop"

Write-Host "=== Windows Native Security & Access-Attempt Validation ==="
New-Item -ItemType Directory -Force -Path $TestRoot | Out-Null
$secretFile = Join-Path $TestRoot "secret.txt"
"confidential" | Out-File -FilePath $secretFile -Encoding utf8

# 1. Successful open
Get-Content $secretFile | Out-Null

# 2. Denied open / read / write / delete / ACL / Owner attempts via restricted test dir
$deniedDir = Join-Path $TestRoot "locked"
New-Item -ItemType Directory -Force -Path $deniedDir | Out-Null
$lockedFile = Join-Path $deniedDir "vault.key"
"vault" | Out-File -FilePath $lockedFile -Encoding utf8
& icacls $lockedFile /inheritance:r /deny "${env:USERNAME}:(F)" | Out-Null
try { Get-Content $lockedFile -ErrorAction Stop } catch { Write-Host "Observed expected denied read: $($_.Exception.Message)" }
try { "tamper" | Out-File $lockedFile -ErrorAction Stop } catch { Write-Host "Observed expected denied write" }
try { Remove-Item $lockedFile -ErrorAction Stop } catch { Write-Host "Observed expected denied delete" }

# 3. Rename & ADS & Junction
$adsPath = "${secretFile}:hidden_stream"
"ads-data" | Set-Content -Path $adsPath
Rename-Item -Path $secretFile -NewName "secret-renamed.txt"
$junctionPath = Join-Path $TestRoot "junction-link"
cmd /c mklink /J "$junctionPath" "$deniedDir" | Out-Null

# 4. Driver disconnect/reconnect recovery check
& fltmc unload fswatch_minifilter
Start-Sleep -Seconds 3
& fltmc load fswatch_minifilter
Start-Sleep -Seconds 3

# 5. High-volume generation (2000 files)
1..2000 | ForEach-Object { [System.IO.File]::WriteAllText((Join-Path $TestRoot "burst_$_.tmp"), "x") }

Write-Host "Validation workload finished. Inspect $SqliteDb tables (events, alerts, monitoring_gaps) for STATUS_ACCESS_DENIED, ADS, Junction, and gap recovery."
