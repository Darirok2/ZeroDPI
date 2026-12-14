param(
    [string]$Version = "v1.0.0",
    [switch]$Offline,
    [switch]$AllowMissingWinDivert
)

$ErrorActionPreference = "Stop"
$env:Path = "$env:USERPROFILE\.cargo\bin;" + $env:Path

$offlineFlag = @()
if ($Offline) {
    $offlineFlag = @("--offline")
}

Write-Host "[1/5] Building ZeroDPI workspace binaries..." -ForegroundColor Cyan
cargo build @offlineFlag --release --workspace --locked
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$distRoot = Join-Path $PSScriptRoot "dist"
$portableDir = Join-Path $distRoot "ZeroDPI"
if (Test-Path $portableDir) { Remove-Item -Recurse -Force $portableDir }
New-Item -ItemType Directory -Force -Path $portableDir | Out-Null

$hasWinDivert = (Test-Path "bin\WinDivert.dll") -and (Test-Path "bin\WinDivert64.sys")
if (-not $hasWinDivert -and -not $AllowMissingWinDivert) {
    throw "Missing bin\WinDivert.dll or bin\WinDivert64.sys (pass -AllowMissingWinDivert to bypass in dev)"
}

Copy-Item "target\release\zerodpi.exe" (Join-Path $portableDir "zerodpi.exe") -Force
Copy-Item "target\release\zerodpi-gui.exe" (Join-Path $portableDir "zerodpi-gui.exe") -Force
Copy-Item "target\release\zerodpi-tray.exe" (Join-Path $portableDir "zerodpi-tray.exe") -Force
Copy-Item "ZeroDPI.bat" (Join-Path $portableDir "ZeroDPI.bat") -Force
Copy-Item "ZeroDPI-GUI.bat" (Join-Path $portableDir "ZeroDPI-GUI.bat") -Force
Copy-Item "assets\brand\zerodpi.ico" (Join-Path $portableDir "zerodpi.ico") -Force
Copy-Item -Recurse -Force "extensions\browser" (Join-Path $portableDir "extensions\browser")
Copy-Item "README.md" (Join-Path $portableDir "README.md") -Force
Copy-Item "CHANGELOG.md" (Join-Path $portableDir "CHANGELOG.md") -Force
Copy-Item "targets.yaml" (Join-Path $portableDir "targets.yaml") -Force
Copy-Item "hub.txt" (Join-Path $portableDir "hub.txt") -Force
Copy-Item "config.example.yaml" (Join-Path $portableDir "config.yaml") -Force

if ($hasWinDivert) {
    New-Item -ItemType Directory -Force -Path (Join-Path $portableDir "bin") | Out-Null
    Copy-Item "bin\WinDivert.dll" (Join-Path $portableDir "bin\WinDivert.dll") -Force
    Copy-Item "bin\WinDivert64.sys" (Join-Path $portableDir "bin\WinDivert64.sys") -Force
}

Write-Host "[2/5] Creating Portable ZIPs (GUI + CLI-only)..." -ForegroundColor Cyan
$portableZip = Join-Path $distRoot "ZeroDPI-$Version-win64-portable.zip"
Compress-Archive -Path $portableDir -DestinationPath $portableZip -Force

$cliDir = Join-Path $distRoot "ZeroDPI-CLI"
if (Test-Path $cliDir) { Remove-Item -Recurse -Force $cliDir }
New-Item -ItemType Directory -Force -Path $cliDir | Out-Null
Copy-Item "target\release\zerodpi.exe" (Join-Path $cliDir "zerodpi.exe") -Force
Copy-Item "ZeroDPI.bat" (Join-Path $cliDir "ZeroDPI.bat") -Force
Copy-Item "README.md" (Join-Path $cliDir "README.md") -Force
Copy-Item "CHANGELOG.md" (Join-Path $cliDir "CHANGELOG.md") -Force
Copy-Item "targets.yaml" (Join-Path $cliDir "targets.yaml") -Force
Copy-Item "hub.txt" (Join-Path $cliDir "hub.txt") -Force
Copy-Item "config.example.yaml" (Join-Path $cliDir "config.yaml") -Force
if ($hasWinDivert) {
    New-Item -ItemType Directory -Force -Path (Join-Path $cliDir "bin") | Out-Null
    Copy-Item "bin\WinDivert.dll" (Join-Path $cliDir "bin\WinDivert.dll") -Force
    Copy-Item "bin\WinDivert64.sys" (Join-Path $cliDir "bin\WinDivert64.sys") -Force
}
$cliZip = Join-Path $distRoot "ZeroDPI-$Version-win64-cli-portable.zip"
Compress-Archive -Path $cliDir -DestinationPath $cliZip -Force

Write-Host "[3/5] Packing ZDPAK1 payload..." -ForegroundColor Cyan
$payloadDir = Join-Path $PSScriptRoot "installer\payload"
New-Item -ItemType Directory -Force -Path $payloadDir | Out-Null
$payloadPath = Join-Path $payloadDir "payload.zdpak"
cargo run @offlineFlag --manifest-path "installer\src-tauri\Cargo.toml" --release --locked --bin packager -- --input $portableDir --output $payloadPath
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "[4/5] Building standalone Tactical Deck Setup EXE..." -ForegroundColor Cyan
cargo build @offlineFlag --manifest-path "installer\src-tauri\Cargo.toml" --release --locked --bin zerodpi-setup --features embedded-payload
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$setupExe = Join-Path $distRoot "ZeroDPI-Setup-$Version-win64.exe"
Copy-Item "installer\src-tauri\target\release\zerodpi-setup.exe" $setupExe -Force
$standaloneExe = Join-Path $distRoot "zerodpi.exe"
Copy-Item "target\release\zerodpi.exe" $standaloneExe -Force

Write-Host "[5/5] Generating SHA256SUMS.txt..." -ForegroundColor Cyan
$sumsPath = Join-Path $distRoot "SHA256SUMS.txt"
$hashes = @($setupExe, $portableZip, $cliZip, $standaloneExe) | ForEach-Object {
    $h = (Get-FileHash $_ -Algorithm SHA256).Hash.ToLowerInvariant()
    $name = Split-Path $_ -Leaf
    "$h  $name"
}
[System.IO.File]::WriteAllLines($sumsPath, [string[]]$hashes, (New-Object System.Text.UTF8Encoding($false)))

Write-Host "Release artifacts ready in ${distRoot}:" -ForegroundColor Green
Get-Item $setupExe, $portableZip, $cliZip, $standaloneExe, $sumsPath | Select-Object Name, Length | Format-Table -AutoSize
