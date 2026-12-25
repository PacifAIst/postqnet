# Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
# Licensed under the Business Source License 1.1 (BSL-1.1).
# See LICENSE file in the repository root for full terms.
#
# Installs PostQNet for the current Windows user, without administrator rights:
#   - the programs and the extension go to %LOCALAPPDATA%\PostQNet
#   - Chrome, Edge and Chromium learn where the local program is
# Running it again updates everything. "-Uninstall" takes it all away.

param([switch]$Uninstall)

$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$home_ = Join-Path $env:LOCALAPPDATA 'PostQNet'
$bin = Join-Path $home_ 'bin'
$extension = Join-Path $home_ 'extension'
$manifest = Join-Path $home_ 'com.postqnet.host.json'
$keys = 'Google\Chrome', 'Microsoft\Edge', 'Chromium' | ForEach-Object { "HKCU:\Software\$_\NativeMessagingHosts\com.postqnet.host" }

function Ok($m) { Write-Host "OK: $m" -ForegroundColor Green }
function Fail($m, $fix) {
    Write-Host "PROBLEM: $m" -ForegroundColor Red
    Write-Host "What to do: $fix" -ForegroundColor Yellow
    Read-Host 'Press Enter to close' | Out-Null
    exit 1
}

# Our own programs, if a browser is using them right now. They hold no state:
# the next pqn:// link starts them again.
function Stop-Ours {
    Get-Process -Name 'pqn-host', 'pqn-bridge' -ErrorAction SilentlyContinue |
        Where-Object { $_.Path -and $_.Path.StartsWith($bin, [StringComparison]::OrdinalIgnoreCase) } |
        Stop-Process -Force -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 300
}

if ($Uninstall) {
    Stop-Ours
    foreach ($k in $keys) { Remove-Item -Path $k -Recurse -Force -ErrorAction SilentlyContinue }
    foreach ($p in $bin, $extension, $manifest) { Remove-Item -Path $p -Recurse -Force -ErrorAction SilentlyContinue }
    Ok 'PostQNet is removed.'
    Write-Host "Your keys and the identities of the sites you visited are still in $home_\profiles."
    Write-Host 'Delete that folder too if you will not use PostQNet again, and remove the extension in the browser.'
    Read-Host 'Press Enter to close' | Out-Null
    exit 0
}

Write-Host 'Installing PostQNet for this Windows user'
Write-Host ''

foreach ($f in 'pqn-host.exe', 'pqn-bridge.exe', 'extension\manifest.json') {
    if (-not (Test-Path (Join-Path $here $f))) {
        Fail "This folder is incomplete: $f is missing." 'Unzip the whole download (right-click, Extract All) and run install.cmd from the unzipped folder.'
    }
}
if (-not [Environment]::Is64BitOperatingSystem) { Fail 'PostQNet needs 64-bit Windows.' 'Use a PC with 64-bit Windows 10 or 11.' }

# The checksums that came with the download.
$sums = Join-Path $here 'SHA256SUMS'
if (Test-Path $sums) {
    foreach ($line in Get-Content $sums) {
        if ($line -match '^([0-9a-f]{64})  (.+)$') {
            $file = Join-Path $here ($Matches[2] -replace '/', '\')
            $want = $Matches[1]
            if (-not (Test-Path $file) -or (Get-FileHash -Algorithm SHA256 -Path $file).Hash -ne $want) {
                Fail "$($Matches[2]) is damaged or was changed." 'Download PostQNet again.'
            }
        }
    }
    Ok 'all files are intact'
}

try {
    Stop-Ours
    New-Item -ItemType Directory -Force -Path $bin | Out-Null
    foreach ($f in 'pqn-host.exe', 'pqn-bridge.exe') {
        Copy-Item -Path (Join-Path $here $f) -Destination $bin -Force
        # The browser starts these two. With the "downloaded from the
        # internet" mark, Windows could refuse that without a word.
        Unblock-File -Path (Join-Path $bin $f)
    }
    if (Test-Path $extension) { Remove-Item -Path $extension -Recurse -Force }
    Copy-Item -Path (Join-Path $here 'extension') -Destination $extension -Recurse -Force
} catch {
    Fail "The files could not be copied to $home_ ($($_.Exception.Message))." 'Close all windows of Chrome and Edge, then run install.cmd again.'
}
Ok "programs installed in $home_"

# Only our own extension may talk to the program.
$id = (Get-Content (Join-Path $here 'extension\ID')).Trim()
$json = [ordered]@{
    name            = 'com.postqnet.host'
    description     = 'PostQNet'
    path            = Join-Path $bin 'pqn-host.exe'
    type            = 'stdio'
    allowed_origins = @("chrome-extension://$id/")
} | ConvertTo-Json
[IO.File]::WriteAllText($manifest, $json, (New-Object Text.UTF8Encoding $false))
foreach ($k in $keys) {
    New-Item -Path $k -Force | Out-Null
    Set-Item -Path $k -Value $manifest
}
Ok 'Chrome and Edge know where to find it'

try { Set-Clipboard -Value $extension } catch { }
Write-Host ''
Write-Host 'One step is left, in the browser:' -ForegroundColor Cyan
Write-Host '  1. Open chrome://extensions   (in Edge: edge://extensions)'
Write-Host '  2. Switch on "Developer mode"'
Write-Host '  3. Choose "Load unpacked" and pick this folder (its path is in your clipboard):'
Write-Host "     $extension" -ForegroundColor Cyan
Write-Host 'If PostQNet is already in that list, click its reload arrow instead.'
Write-Host ''
Write-Host 'Then open https://postqnet.pages.dev and click the sign.'
Write-Host ''
Write-Host 'Free in production for up to 5 users (see LICENSE.txt). If you like it, you can donate:' -ForegroundColor Green
Write-Host '  https://whydonate.com/en/fundraising/support-100-free-open-source-github-repositories/' -ForegroundColor Green
Write-Host ''
Read-Host 'Press Enter to close' | Out-Null
