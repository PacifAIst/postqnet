# Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
# Licensed under the Business Source License 1.1 (BSL-1.1).
# See LICENSE file in the repository root for full terms.
#
# The interception drill. Double-click drill.bat (it runs this) on your Windows
# PC, after server\deploy.bat has set up your VPS. It starts an interceptor on
# the VPS, lets this PC connect through it with a key file that names it, and
# shows that both ends notice (PQN-E103). Then it stops the interceptor.
#
#   drill.bat                          the drill
#   drill.bat -Site NAME.pages.dev     for another name of the second website
#   drill.bat -Stop                    stop an interceptor that still runs

param([switch]$Stop, [string]$Site = 'postqnet-mitm.pages.dev')

# Not 'Stop': see deploy.ps1. Every result is checked instead.
$ErrorActionPreference = 'Continue'
try { [Console]::OutputEncoding = [Text.Encoding]::UTF8 } catch { }
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$top = Split-Path -Parent $here
$cfg = Join-Path $env:APPDATA 'PostQNet\server.txt'
$key = Join-Path $top 'website\.well-known\pqn.json'
$bridge = Join-Path $top 'windows\pqn-bridge.exe'
$altered = Join-Path $here 'altered.json'
$mitm = Join-Path $here 'website-mitm'
$up = '/tmp/postqnet-drill'

function Ok($m) { Write-Host "OK: $m" -ForegroundColor Green }
function Say($m) { Write-Host $m }
function Fail($m, $fix) {
    Write-Host "PROBLEM: $m" -ForegroundColor Red
    if ($fix) { Write-Host "What to do: $fix" -ForegroundColor Yellow }
    Read-Host 'Press Enter to close' | Out-Null
    exit 1
}
function OnVps($step) { & ssh.exe @opts $target "${sudo}bash $up/drill.sh $step" | Out-String }
function EndDrill {
    Say (OnVps 'stop').Trim()
    & ssh.exe @opts $target "${sudo}rm -rf $up" 2>$null
    # A key file that names an interceptor must not stay around.
    Remove-Item -Path $altered, $mitm -Recurse -Force -ErrorAction SilentlyContinue
}
function SaveJson($data, $path) {
    [IO.File]::WriteAllText($path, ($data | ConvertTo-Json -Depth 10), (New-Object Text.UTF8Encoding $false))
}

Say 'PostQNet: the interception drill (PQN-E103)'
Say 'This runs on your Windows PC and logs in to your VPS by itself. There is nothing to type on the VPS.'
Say ''

foreach ($f in 'drill\pqn-bench', 'drill\drill.sh', 'windows\pqn-bridge.exe') {
    if (-not (Test-Path (Join-Path $top $f))) { Fail "This folder is incomplete: $f is missing." 'Unzip the whole download again. An antivirus program may also have removed the file.' }
}
$saved = if (Test-Path $cfg) { @(Get-Content $cfg) } else { @() }
if ($saved.Count -lt 2 -or -not (Test-Path $key)) { Fail 'Your server is not set up from this folder yet.' 'Double-click server\deploy.bat in this same folder first.' }
$target = "$($saved[1])@$($saved[0])"
$sudo = if ($saved[1] -eq 'root') { '' } else { 'sudo ' }
$opts = @('-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=accept-new', '-o', 'ConnectTimeout=10')
& ssh.exe @opts $target 'true' 2>$null
if ($LASTEXITCODE -ne 0) { Fail "The login to $target does not work." 'Run server\deploy.bat again. It sets up the login.' }

& ssh.exe @opts $target "rm -rf $up; mkdir -p $up"
& scp.exe @opts -q (Join-Path $here 'pqn-bench') (Join-Path $here 'drill.sh') "${target}:$up/"
if ($LASTEXITCODE -ne 0) { Fail 'Copying the drill to the VPS failed.' 'Check that the VPS has free disk space, then run drill.bat again.' }
if ($Stop) {
    EndDrill
    Read-Host 'Press Enter to close' | Out-Null
    exit 0
}

# --- first without an interceptor, so that the drill means something
Say '1. The normal connection, without an interceptor:'
$said = & $bridge check $key | Out-String
if ($LASTEXITCODE -ne 0) {
    Say $said
    Fail 'The normal connection does not work, so the drill would show nothing.' 'Run server\deploy.bat again and follow what it says.'
}
Ok 'it works'

# --- the interceptor, and a key file that names it
Say ''
Say '2. The same connection, with an interceptor in between:'
$started = OnVps 'start'
if ($started -match 'HASH=([0-9a-f]{64})') { $hash = $Matches[1] } else {
    Say $started
    EndDrill
    Fail 'The interceptor did not start on the VPS (the reason is above).' ''
}
Say ($started -replace 'HASH=[0-9a-f]{64}', '').Trim()
$data = [IO.File]::ReadAllText($key) | ConvertFrom-Json
$v4 = @($data.edge.addrs | Where-Object { $_ -notmatch '^\[' })
if ($v4.Count -eq 0) {
    EndDrill
    Fail 'The drill needs a VPS with an IPv4 address.' ''
}
$data.edge.addrs = @($v4[0] -replace ':\d+$', ':8443')
$data.edge.cert_sha256 = $hash
SaveJson $data $altered
while ($true) {
    $said = & $bridge check $altered | Out-String
    if ($said -match 'PQN-E103') { break }
    if ($said -notmatch 'PQN-E10[47]') {
        Say $said
        EndDrill
        Fail 'This should have ended with PQN-E103 (what it said instead is above).' 'Send these lines when you report the problem.'
    }
    Write-Host "NOT YET: your PC cannot reach UDP port 8443 on the VPS." -ForegroundColor Yellow
    Say 'Allow UDP port 8443 in the web panel of your VPS provider (its firewall) and wait a minute.'
    if ((Read-Host 'Then press Enter to try again (or type q and Enter to give up)') -eq 'q') {
        EndDrill
        exit 1
    }
}
Ok 'your PC noticed: PQN-E103 OUTER_INTERCEPTED. Not one byte of the site was sent.'
Start-Sleep -Seconds 1
$log = (OnVps 'log').Trim()
if ($log -match 'INTERCEPTION \(E103\)') {
    Ok 'your server was told, too. Its log says:'
    Say $log
} else {
    Write-Host 'PROBLEM: the server''s log has no report of it.' -ForegroundColor Red
}

# --- what a visitor sees, for whoever wants to look
$data.origin = $Site
Remove-Item -Path $mitm -Recurse -Force -ErrorAction SilentlyContinue
Copy-Item -Path (Join-Path $top 'website') -Destination $mitm -Recurse -Force
Remove-Item -Path (Join-Path $mitm 'download') -Recurse -Force -ErrorAction SilentlyContinue
SaveJson $data (Join-Path $mitm '.well-known\pqn.json')
SaveJson $data (Join-Path $mitm 'pqn.json')
Say ''
Say '3. If you like: see what a visitor would see. Leave this window open meanwhile.'
Say "   a. On Cloudflare Pages, create a second project named $($Site -replace '\.pages\.dev$', '') and upload this folder:"
Say "      $mitm"
Say "   b. In the browser, click the PostQNet button in the toolbar, type $Site and choose Open."
Say '      Set the tick, then open it. The page says that your connection is being intercepted.'
Say '   c. Delete that second project on Cloudflare again.'
Say ''
Read-Host 'Press Enter to stop the interceptor and finish the drill (it ends by itself after two hours)' | Out-Null
EndDrill
Say 'If you opened UDP port 8443 in your VPS provider''s panel, close it there again.'
Read-Host 'Press Enter to close' | Out-Null
