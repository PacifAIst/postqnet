# Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
# Licensed under the Business Source License 1.1 (BSL-1.1).
# See LICENSE file in the repository root for full terms.
#
# Sets up the PostQNet server on your VPS. Double-click deploy.bat (it runs
# this). It logs in over SSH, installs the server and the demo site, brings the
# public key file back into the website folder, and tests the tunnel from here.
# Running it again updates the server and keeps its keys.
#
#   deploy.bat              set up or update
#   deploy.bat -Uninstall   remove PostQNet from the VPS

param([switch]$Uninstall)

# Not 'Stop': in Windows PowerShell 5.1 that turns anything ssh.exe writes to
# its error output into a crash. Every result is checked instead.
$ErrorActionPreference = 'Continue'
try { [Console]::OutputEncoding = [Text.Encoding]::UTF8 } catch { }
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$cfgDir = Join-Path $env:APPDATA 'PostQNet'
$cfg = Join-Path $cfgDir 'server.txt'

function Ok($m) { Write-Host "OK: $m" -ForegroundColor Green }
function Say($m) { Write-Host $m }
function Fail($m, $fix) {
    Write-Host "PROBLEM: $m" -ForegroundColor Red
    if ($fix) { Write-Host "What to do: $fix" -ForegroundColor Yellow }
    Read-Host 'Press Enter to close' | Out-Null
    exit 1
}
function Ask($question, $default) {
    if ($default) { $question += " [$default]" }
    $in = Read-Host $question
    if ($in) { $in.Trim() } else { $default }
}

Say 'PostQNet: setting up the server on your VPS'
Say 'This runs on your Windows PC and logs in to your VPS by itself. There is nothing to run on the VPS.'
Say ''

if (-not (Get-Command ssh.exe -ErrorAction SilentlyContinue) -or -not (Get-Command scp.exe -ErrorAction SilentlyContinue)) {
    Fail 'The OpenSSH client is missing.' 'Settings > Apps > Optional features > Add a feature > "OpenSSH Client", then run deploy.bat again.'
}
foreach ($f in 'pqn-edge', 'vps-setup.sh', 'site\index.html') {
    if (-not (Test-Path (Join-Path $here $f))) { Fail "This folder is incomplete: $f is missing." 'Unzip the whole download again and run deploy.bat from it.' }
}

# --- where to
$saved = if (Test-Path $cfg) { @(Get-Content $cfg) } else { @() }
$vps = Ask 'Your VPS address (its IP address or name)' $(if ($saved.Count -ge 1) { $saved[0] } else { '' })
if ($vps -notmatch '^[A-Za-z0-9][A-Za-z0-9.:-]*$') { Fail "'$vps' is not an IP address or a server name." 'Type only the address, for example 203.0.113.10 (no user name, no @).' }
$user = Ask 'Login user on the VPS' $(if ($saved.Count -ge 2) { $saved[1] } else { 'root' })
if ($user -cnotmatch '^[a-z_][a-z0-9_.-]{0,31}$') { Fail 'That does not look like a user name.' 'Type root, or the user name your VPS provider gave you. SSH asks for the password later.' }
$origin = 'postqnet.pages.dev'
if (-not $Uninstall) {
    $origin = Ask 'Address of the website on Cloudflare Pages' $(if ($saved.Count -ge 3) { $saved[2] } else { $origin })
    if ($origin -cnotmatch '^[a-z0-9-]+(\.[a-z0-9-]+)+$') { Fail "'$origin' is not a website address." 'Type only the name, for example postqnet.pages.dev (no https://).' }
}
$target = "$user@$vps"

# --- a login without a password
$sshDir = Join-Path $env:USERPROFILE '.ssh'
$key = Join-Path $sshDir 'id_ed25519'
if (-not (Test-Path $key)) {
    New-Item -ItemType Directory -Force $sshDir | Out-Null
    & ssh-keygen.exe -q -t ed25519 -N '""' -f $key
    if ($LASTEXITCODE -ne 0) { Fail 'Could not create an SSH key.' 'Run deploy.bat again.' }
    Ok 'SSH key created for this PC'
}
$opts = @('-o', 'StrictHostKeyChecking=accept-new', '-o', 'ConnectTimeout=10')
& ssh.exe @opts -o BatchMode=yes $target 'true' 2>$null
if ($LASTEXITCODE -ne 0) {
    Say "Installing this PC's key on the VPS. Type the VPS password when asked (only this once; nothing appears while you type)."
    # PowerShell sends CRLF, and on a PC set to UTF-8 three more bytes in front.
    # The other side takes only the key itself, on a line of its own. Single
    # quotes only: Windows PowerShell 5.1 mangles double quotes in arguments.
    Get-Content "$key.pub" | & ssh.exe @opts $target 'umask 077; mkdir -p ~/.ssh && (echo; tr -d ''\r'' | grep -ao ''ssh-ed25519 .*'') >> ~/.ssh/authorized_keys'
    & ssh.exe @opts -o BatchMode=yes $target 'true' 2>$null
    if ($LASTEXITCODE -ne 0) { Fail "The login to $target does not work." "Check address, user and password, and that SSH (port 22) is open. Some VPS allow only keys: add the key in $key.pub in your provider's panel." }
}
Ok "SSH login to $target works"
$sudo = ''
if ($user -ne 'root') {
    & ssh.exe @opts -o BatchMode=yes $target 'sudo -n true' 2>$null
    if ($LASTEXITCODE -ne 0) { Fail "$user cannot use sudo without a password." 'Log in as root, or allow passwordless sudo for this user.' }
    $sudo = 'sudo '
}

$up = '/tmp/postqnet-upload'
if ($Uninstall) {
    & ssh.exe @opts $target "rm -rf $up; mkdir -p $up"
    & scp.exe @opts -q (Join-Path $here 'vps-setup.sh') "${target}:$up/"
    & ssh.exe @opts $target "${sudo}bash $up/vps-setup.sh --uninstall; rc=`$?; rm -rf $up; exit `$rc"
    if ($LASTEXITCODE -ne 0) { Fail 'Removing PostQNet from the VPS failed (see above).' '' }
    Read-Host 'Press Enter to close' | Out-Null
    exit 0
}

# --- copy and install
$arch = (& ssh.exe @opts -o BatchMode=yes $target 'uname -sm' | Out-String).Trim()
if ($arch -notmatch '^Linux (x86_64|amd64)$') { Fail "The VPS runs '$arch'. This download is for Linux on x86-64." 'Build pqn-edge from source for that system (see docs/BUILD.md).' }
Say 'Copying PostQNet to the VPS...'
& ssh.exe @opts $target "rm -rf $up; mkdir -p $up"
& scp.exe @opts -q -r (Join-Path $here 'pqn-edge') (Join-Path $here 'vps-setup.sh') (Join-Path $here 'site') "${target}:$up/"
if ($LASTEXITCODE -ne 0) { Fail 'Copying the files to the VPS failed.' 'Check that the VPS has free disk space, then run deploy.bat again.' }
& ssh.exe @opts $target "${sudo}bash $up/vps-setup.sh --origin $origin --host $vps"
if ($LASTEXITCODE -ne 0) { Fail 'The setup on the VPS did not finish (the reason is above).' '' }

# --- the public key file
$web = Join-Path (Split-Path -Parent $here) 'website\.well-known'
if (-not (Test-Path $web)) { New-Item -ItemType Directory -Force $web | Out-Null }
$file = Join-Path $web 'pqn.json'
& scp.exe @opts -q "${target}:$up/pqn.json" $file
if ($LASTEXITCODE -ne 0) { Fail 'The public key file could not be fetched from the VPS.' 'Run deploy.bat again.' }
& ssh.exe @opts $target "rm -rf $up"
# Again under a plain name, in case the upload leaves out the dot folder
# (website\_redirects serves it at the right address).
Copy-Item -Path $file -Destination (Join-Path (Split-Path -Parent $here) 'website\pqn.json') -Force
Ok "public key file saved in $file"
New-Item -ItemType Directory -Force $cfgDir | Out-Null
Set-Content -Path $cfg -Value @($vps, $user, $origin)

# --- does it work from here?
$bridge = Join-Path (Split-Path -Parent $here) 'windows\pqn-bridge.exe'
if (Test-Path $bridge) {
    Say ''
    Say 'Testing the tunnel from this PC...'
    # If the program cannot start, the old exit code would stay and look fine.
    $global:LASTEXITCODE = -1
    try { & $bridge check $file } catch { }
    if ($LASTEXITCODE -eq -1) {
        Fail 'The server runs, but the test program could not start on this PC.' 'An antivirus program may have blocked windows\pqn-bridge.exe. Allow it, then run deploy.bat again.'
    }
    if ($LASTEXITCODE -ne 0) {
        Fail 'The server runs, but the tunnel test failed (the reason is above).' 'Most often a firewall is in the way: allow UDP port 443 in the web panel of your VPS provider, then run deploy.bat again.'
    }
} else {
    Say ''
    Say 'NOTE: windows\pqn-bridge.exe is missing, so the tunnel was not tested. An antivirus program may have removed it.'
}

Say ''
Ok 'The server is ready.'
Say ''
Say 'Next: put the "website" folder on Cloudflare Pages (START-HERE.md, step 2).'
Say 'The key file in it is public. It contains the IP address of your VPS, so browsers can find the server.'
Read-Host 'Press Enter to close' | Out-Null
