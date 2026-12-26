# Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
# Licensed under the Business Source License 1.1 (BSL-1.1).
# See LICENSE file in the repository root for full terms.
#
# Runs deploy.bat, install.cmd, drill.bat and uninstall.cmd as a user would, in
# Windows PowerShell 5.1. The VPS is played by small programs named ssh.exe and
# scp.exe, and so is pqn-bridge.exe, so nothing leaves this machine. The real
# programs have their own tests. For throwaway machines: it installs for real.

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$work = Join-Path ([IO.Path]::GetTempPath()) "PostQNet test $PID"   # with spaces, as users have them
$kit = Join-Path $work 'PostQNet'
$fake = Join-Path $work 'fake'
$log = Join-Path $work 'calls.txt'
New-Item -ItemType Directory -Force $fake, "$kit\server\site", "$kit\windows\extension", "$kit\website\download", "$kit\drill" | Out-Null

$global:failed = 0
$global:code = 0
function Check($what, $good) {
    if ($good) { Write-Host "ok    $what" } else { Write-Host "FAIL  $what" -ForegroundColor Red; $global:failed++ }
}
# A user's double-click, with the answers typed on the keyboard (then Enter, as often as asked).
function Run($file, [string[]]$answers, [string[]]$options) {
    $typed = Join-Path $work 'typed.txt'
    [IO.File]::WriteAllText($typed, ((@($answers) + @('') * 20) -join "`r`n"))
    $start = @{ FilePath = $file; RedirectStandardInput = $typed; RedirectStandardOutput = "$work\said.txt"; RedirectStandardError = "$work\erred.txt"; NoNewWindow = $true; PassThru = $true }
    if ($options) { $start.ArgumentList = $options }
    $p = Start-Process @start
    $null = $p.Handle   # without this, 5.1 forgets the exit code
    if (-not $p.WaitForExit(120000)) { $p.Kill(); Write-Host 'it did not end within two minutes' }
    $p.WaitForExit()
    $global:code = $p.ExitCode
    $text = [IO.File]::ReadAllText("$work\said.txt") + [IO.File]::ReadAllText("$work\erred.txt")
    Write-Host "--- $(Split-Path -Leaf $file) $options (exit $global:code)"
    Write-Host $text
    $text
}

Add-Type -OutputAssembly "$fake\ssh.exe" -OutputType ConsoleApplication -TypeDefinition @'
using System;
using System.Diagnostics;
using System.IO;
using System.Reflection;
class Fake {
    static string Dir = Path.GetDirectoryName(Environment.GetEnvironmentVariable("FAKE_LOG"));
    const string Cert = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const string Mitm = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const string KeyFile = "{\n  \"v\": 1,\n  \"origin\": \"postqnet.pages.dev\",\n  \"edge\": {\n    \"addrs\": [\n      \"203.0.113.10:443\",\n      \"[2001:db8::1]:443\"\n    ],\n    \"path\": \"/pqn/1\",\n    \"cert_sha256\": \"" + Cert + "\"\n  },\n  \"keys\": [\n    {\n      \"suite\": \"01\",\n      \"kem\": \"ab+/cd==\"\n    }\n  ]\n}\n";
    static bool Has(string f) { return File.Exists(Path.Combine(Dir, f)); }
    static int Main(string[] a) {
        string me = Path.GetFileNameWithoutExtension(Assembly.GetExecutingAssembly().Location).ToLowerInvariant();
        File.AppendAllText(Environment.GetEnvironmentVariable("FAKE_LOG"), me + " " + string.Join(" | ", a) + "\n");
        string last = a.Length > 0 ? a[a.Length - 1] : "";
        if (me == "pqn-bridge") return Bridge(a);
        if (me == "scp") {
            if (last.StartsWith("root@")) {
                foreach (string f in a) if (f.Contains(":\\") && !File.Exists(f) && !Directory.Exists(f)) { Console.WriteLine("scp: no such file: " + f); return 1; }
                return 0;
            }
            File.WriteAllText(last, KeyFile);
            return 0;
        }
        if (last.Contains("authorized_keys")) {
            // What the VPS does with it, in the bash that comes with Git.
            var i = new ProcessStartInfo(@"C:\Program Files\Git\bin\bash.exe", "-c \"" + last + "\"") { UseShellExecute = false, RedirectStandardInput = true };
            i.EnvironmentVariables["HOME"] = Path.Combine(Dir, "vps");
            var p = Process.Start(i);
            byte[] sent = All(Console.OpenStandardInput());
            p.StandardInput.BaseStream.Write(sent, 0, sent.Length);
            p.StandardInput.Close();
            p.WaitForExit();
            File.WriteAllText(Path.Combine(Dir, "key-sent"), BitConverter.ToString(sent, 0, 8));
            return p.ExitCode;
        }
        if (last == "true") return Has("key-sent") ? 0 : 255;
        if (last == "uname -sm") Console.WriteLine("Linux x86_64");
        if (last.Contains("vps-setup.sh")) Console.WriteLine("OK: services running on UDP 443 (they start again after a reboot)");
        if (last.EndsWith("drill.sh start")) Console.WriteLine("OK: an interceptor is running on the VPS, on UDP port 8443, for two hours at most\nHASH=" + Mitm);
        if (last.EndsWith("drill.sh stop")) Console.WriteLine("OK: the interceptor is stopped, and the VPS has closed UDP port 8443 again");
        if (last.EndsWith("drill.sh log")) Console.WriteLine("pqn-edge: INTERCEPTION (E103) from 203.0.113.10:5: the visitor was given another certificate\npqn-edge: report {\"event\":\"interception\"}");
        return 0;
    }
    static byte[] All(Stream s) { var m = new MemoryStream(); s.CopyTo(m); return m.ToArray(); }
    static int Bridge(string[] a) {
        string t = File.ReadAllText(a[1]);
        if (!t.Contains(":8443")) { Console.WriteLine("OK: reached 203.0.113.10:443 in 25 ms"); return 0; }
        File.WriteAllText(Path.Combine(Dir, "altered-copy.json"), t);
        // Closed at first, as if the provider's firewall were in the way.
        if (!Has("opened")) { File.WriteAllText(Path.Combine(Dir, "opened"), ""); Console.WriteLine("PROBLEM: PQN-E104 UDP_BLOCKED: blocked"); return 1; }
        Console.WriteLine("PROBLEM: PQN-E103 OUTER_INTERCEPTED: intercepted");
        return 1;
    }
}
'@
Copy-Item "$fake\ssh.exe" "$fake\scp.exe"
$env:FAKE_LOG = $log
$env:PATH = "$fake;$env:PATH"
$env:APPDATA = Join-Path $work 'AppData Roaming'
$env:LOCALAPPDATA = Join-Path $work 'AppData Local'
$env:USERPROFILE = Join-Path $work 'home'
New-Item -ItemType Directory -Force $env:APPDATA, $env:LOCALAPPDATA, $env:USERPROFILE, "$work\vps\.ssh" | Out-Null
# A key that is there already, without a line end, as some providers leave it.
[IO.File]::WriteAllText("$work\vps\.ssh\authorized_keys", 'ssh-rsa AAAA old')

Copy-Item "$root\deploy\server\*" "$kit\server"
Copy-Item "$root\deploy\windows\*" "$kit\windows"
Copy-Item "$root\deploy\drill\*" "$kit\drill"
Copy-Item "$root\extension\*" "$kit\windows\extension" -Recurse
Copy-Item "$root\website\*" "$kit\website"  -Recurse -Force
Copy-Item "$fake\ssh.exe" "$kit\windows\pqn-bridge.exe"
Copy-Item "$fake\ssh.exe" "$kit\windows\pqn-host.exe"
foreach ($f in "$kit\server\pqn-edge", "$kit\server\site\index.html", "$kit\drill\pqn-bench", "$kit\website\download\big.zip") { Set-Content $f 'x' }
$sums = foreach ($f in 'pqn-bridge.exe', 'pqn-host.exe', 'extension/manifest.json') { "$((Get-FileHash "$kit\windows\$f" -Algorithm SHA256).Hash.ToLowerInvariant())  $f" }
Set-Content "$kit\windows\SHA256SUMS" $sums

Write-Host "PowerShell $($PSVersionTable.PSVersion) on $([Environment]::OSVersion.VersionString)"

# --- the drill before anything is set up
$t = Run "$kit\drill\drill.bat" @()
Check 'drill.bat asks for deploy.bat first' ($global:code -eq 1 -and $t -match 'not set up from this folder yet')

# --- the server
$t = Run "$kit\server\deploy.bat" @('not an address!')
Check 'deploy.bat refuses a wrong address' ($global:code -eq 1 -and $t -match 'is not an IP address or a server name')
$t = Run "$kit\server\deploy.bat" @('203.0.113.10', '', '')
Check 'deploy.bat finishes' ($global:code -eq 0 -and $t -match 'OK: The server is ready\.')
Check 'it says where it runs' ($t -match 'This runs on your Windows PC')
$pub = [IO.File]::ReadAllText("$env:USERPROFILE\.ssh\id_ed25519.pub").Trim()
$there = @([IO.File]::ReadAllText("$work\vps\.ssh\authorized_keys") -split "`n" | Where-Object { $_ })
Write-Host "the pipe to ssh.exe began with $([IO.File]::ReadAllText("$work\key-sent"))"
Check 'the VPS has this PC''s public key on a line of its own' ($there.Count -eq 2 -and $there[0] -ceq 'ssh-rsa AAAA old' -and $there[1] -ceq $pub)
Check 'the key file is saved, also under its plain name' ((Test-Path "$kit\website\.well-known\pqn.json") -and (Test-Path "$kit\website\pqn.json"))
Check 'the answers are remembered' ((@(Get-Content "$env:APPDATA\PostQNet\server.txt") -join ',') -ceq '203.0.113.10,root,postqnet.pages.dev')
$calls = [IO.File]::ReadAllText($log)
Check 'the setup on the VPS gets the site and the address' ($calls -match 'vps-setup\.sh --origin postqnet\.pages\.dev --host 203\.0\.113\.10')
$t = Run "$kit\server\deploy.bat" @()
Check 'a second time, Enter is enough' ($global:code -eq 0 -and $t -match 'OK: The server is ready\.')

# --- the drill
$t = Run "$kit\drill\drill.bat" @()
Check 'drill.bat waits for the firewall and finds E103' ($global:code -eq 0 -and $t -match 'NOT YET' -and $t -match 'OK: your PC noticed: PQN-E103')
Check 'it shows the server''s report' ($t -match 'OK: your server was told, too' -and $t -match '"event":"interception"')
$a = [IO.File]::ReadAllText("$work\altered-copy.json") | ConvertFrom-Json
Check 'the altered key file names the interceptor and nothing else changed' ($a.edge.addrs.Count -eq 1 -and $a.edge.addrs[0] -ceq '203.0.113.10:8443' -and $a.edge.cert_sha256 -ceq ('b' * 64) -and $a.origin -ceq 'postqnet.pages.dev' -and $a.keys[0].kem -ceq 'ab+/cd==' -and $a.v -eq 1)
Check 'nothing altered stays behind' (-not (Test-Path "$kit\drill\altered.json") -and -not (Test-Path "$kit\drill\website-mitm"))
Check 'the interceptor was stopped' ([IO.File]::ReadAllText($log) -match 'drill\.sh stop')
$t = Run "$kit\drill\drill.bat" @() @('-Stop')
Check 'drill.bat -Stop' ($global:code -eq 0 -and $t -match 'the interceptor is stopped')

# --- this PC
$t = Run "$kit\windows\install.cmd" @()
$home_ = "$env:LOCALAPPDATA\PostQNet"
Check 'install.cmd finishes' ($global:code -eq 0 -and $t -match 'OK: Chrome and Edge know where to find it' -and $t -match 'Load unpacked')
Check 'programs and extension are in place' ((Test-Path "$home_\bin\pqn-host.exe") -and (Test-Path "$home_\bin\pqn-bridge.exe") -and (Test-Path "$home_\extension\manifest.json"))
$host_ = Get-Content "$home_\com.postqnet.host.json" -Raw | ConvertFrom-Json
Check 'the browser finds the program' ($host_.path -ceq "$home_\bin\pqn-host.exe" -and $host_.allowed_origins[0] -ceq "chrome-extension://$((Get-Content "$root\extension\ID").Trim())/")
foreach ($k in 'Google\Chrome', 'Microsoft\Edge') { Check "registry: $k" ((Get-Item "HKCU:\Software\$k\NativeMessagingHosts\com.postqnet.host").GetValue('') -ceq "$home_\com.postqnet.host.json") }
Add-Content "$kit\windows\extension\manifest.json" ' '
$t = Run "$kit\windows\install.cmd" @()
Check 'a changed file is refused' ($global:code -eq 1 -and $t -match 'manifest\.json is damaged or was changed')
$t = Run "$kit\windows\uninstall.cmd" @()
Check 'uninstall.cmd removes it' ($global:code -eq 0 -and -not (Test-Path "$home_\bin") -and -not (Test-Path 'HKCU:\Software\Google\Chrome\NativeMessagingHosts\com.postqnet.host'))
$t = Run "$kit\server\deploy.bat" @() @('-Uninstall')
Check 'deploy.bat -Uninstall' ($global:code -eq 0 -and [IO.File]::ReadAllText($log) -match 'vps-setup\.sh --uninstall')

Remove-Item $work -Recurse -Force -ErrorAction SilentlyContinue
if ($global:failed) { Write-Host "$global:failed failed" -ForegroundColor Red; exit 1 }
Write-Host 'all passed'
