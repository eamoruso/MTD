<#
  Exp 3 (binary replacement) for the secfix build. Derived from Exp3 in
  run_experiments.ps1; differences:
    * records repaired / repair_ms, and adds an "attack, then kill child" condition
    * the attack comes at a random point of the 10 s heartbeat, not always 2 s after launch
    * each trial has its own folder; processes are tracked by PID, never by name
    * monotonic clock

  repaired  = the newest lineage record points to a different file than the attacked
              one, and that file exists and matches the recorded SHA-256
  recovered = (attack_kill) the watchdog launched a new child, that process exists,
              its file matches its record, and it then logged "integrity OK"
  All times are measured from just before the attack.
#>
param([int]$Trials = 30, [string]$Bin = "$PSScriptRoot\..\build\polymorphic_av.exe", [string]$Results = "$PSScriptRoot\..\results", [int]$Seed = 20261216)
$ErrorActionPreference = 'Stop'
$Interval = 30; $SettleMs = 2000; $HeartbeatMs = 10000; $TimeoutMs = 15000; $PollMs = 5
# Worst case 2 + 10 + 15 = 27 s after launch, so the scheduled mutation at 30 s cannot pass for a repair.
if (Test-Path "$env:SystemDrive\remove-poly") { throw 'kill switch folder present - refusing to run' }
Remove-Item Env:POLYMORPH_AV_KILL_SWITCH -ErrorAction SilentlyContinue

$Bin = (Resolve-Path $Bin).Path
$Out = "$Results\exp3-secfix-$(Get-Date -Format yyyyMMdd-HHmmss)"; New-Item -ItemType Directory "$Out\logs", "$Out\work" | Out-Null
$Out = (Resolve-Path $Out).Path; $csv = "$Out\exp3_binary_replacement.csv"
$rng = [Random]::new($Seed)
[ordered]@{ bin = $Bin; sha256 = (Get-FileHash $Bin).Hash.ToLower(); trials = $Trials; seed = $Seed; interval_s = $Interval; timeout_ms = $TimeoutMs; started = (Get-Date -Format s) } | ConvertTo-Json | Set-Content "$Out\meta.json"
'trial,attack,condition,attack_delay_ms,attack_applied,repaired,repair_ms,program_repair_ms,recovered,recovery_ms,ready_ms,attacked_file_launched' | Set-Content $csv

function Read-Shared([string]$path) {
  try { $fs = [IO.File]::Open($path, 'Open', 'Read', 'ReadWrite,Delete') } catch { return '' }
  try { [IO.StreamReader]::new($fs).ReadToEnd() } finally { $fs.Dispose() }
}
function Test-Sha([string]$path, [string]$sha) {
  try { $fs = [IO.File]::Open($path, 'Open', 'Read', 'ReadWrite,Delete') } catch { return $false }
  try { [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($fs)) -eq $sha } finally { $fs.Dispose() }
}
function Get-Newest([string]$dir) {
  $l = (Read-Shared "$dir\lineage.log").Split("`n", [StringSplitOptions]::RemoveEmptyEntries)
  if ($l.Count -eq 0) { return $null }
  $f = $l[-1].Split('|'); [pscustomobject]@{ Gen = [int]$f[0]; Sha = $f[3]; Name = Split-Path $f[4] -Leaf }
}
function Get-ChildOf([int]$ppid, [string]$exe) {
  Get-Process -Name ([IO.Path]::GetFileNameWithoutExtension($exe)) -ErrorAction SilentlyContinue | Where-Object { $_.Parent.Id -eq $ppid } | Select-Object -First 1
}

for ($t = 1; $t -le $Trials; $t++) {
  foreach ($cond in 'attack_only', 'attack_kill') {
    foreach ($attack in 'delete', 'rename', 'corrupt') {
      $id = "${cond}_${attack}_t$t"; $d = "$Out\work\$id"; New-Item -ItemType Directory $d | Out-Null
      Copy-Item $Bin "$d\polymorphic_av.exe"; $log = "$Out\logs\$id.log"
      $wd = Start-Process "$d\polymorphic_av.exe" -ArgumentList "--watchdog --scan-dir .\samples --interval $Interval" -WorkingDirectory $d -RedirectStandardOutput $log -RedirectStandardError "$log.err" -WindowStyle Hidden -PassThru
      $child = $null; $new = $null
      try {
        $delay = $SettleMs + $rng.Next(0, $HeartbeatMs); Start-Sleep -Milliseconds $delay
        $n = Get-Newest $d; $target = "$d\$($n.Name)"
        $child = Get-ChildOf $wd.Id 'polymorphic_av.exe'
        if (-not $n -or -not $child) { throw "trial $id did not come up" }

        # Retry (restarting the clock) if Windows briefly refuses the attack itself.
        for ($try = 0; ; $try++) { try {
        $sw = [Diagnostics.Stopwatch]::StartNew()
        switch ($attack) {
          'delete'  { Remove-Item $target -Force }
          'rename'  { Rename-Item $target "$($n.Name).bak" }
          'corrupt' { $fs = [IO.File]::Open($target, 'Open', 'Write'); $b = New-Object byte[] 64; $rng.NextBytes($b); $fs.Write($b, 0, 64); $fs.Close() }
        }
        break } catch { if ($try -ge 20) { throw }; Write-Warning "$id attack retry: $($_.Exception.Message)"; Start-Sleep -Milliseconds 50 } }
        if ($cond -eq 'attack_kill') { Stop-Process -Id $child.Id -Force }
        # Nothing repairs a file within microseconds, but if it did this still reads 1: names never repeat.
        $applied = [int](-not (Test-Sha $target $n.Sha))

        $repair = ''; $recover = ''; $ready = ''; $exe = ''
        while ($sw.ElapsedMilliseconds -lt $TimeoutMs) {
          if ($repair -eq '') {
            $r = Get-Newest $d
            if ($r -and $r.Name -ne $n.Name -and (Test-Sha "$d\$($r.Name)" $r.Sha)) { $repair = $sw.ElapsedMilliseconds }
          }
          if ($cond -eq 'attack_kill' -and $ready -eq '') {
            $l = Read-Shared $log; $m = [regex]::Matches($l, 'launching child: (\S+)')
            if ($m.Count -ge 2) {
              $exe = Split-Path $m[1].Groups[1].Value -Leaf
              if ($recover -eq '') { $new = Get-ChildOf $wd.Id $exe; if ($new) { $recover = $sw.ElapsedMilliseconds } }
              if ($recover -ne '' -and $l.IndexOf('integrity OK', $m[1].Index) -ge 0) {
                $rec = (Read-Shared "$d\lineage.log").Split("`n") | Where-Object { $_.Contains($exe) } | Select-Object -First 1
                if ($rec -and (Test-Sha "$d\$exe" $rec.Split('|')[3])) { $ready = $sw.ElapsedMilliseconds }
              }
            }
          }
          if ($repair -ne '' -and ($cond -eq 'attack_only' -or $ready -ne '')) { break }
          Start-Sleep -Milliseconds $PollMs
        }
        Start-Sleep -Milliseconds 150   # let the repair line and quarantine finish
        $l = Read-Shared $log
        $prog = if ($l -match '\[REPAIR\] restored generation \d+ in (\d+) ms') { $Matches[1] } else { '' }
        $ran = [int]([regex]::IsMatch($l, 'launching child: \S*' + [regex]::Escape($n.Name)))
        $recovered = if ($cond -eq 'attack_kill') { [int]($ready -ne '') } else { '' }
        "$t,$attack,$cond,$delay,$applied,$([int]($repair -ne '')),$repair,$prog,$recovered,$recover,$ready,$ran" | Add-Content $csv
        Write-Host "[$(Get-Date -Format HH:mm:ss)] $id repair=$repair recovery=$recover ready=$ready"
      } finally {
        Stop-Process -Id $wd.Id -Force -ErrorAction SilentlyContinue   # the Job Object ends its child
        $null = $wd.WaitForExit(5000)
        foreach ($x in $child, $new) { if ($x -and -not $x.WaitForExit(5000)) { Write-Warning "$id left pid $($x.Id)"; Stop-Process -Id $x.Id -Force -ErrorAction SilentlyContinue } }
        Copy-Item "$d\lineage.log" "$Out\logs\$id.lineage.log" -ErrorAction SilentlyContinue
        for ($i = 0; $i -lt 20 -and (Test-Path $d); $i++) { Remove-Item $d -Recurse -Force -ErrorAction SilentlyContinue; Start-Sleep -Milliseconds 100 }
      }
    }
  }
}
Write-Host "done: $csv"
