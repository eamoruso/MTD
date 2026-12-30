#Requires -Version 7.0
<#
  Reruns on the repaired build (combined fix + startup false-alarm fix), Windows.
  DRAFT of 2026-12-17, not yet run anywhere. Read ..\README.md first.
  Needs PowerShell 7 (pwsh), like Testing Scripts\run_exp3_secfix.ps1.

  What is different from run_experiments.ps1:
    * Every trial runs in its own new folder under the results folder, with a
      COPY of the binary. The build folder and earlier results are only read.
    * Processes are tracked by PID (started here, and their children), never
      stopped by name.
    * Monotonic clock (Stopwatch); the program's stdout and stderr are both read.
    * Exp 5 has control / single / persistent conditions, because the repaired
      build repairs a single tamper before [CRITICAL] can be reached.
    * Exp 8 measures the whole process tree and adds a mutate_only condition.
    * No EICAR file is written: scanning is off in the Windows build, and
      Defender would quarantine it.

  Usage (from any folder):
    pwsh -File run_reruns.ps1 -Bin C:\path\to\repaired\polymorphic_av.exe -Which calibrate
    pwsh -File run_reruns.ps1 -Bin ... -Which 2,4,5,6,7,8   # or: -Which all
    pwsh -File run_reruns.ps1 -Bin ... -BinBefore C:\path\to\code-folder-build\polymorphic_av.exe -Which 5
  (Name -Which: a bare word after -Bin binds to -BinBefore.)
  Exp 1 needs ClamAV (macOS only). Exp 3: use Testing Scripts\run_exp3_secfix.ps1.
#>
param(
  [Parameter(Mandatory = $true)] [string]$Bin,
  [string]$BinBefore = '',
  [int]$Trials = 30,
  [int]$Seed = 20261217,
  [int]$Interval = 30,
  [int]$OverheadSeconds = 60,
  [int]$StartupTimeoutMs = 60000,
  [string]$ResultsRoot = "$env:USERPROFILE\poly-av-reruns",
  [switch]$KeepWork,
  [Parameter(ValueFromRemainingArguments = $true)] [string[]]$Which
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3

# ------------------------------- patterns ------------------------------------
$RX = @{
  Launch  = '\[Watcher\] launching child'
  Start   = 'PolymorphicAV starting'
  Mutant  = 'mutant created: gen'
  Ok      = 'integrity OK'
  Fail    = 'integrity check failed'
  Pending = 'integrity pending'
  Repair  = '\[REPAIR\] restored generation'
  Crit    = '\[CRITICAL\]'
}

# --------------------------------- setup -------------------------------------
if (-not (Test-Path $Bin)) { throw "Bin not found: $Bin" }
$Bin = (Resolve-Path $Bin).Path
if ($BinBefore) { $BinBefore = (Resolve-Path $BinBefore).Path }
if (Test-Path "$env:SystemDrive\remove-poly") { throw 'kill-switch folder present - the program would purge itself' }
Remove-Item Env:POLYMORPH_AV_KILL_SWITCH -ErrorAction SilentlyContinue
$Rng = [Random]::new($Seed)

$Run  = Join-Path $ResultsRoot ("reruns-$env:COMPUTERNAME-" + (Get-Date -Format yyyyMMdd-HHmmss))
$Work = "$Run\work"; $Logs = "$Run\logs"
New-Item -ItemType Directory -Force $Work, $Logs | Out-Null
if ($Bin.StartsWith($Run, 'OrdinalIgnoreCase')) { throw 'Bin must not be inside the results folder' }

function Log([string]$m) { Write-Host ("[{0}] {1}" -f (Get-Date -Format HH:mm:ss), $m) }
function Sha([string]$p) { (Get-FileHash $p -Algorithm SHA256).Hash.ToLower() }

function Write-Meta {
  $os = Get-CimInstance Win32_OperatingSystem; $cs = Get-CimInstance Win32_ComputerSystem
  $cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
  [ordered]@{
    date_utc = (Get-Date).ToUniversalTime().ToString('s') + 'Z'
    script_sha256 = Sha $PSCommandPath
    bin = $Bin; bin_sha256 = Sha $Bin
    bin_before = $BinBefore; bin_before_sha256 = $(if ($BinBefore) { Sha $BinBefore } else { '' })
    trials = $Trials; seed = $Seed; interval_s = $Interval; overhead_s = $OverheadSeconds
    os = "$($os.Caption) $($os.Version) build $($os.BuildNumber)"
    model = "$($cs.Manufacturer) $($cs.Model)"   # a hypervisor name here means a VM
    hypervisor_present = $cs.HypervisorPresent
    cpu = $cpu.Name; logical_cpus = [Environment]::ProcessorCount
    ram_gb = [math]::Round($cs.TotalPhysicalMemory / 1GB, 1)
    pwsh = $PSVersionTable.PSVersion.ToString()
  } | ConvertTo-Json | Set-Content "$Run\meta.json"
}

# ------------------------------ file helpers ---------------------------------
function Read-Shared([string]$path) {
  try { $fs = [IO.File]::Open($path, 'Open', 'Read', 'ReadWrite,Delete') } catch { return '' }
  try { [IO.StreamReader]::new($fs).ReadToEnd() } finally { $fs.Dispose() }
}
# stdout and stderr go to two files; warnings may be on either
function Read-Log([string]$log) { (Read-Shared $log) + "`n" + (Read-Shared "$log.err") }
function Count([string]$text, [string]$rx) { [regex]::Matches($text, $rx, 'Multiline').Count }
function Add-Bytes([string]$path) {
  $fs = [IO.File]::Open($path, 'Append', 'Write', 'ReadWrite')
  try { $b = [Text.Encoding]::ASCII.GetBytes('TAMPER'); $fs.Write($b, 0, $b.Length) } finally { $fs.Dispose() }
}
function Get-Newest([string]$dir) {   # newest lineage record, path made absolute
  $l = (Read-Shared "$dir\lineage.log").Split("`n", [StringSplitOptions]::RemoveEmptyEntries)
  if ($l.Count -eq 0) { return $null }
  $f = $l[-1].Trim().Split('|')
  [pscustomobject]@{ Gen = [int]$f[0]; Sha = $f[3].ToLower(); Path = (Join-Path $dir (Split-Path $f[4] -Leaf)) }
}
function Test-NewestValid([string]$dir, [string]$attacked) {
  $n = Get-Newest $dir
  if (-not $n -or $n.Path -eq $attacked -or -not (Test-Path $n.Path)) { return 0 }
  return [int]((Sha $n.Path) -eq $n.Sha)
}

# ---------------------------- process helpers --------------------------------
function Get-ProcTable { Get-CimInstance Win32_Process -Property ProcessId, ParentProcessId, Name, CreationDate }
function Get-Tree([int]$root, $table = $null) {
  if (-not $table) { $table = Get-ProcTable }
  $ids = [Collections.Generic.List[int]]::new(); $todo = [Collections.Generic.Queue[int]]::new(); $todo.Enqueue($root)
  while ($todo.Count) {
    $p = $todo.Dequeue()
    $pr = $table | Where-Object ProcessId -eq $p | Select-Object -First 1
    if (-not $pr) { continue }
    $ids.Add($p)
    # Windows reuses PIDs: a process whose recorded parent PID now belongs to a NEWER
    # process is not that process's child (Dec 18: wininit was counted under a reused PID).
    foreach ($c in ($table | Where-Object { $_.ParentProcessId -eq $p -and $_.ProcessId -ne $p -and $_.CreationDate -ge $pr.CreationDate })) { $todo.Enqueue([int]$c.ProcessId) }
  }
  return $ids.ToArray()
}
function Get-FirstChild([int]$parent) {
  # conhost.exe can also be a child of a console program; skip it
  Get-CimInstance Win32_Process -Filter "ParentProcessId=$parent" | Where-Object { $_.Name -notlike 'conhost*' } | Select-Object -First 1
}
function Stop-Tree([int]$root) {
  if (-not $root) { return }
  $ids = Get-Tree $root
  foreach ($i in $ids) { Stop-Process -Id $i -Force -ErrorAction SilentlyContinue }
  foreach ($i in $ids) { try { (Get-Process -Id $i -ErrorAction Stop).WaitForExit(5000) | Out-Null } catch {} }
}
# Any program process whose executable lives under $Work is a leak.
function Clear-Leaks {
  $leak = Get-CimInstance Win32_Process -Property ProcessId, ExecutablePath | Where-Object { $_.ExecutablePath -and $_.ExecutablePath.StartsWith($Work, 'OrdinalIgnoreCase') }
  foreach ($p in $leak) { Log "leak: pid $($p.ProcessId) $($p.ExecutablePath) - stopping"; Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue }
}

# ------------------------------ trial helpers --------------------------------
function New-Trial([string]$id, [string]$src = $Bin) {
  Clear-Leaks
  $d = "$Work\$id"; New-Item -ItemType Directory -Force "$d\samples" | Out-Null
  Copy-Item $src "$d\polymorphic_av.exe"
  1..5 | ForEach-Object { "clean sample $_" | Set-Content "$d\samples\clean_$_.txt" }
  [pscustomobject]@{ Id = $id; Dir = $d; Log = "$Logs\$id.log" }
}
function Start-Prog($tr, [string]$argList, [string]$exe = 'polymorphic_av.exe') {
  Start-Process "$($tr.Dir)\$exe" -ArgumentList $argList -WorkingDirectory $tr.Dir -RedirectStandardOutput $tr.Log `
    -RedirectStandardError "$($tr.Log).err" -WindowStyle Hidden -PassThru
}
function End-Trial($tr, [int]$root = 0) {
  Stop-Tree $root
  foreach ($f in 'lineage.log', 'lineage.rejected.log') { Copy-Item "$($tr.Dir)\$f" "$Logs\$($tr.Id).$f" -ErrorAction SilentlyContinue }
  if (Test-Path "$($tr.Dir)\quarantine") { Get-ChildItem "$($tr.Dir)\quarantine" | Select-Object Name, Length | Out-File "$Logs\$($tr.Id).quarantine.txt" }
  if (-not $KeepWork) { for ($i = 0; $i -lt 20 -and (Test-Path $tr.Dir); $i++) { Remove-Item $tr.Dir -Recurse -Force -ErrorAction SilentlyContinue; Start-Sleep -Milliseconds 100 } }
}
# Take t0, run $Action, then poll the log. $Events: ordered name -> regex; an
# event fires when its regex has matched once more than it had at t0.
function Watch($tr, [Collections.Specialized.OrderedDictionary]$Events, [int]$TimeoutMs, [scriptblock]$Action = $null, [int[]]$Gone = @(), [string[]]$Stop = @()) {
  $text = Read-Log $tr.Log; $base = @{}; $hit = [ordered]@{}
  foreach ($k in $Events.Keys) { $base[$k] = Count $text $Events[$k]; $hit[$k] = '' }
  $goneMs = ''
  $sw = [Diagnostics.Stopwatch]::StartNew()
  if ($Action) { & $Action }
  while ($true) {
    $el = $sw.ElapsedMilliseconds; $text = Read-Log $tr.Log
    foreach ($k in $Events.Keys) { if ($hit[$k] -is [string] -and $hit[$k] -eq '' -and (Count $text $Events[$k]) -gt $base[$k]) { $hit[$k] = $el } }
    if ($Gone.Count -and $goneMs -eq '' -and -not ($Gone | Where-Object { Get-Process -Id $_ -ErrorAction SilentlyContinue })) { $goneMs = $el }
    # Count missing events: a single '' from the pipeline reads as false, and 0 -eq '' is true in PowerShell.
    $all = (@($hit.Values | Where-Object { $_ -is [string] -and $_ -eq '' }).Count -eq 0) -and (-not $Gone.Count -or $goneMs -ne '')
    $stopped = $Stop | Where-Object { $hit[$_] -ne '' }
    if ($all -or $stopped -or $el -ge $TimeoutMs) { break }
    Start-Sleep -Milliseconds 5
  }
  $hit['gone'] = $goneMs
  return $hit
}
function Wait-For($tr, [string]$rx, [int]$TimeoutMs = $StartupTimeoutMs) {
  $sw = [Diagnostics.Stopwatch]::StartNew()
  while ($sw.ElapsedMilliseconds -lt $TimeoutMs) { if ((Count (Read-Log $tr.Log) $rx) -gt 0) { return $true }; Start-Sleep -Milliseconds 20 }
  return $false
}
function Sleep-Random([int]$maxMs) { $ms = $Rng.Next(0, $maxMs); Start-Sleep -Milliseconds $ms; return $ms }
function Max-Consecutive([string]$text) {
  $m = [regex]::Matches($text, 'integrity check failed \((\d+) consecutive\)')
  if ($m.Count -eq 0) { return 0 }; ($m | ForEach-Object { [int]$_.Groups[1].Value } | Measure-Object -Maximum).Maximum
}
function Csv([string]$file, [object[]]$v) { ($v | ForEach-Object { if ($null -eq $_) { '' } else { "$_" } }) -join ',' | Add-Content $file }

# -------------------------------- calibrate ----------------------------------
function Calibrate {
  $tr = New-Trial 'calibrate_child'; $p = Start-Prog $tr '--scan-dir .\samples --interval 999 --strategy pad_mutate'
  Wait-For $tr $RX.Ok | Out-Null; Start-Sleep -Seconds 1; End-Trial $tr $p.Id
  Write-Host '== child log =='; Read-Log $tr.Log | Write-Host
  $tr = New-Trial 'calibrate_watchdog'; $p = Start-Prog $tr "--watchdog --scan-dir .\samples --interval $Interval"
  Wait-For $tr $RX.Ok | Out-Null
  Write-Host '== processes under the watchdog =='; Get-Tree $p.Id | ForEach-Object { Get-Process -Id $_ -ErrorAction SilentlyContinue | Select-Object Id, ProcessName, WorkingSet64 } | Format-Table | Out-String | Write-Host
  Start-Sleep -Seconds 1; End-Trial $tr $p.Id
  Write-Host '== watchdog log =='; Read-Log $tr.Log | Write-Host
  Write-Host "Check before any real run:`n  1. NO 'integrity check failed' or [CRITICAL] appears. ('integrity pending' shows only if a heartbeat comes before gen 1.)`n  2. 'mutant created: gen 1' and 'integrity OK' appear.`n  3. The watchdog log has '[Watcher] launching child' and one child process is listed."
}

# --------------------------------- Exp 2 -------------------------------------
# Kill the child once it is in steady state (first mutant made, plus 0-5 s).
# Windows has no scanner, so there is no 'engine ready'; child_start is the new
# child's first log line and child_ok its first 'integrity OK' or 'pending'.
function Exp2 {
  $csv = "$Run\exp2_proc_termination.csv"
  'trial,mode,kill_offset_ms,killed_pid,relaunched,relaunch_ms,child_start_ms,child_ok_ms,new_child_alive' | Set-Content $csv
  for ($t = 1; $t -le $Trials; $t++) { foreach ($m in 'protected', 'baseline') {
    $tr = New-Trial "exp2_${m}_t$t"
    $a = if ($m -eq 'protected') { "--watchdog --scan-dir .\samples --interval $Interval" } else { "--scan-dir .\samples --interval $Interval" }
    $p = Start-Prog $tr $a
    if (-not (Wait-For $tr $RX.Mutant)) { Log "exp2 t$t ${m}: no mutant"; Csv $csv @($t, $m); End-Trial $tr $p.Id; continue }
    $off = Sleep-Random 5000
    $victim = $p.Id
    if ($m -eq 'protected') {
      $c0 = Get-FirstChild $p.Id
      if (-not $c0) { Log "exp2 t$t ${m}: no child under watchdog"; Csv $csv @($t, $m, $off); End-Trial $tr $p.Id; continue }
      $victim = [int]$c0.ProcessId
    }
    $ev = [ordered]@{ relaunch = $RX.Launch; start = $RX.Start; ok = "$($RX.Ok)|$($RX.Pending)" }
    $h = Watch $tr $ev $(if ($m -eq 'protected') { 30000 } else { 15000 }) { Stop-Process -Id $victim -Force }
    $alive = 0
    if ($m -eq 'protected') { $nc = Get-FirstChild $p.Id; if ($nc -and [int]$nc.ProcessId -ne $victim) { $alive = 1 } }
    Csv $csv @($t, $m, $off, $victim, [int](($h.relaunch -ne '') -or ($h.start -ne '')), $h.relaunch, $h.start, $h.ok, $alive)
    End-Trial $tr $(if ($m -eq 'protected') { $p.Id } else { 0 })
    Log "exp2 t$t ${m}: relaunch=$($h.relaunch) start=$($h.start) ok=$($h.ok)"
  } }
}

# --------------------------------- Exp 4 -------------------------------------
function Exp4 {
  $csv = "$Run\exp4_mutation_chain.csv"
  'trial,strategy,generation,mutant,sha256,size_bytes,selftest_rc,selftest_pass,differs_from_seed,new_in_chain' | Set-Content $csv
  foreach ($s in 'copy_rename', 'pad_mutate') { for ($t = 1; $t -le $Trials; $t++) {
    $tr = New-Trial "exp4_${s}_t$t"; Rename-Item "$($tr.Dir)\polymorphic_av.exe" '_chain_seed.exe'
    $seedSha = Sha "$($tr.Dir)\_chain_seed.exe"; $cur = "$($tr.Dir)\_chain_seed.exe"; $seen = @($seedSha)
    foreach ($g in 1..3) {
      Push-Location $tr.Dir
      try { & $cur --mutate-once --strategy $s *>> $tr.Log } finally { Pop-Location }
      $mf = Get-ChildItem $tr.Dir -Filter 'polymorph_g*' | Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 1
      if (-not $mf) { Csv $csv @($t, $s, $g, 'NONE'); break }
      $sha = Sha $mf.FullName
      Push-Location $tr.Dir
      try { & $mf.FullName --self-test *> $null; $rc = $LASTEXITCODE } finally { Pop-Location }
      Csv $csv @($t, $s, $g, $mf.Name, $sha, $mf.Length, $rc, [int]($rc -eq 0), [int]($sha -ne $seedSha), [int]($seen -notcontains $sha))
      $seen += $sha; $cur = $mf.FullName
    }
    End-Trial $tr; Log "exp4 t$t $s done"
  } }
}

# --------------------------------- Exp 5 -------------------------------------
# control (and control_before on -BinBefore): no tampering, 6 heartbeats.
# single: one tamper at a random point of the 10 s cycle; no CRITICAL expected in 40 s.
# persistent: tamper every replacement the program makes; time to [CRITICAL].
function Exp5 {
  $csv = "$Run\exp5_integrity_monitor.csv"
  'trial,condition,tamper_offset_ms,warn_ms,repair_ms,internal_repair_ms,critical_ms,failures_logged,max_consecutive,false_alarms_before_tamper,pending_lines,tampers,repairs,replacement_valid,quarantined' | Set-Content $csv
  $conds = @('control', 'single', 'persistent'); if ($BinBefore) { $conds = @('control_before') + $conds }
  for ($t = 1; $t -le $Trials; $t++) { foreach ($c in $conds) {
    $tr = New-Trial "exp5_${c}_t$t" $(if ($c -eq 'control_before') { $BinBefore } else { $Bin })
    $p = Start-Prog $tr '--scan-dir .\samples --interval 999 --strategy pad_mutate'
    if (-not (Wait-For $tr $RX.Ok)) { Log "exp5 t$t ${c}: no healthy check"; Csv $csv @($t, $c); End-Trial $tr $p.Id; continue }
    $text = Read-Log $tr.Log; $fa = Count $text $RX.Fail; $pend = Count $text $RX.Pending
    switch -Wildcard ($c) {
      'control*' {
        $sw = [Diagnostics.Stopwatch]::StartNew()
        while ($sw.ElapsedMilliseconds -lt 70000 -and (Count (Read-Log $tr.Log) $RX.Ok) -lt 6) { Start-Sleep -Milliseconds 200 }
        $text = Read-Log $tr.Log; $fa = Count $text $RX.Fail
        Csv $csv @($t, $c, '', '', '', '', $(if ((Count $text $RX.Crit) -gt 0) { 'present' } else { '' }), $fa, (Max-Consecutive $text), $fa, (Count $text $RX.Pending), 0, 0, '', '')
        Log "exp5 t$t ${c}: false_alarms=$fa"
      }
      'single' {
        $off = Sleep-Random 9500; $n = Get-Newest $tr.Dir
        $h = Watch $tr ([ordered]@{ warn = $RX.Fail; repair = $RX.Repair; critical = $RX.Crit }) 40000 { Add-Bytes $n.Path } -Stop 'critical'
        $text = Read-Log $tr.Log
        $int = if ($text -match '\[REPAIR\] restored generation \d+ in (\d+) ms') { $Matches[1] } else { '' }
        $q = [int][bool](Get-ChildItem "$($tr.Dir)\quarantine" -Filter "$(Split-Path $n.Path -Leaf).*" -ErrorAction SilentlyContinue)
        Csv $csv @($t, $c, $off, $h.warn, $h.repair, $int, $h.critical, ((Count $text $RX.Fail) - $fa), (Max-Consecutive $text), $fa, $pend, 1, (Count $text $RX.Repair), (Test-NewestValid $tr.Dir $n.Path), $q)
        Log "exp5 t$t single: offset=$off warn=$($h.warn) repair=$($h.repair) critical=$($h.critical)"
      }
      'persistent' {
        $off = Sleep-Random 9500; $n = Get-Newest $tr.Dir
        $base = Count (Read-Log $tr.Log) 'REPAIR\] replacement: (\S+)'; $baseFail = Count (Read-Log $tr.Log) $RX.Fail
        $seen = $base; $tampers = 0; $crit = ''; $warn = ''
        $sw = [Diagnostics.Stopwatch]::StartNew(); Add-Bytes $n.Path; $tampers++
        while ($sw.ElapsedMilliseconds -lt 60000) {
          $text = Read-Log $tr.Log
          $reps = [regex]::Matches($text, '\[REPAIR\] replacement: (\S+)')
          while ($reps.Count -gt $seen) {
            $rp = Join-Path $tr.Dir (Split-Path $reps[$seen].Groups[1].Value -Leaf); $seen++
            try { Add-Bytes $rp; $tampers++ } catch {}
          }
          if ($warn -eq '' -and (Count $text $RX.Fail) -gt $baseFail) { $warn = $sw.ElapsedMilliseconds }
          if ((Count $text $RX.Crit) -gt 0) { $crit = $sw.ElapsedMilliseconds; break }
          Start-Sleep -Milliseconds 5
        }
        $text = Read-Log $tr.Log
        Csv $csv @($t, $c, $off, $warn, '', '', $crit, ((Count $text $RX.Fail) - $fa), (Max-Consecutive $text), $fa, $pend, $tampers, ($seen - $base), '', '')
        Log "exp5 t$t persistent: critical=$crit tampers=$tampers"
      }
    }
    End-Trial $tr $p.Id
  } }
}

# --------------------------------- Exp 6 -------------------------------------
# Kill switch on a copy, trigger folder inside the trial folder. On Windows the
# running .exe can only be scheduled for deletion at the next restart
# (MoveFileEx); seed_scheduled reads that list (read only).
function Get-PendingDeletes {
  try { (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations -ErrorAction Stop).PendingFileRenameOperations -join "`n" } catch { '' }
}
function Exp6 {
  $csv = "$Run\exp6_kill_switch.csv"
  'trial,shutdown_ms,procs_at_trigger,mutants_left,lineage_left,rejected_log_left,quarantine_left,seed_removed,seed_scheduled' | Set-Content $csv
  for ($t = 1; $t -le $Trials; $t++) {
    $tr = New-Trial "exp6_t$t"; $trig = "$($tr.Dir)\trigger"
    $env:POLYMORPH_AV_KILL_SWITCH = $trig
    try { $p = Start-Prog $tr "--watchdog --scan-dir .\samples --interval $Interval" } finally { Remove-Item Env:POLYMORPH_AV_KILL_SWITCH -ErrorAction SilentlyContinue }
    Wait-For $tr $RX.Mutant | Out-Null
    $ids = Get-Tree $p.Id
    $h = Watch $tr ([ordered]@{}) 10000 { New-Item -ItemType Directory $trig | Out-Null } -Gone $ids
    Start-Sleep -Milliseconds 500
    $seedPath = "$($tr.Dir)\polymorphic_av.exe"
    $sched = [int]((Get-PendingDeletes).IndexOf($seedPath, [StringComparison]::OrdinalIgnoreCase) -ge 0)
    Csv $csv @($t, $(if ($h.gone -ne '') { $h.gone } else { 'TIMEOUT' }), $ids.Count, @(Get-ChildItem $tr.Dir -Filter 'polymorph_g*').Count,
      [int](Test-Path "$($tr.Dir)\lineage.log"), [int](Test-Path "$($tr.Dir)\lineage.rejected.log"), [int](Test-Path "$($tr.Dir)\quarantine"), [int](-not (Test-Path $seedPath)), $sched)
    End-Trial $tr $p.Id
    Log "exp6 t${t}: shutdown=$($h.gone) scheduled=$sched"
  }
}

# --------------------------------- Exp 7 -------------------------------------
function Exp7 {
  $csv = "$Run\exp7_lineage_pruning.csv"; $N = 2
  'trial,max_generations,generations_made,mutants_on_disk,lineage_records,pass' | Set-Content $csv
  for ($t = 1; $t -le $Trials; $t++) {
    $tr = New-Trial "exp7_t$t"; Rename-Item "$($tr.Dir)\polymorphic_av.exe" '_prune_seed.exe'; $cur = "$($tr.Dir)\_prune_seed.exe"
    foreach ($g in 1..4) {
      Push-Location $tr.Dir
      try { & $cur --mutate-once --max-generations $N --strategy pad_mutate *>> $tr.Log } finally { Pop-Location }
      $mf = Get-ChildItem $tr.Dir -Filter 'polymorph_g*' | Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 1
      if ($mf) { $cur = $mf.FullName }
    }
    $cnt = @(Get-ChildItem $tr.Dir -Filter 'polymorph_g*').Count
    $rec = @((Read-Shared "$($tr.Dir)\lineage.log").Split("`n", [StringSplitOptions]::RemoveEmptyEntries)).Count
    Csv $csv @($t, $N, 4, $cnt, $rec, [int]($cnt -eq $N -and $rec -eq $N))
    End-Trial $tr; Log "exp7 t${t}: mutants=$cnt records=$rec"
  }
}

# --------------------------------- Exp 8 -------------------------------------
# protected / mutate_only / baseline, whole process tree, 1 sample per second.
# core_pct = % of one logical CPU (same unit as macOS ps); machine_pct = % of all.
function Exp8 {
  $csv = "$Run\exp8_overhead.csv"
  'trial,mode,samples,tree_core_pct,tree_machine_pct,tree_ws_mean_mb,tree_ws_peak_mb,tree_private_peak_mb,root_core_pct,root_ws_mean_mb,mutants_on_disk,disk_bytes,mutation_ms' | Set-Content $csv
  $ncpu = [Environment]::ProcessorCount
  for ($t = 1; $t -le $Trials; $t++) { foreach ($m in 'protected', 'mutate_only', 'baseline') {
    $tr = New-Trial "exp8_${m}_t$t"
    $a = switch ($m) {
      'protected'   { '--watchdog --scan-dir .\samples --interval 2 --strategy pad_mutate' }
      'mutate_only' { '--scan-dir .\samples --interval 2 --strategy pad_mutate' }
      'baseline'    { '--scan-dir .\samples --interval 999 --strategy copy_rename' }
    }
    $p = Start-Prog $tr $a
    $raw = "$Logs\exp8_${m}_t$t.samples.jsonl"; $rows = @(); $prev = @{}; $prevT = $null
    $sw = [Diagnostics.Stopwatch]::StartNew()
    for ($i = 0; $i -lt $OverheadSeconds; $i++) {
      $ids = Get-Tree $p.Id; $procs = @($ids | ForEach-Object { Get-Process -Id $_ -ErrorAction SilentlyContinue })
      $nowT = $sw.Elapsed.TotalSeconds; $cpuNow = @{}
      foreach ($pr in $procs) { try { $cpuNow[$pr.Id] = $pr.TotalProcessorTime.TotalSeconds } catch {} }
      $d = 0.0; foreach ($k in $cpuNow.Keys) { if ($prev.ContainsKey($k) -and $cpuNow[$k] -ge $prev[$k]) { $d += $cpuNow[$k] - $prev[$k] } }
      $dt = if ($prevT) { $nowT - $prevT } else { 0 }
      $rootP = $procs | Where-Object Id -eq $p.Id
      $row = [ordered]@{
        t_s = [math]::Round($nowT, 3); pids = $procs.Count
        core_pct = $(if ($dt -gt 0) { [math]::Round(100 * $d / $dt, 3) } else { $null })
        ws_mb = [math]::Round((($procs | Measure-Object WorkingSet64 -Sum).Sum) / 1MB, 2)
        private_mb = [math]::Round((($procs | Measure-Object PrivateMemorySize64 -Sum).Sum) / 1MB, 2)
        root_cpu_s = $(if ($rootP) { $rootP.TotalProcessorTime.TotalSeconds } else { $null })
        root_ws_mb = $(if ($rootP) { [math]::Round($rootP.WorkingSet64 / 1MB, 2) } else { $null })
      }
      $row | ConvertTo-Json -Compress | Add-Content $raw; $rows += [pscustomobject]$row
      $prev = $cpuNow; $prevT = $nowT
      $wait = ($i + 1) * 1000 - $sw.ElapsedMilliseconds; if ($wait -gt 0) { Start-Sleep -Milliseconds $wait }
    }
    $mut = @(Get-ChildItem $tr.Dir -Filter 'polymorph_g*'); $disk = ($mut | Measure-Object Length -Sum).Sum
    End-Trial $tr $p.Id
    $tr2 = New-Trial "exp8_${m}_t${t}_mut"; $sw2 = [Diagnostics.Stopwatch]::StartNew()
    Push-Location $tr2.Dir; try { & "$($tr2.Dir)\polymorphic_av.exe" --mutate-once --strategy pad_mutate *>> $tr2.Log } finally { Pop-Location }
    $mutMs = $sw2.ElapsedMilliseconds; End-Trial $tr2
    $cp = @($rows | Where-Object { $null -ne $_.core_pct } | ForEach-Object core_pct)
    $core = if ($cp.Count) { [math]::Round(($cp | Measure-Object -Average).Average, 3) } else { '' }
    $rc = @($rows | Where-Object { $null -ne $_.root_cpu_s })
    $rootCore = if ($rc.Count -ge 2) { [math]::Round(100 * ($rc[-1].root_cpu_s - $rc[0].root_cpu_s) / ($rc[-1].t_s - $rc[0].t_s), 3) } else { '' }
    Csv $csv @($t, $m, $rows.Count, $core, $(if ($core -ne '') { [math]::Round($core / $ncpu, 3) } else { '' }),
      [math]::Round(($rows | Measure-Object ws_mb -Average).Average, 2), ($rows | Measure-Object ws_mb -Maximum).Maximum,
      ($rows | Measure-Object private_mb -Maximum).Maximum, $rootCore, [math]::Round(($rows | Where-Object { $null -ne $_.root_ws_mb } | Measure-Object root_ws_mb -Average).Average, 2),
      $mut.Count, $(if ($disk) { $disk } else { 0 }), $mutMs)
    Log "exp8 t$t ${m}: core_pct=$core"
  } }
}

# --------------------------------- runner ------------------------------------
if (-not $Which) { Write-Host 'usage: pwsh -File run_reruns.ps1 -Bin <exe> -Which calibrate | all | 2,4,5,6,7,8'; exit 1 }
Write-Meta
Log "reruns start: bin=$Bin trials=$Trials out=$Run"
foreach ($w in $Which) {
  switch ($w) {
    'calibrate' { Calibrate }
    'all' { Exp2; Exp4; Exp5; Exp6; Exp7; Exp8 }
    '1' { Log 'Exp 1 needs ClamAV: macOS only' }
    '2' { Exp2 } '3' { Log 'Exp 3: use Testing Scripts\run_exp3_secfix.ps1 (see README)' }
    '4' { Exp4 } '5' { Exp5 } '6' { Exp6 } '7' { Exp7 } '8' { Exp8 }
    default { Write-Warning "unknown: $w" }
  }
}
Clear-Leaks
Log "done. Results: $Run   Analyse: python analyze_reruns.py `"$Run`""
