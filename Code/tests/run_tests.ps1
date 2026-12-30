# Security tests for the secfix build. Each case runs a copy of the binary in its
# own folder and stops only the processes it started. Never uses the kill switch.
param([string]$Bin = "$PSScriptRoot\..\build\polymorphic_av.exe", [string]$Root = "$PSScriptRoot\work")
$ErrorActionPreference = 'Stop'
if (Test-Path "$env:SystemDrive\remove-poly") { throw 'kill switch folder present - refusing to run' }
Remove-Item Env:POLYMORPH_AV_KILL_SWITCH -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force $Root | Out-Null
$Root = (Resolve-Path $Root).Path
$script:results = @()

function Start-Case([string]$name, [string]$arglist) {
  $d = "$Root\$name"; if (Test-Path $d) { throw "$d exists" }
  New-Item -ItemType Directory $d | Out-Null; Copy-Item $Bin "$d\polymorphic_av.exe"
  $p = Start-Process "$d\polymorphic_av.exe" -ArgumentList $arglist -WorkingDirectory $d -RedirectStandardOutput "$d\out.log" -RedirectStandardError "$d\err.log" -WindowStyle Hidden -PassThru
  $null = $p.Handle
  [pscustomobject]@{ Dir = $d; Proc = $p; Log = "$d\out.log" }
}
function Get-Child1($c) { Get-CimInstance Win32_Process -Filter "ParentProcessId=$($c.Proc.Id)" | Where-Object { $_.ExecutablePath -like "$($c.Dir)\*" } | Select-Object -First 1 }
function Read-Log($c) { $fs = [IO.File]::Open($c.Log, 'Open', 'Read', 'ReadWrite,Delete'); $r = [IO.StreamReader]::new($fs); $t = $r.ReadToEnd(); $r.Close(); $t }
function Wait-Log($c, [string]$pattern, [int]$sec) { $sw = [Diagnostics.Stopwatch]::StartNew(); while ($sw.Elapsed.TotalSeconds -lt $sec) { if ((Read-Log $c) -match $pattern) { return $true }; Start-Sleep -Milliseconds 50 }; $false }
function Get-Records($c) { @([IO.File]::ReadAllLines("$($c.Dir)\lineage.log") | Where-Object { $_ } | ForEach-Object { $f = $_.Split('|'); [pscustomobject]@{ Gen = [int]$f[0]; Sha = $f[3]; Path = Join-Path $c.Dir $f[4]; Line = $_ } }) }
function Test-Newest($c) { $r = (Get-Records $c)[-1]; (Test-Path $r.Path) -and ((Get-FileHash $r.Path).Hash -eq $r.Sha) }
function Stop-Case($c) { $k = Get-Child1 $c; Stop-Process -Id $c.Proc.Id -Force -ErrorAction SilentlyContinue; if ($k) { Stop-Process -Id $k.ProcessId -Force -ErrorAction SilentlyContinue }; $null = $c.Proc.WaitForExit(5000) }
# Retries: Windows may hold a just-created .exe for a moment after its self-test.
function Set-Corrupt([string]$path) { for ($i = 0; ; $i++) { try { $fs = [IO.File]::Open($path, 'Open', 'Write'); break } catch { if ($i -ge 20) { throw }; Start-Sleep -Milliseconds 50 } }; $b = New-Object byte[] 64; [Random]::new().NextBytes($b); $fs.Write($b, 0, 64); $fs.Close() }
function Write-Result([string]$name, [bool]$ok, [string]$detail) { $script:results += [pscustomobject]@{ Test = $name; Result = $(if ($ok) { 'PASS' } else { 'FAIL' }); Detail = $detail }; Write-Host "$(if($ok){'PASS'}else{'FAIL'})  $name  $detail" }
function Invoke-KillChild($c) { $k = Get-Child1 $c; Stop-Process -Id $k.ProcessId -Force; $k.ProcessId }
function Wait-NewChild($c, $old, [int]$sec) { $sw = [Diagnostics.Stopwatch]::StartNew(); while ($sw.Elapsed.TotalSeconds -lt $sec) { $k = Get-Child1 $c; if ($k -and $k.ProcessId -ne $old) { return $k }; Start-Sleep -Milliseconds 50 }; $null }

trap { Get-Process | Where-Object { $_.Path -like "$Root\*" } | Stop-Process -Force -ErrorAction SilentlyContinue; break }

# 1 corrupt newest mutant, kill child: recovers
$c = Start-Case 'corrupt_kill' '--watchdog --interval 999'; $null = Wait-Log $c 'mutant created: gen 1' 10
$m = (Get-Records $c)[-1].Path; Set-Corrupt $m; $old = Invoke-KillChild $c
$k = Wait-NewChild $c $old 10; $alive = Wait-Log $c 'integrity OK' 12; $l = Read-Log $c
Write-Result 'corrupt newest, kill child: recovers' ($k -and $alive -and $l -match 'rejected gen 1: hash mismatch' -and (Test-Newest $c)) "relaunched $(Split-Path $k.ExecutablePath -Leaf)"
Stop-Case $c

# 2 swap in hostname.exe, kill child: never run
$c = Start-Case 'swap_foreign' '--watchdog --interval 999'; $null = Wait-Log $c 'mutant created: gen 1' 10
$m = (Get-Records $c)[-1].Path; Copy-Item "$env:SystemRoot\System32\hostname.exe" $m -Force; $old = Invoke-KillChild $c
$k = Wait-NewChild $c $old 10; $l = Read-Log $c
$launchedIt = $l -match ('launching child: \S*' + [regex]::Escape((Split-Path $m -Leaf)))
Write-Result 'swap in hostname.exe: never run' ($k -and -not $launchedIt -and $l -match 'rejected gen 1: hash mismatch' -and $l -match '\[QUARANTINE\]') "relaunched $(Split-Path $k.ExecutablePath -Leaf)"
Stop-Case $c

# 3 foreign file AND a record edited to match its hash, kill child: rejected, walks back
$c = Start-Case 'edit_record_walkback' '--watchdog --interval 2'; $null = Wait-Log $c 'mutant created: gen 3' 15
$old = (Get-Child1 $c).ProcessId; $r = (Get-Records $c)
Stop-Process -Id $old -Force                       # freeze the lineage, then edit within the 2 s relaunch delay
$r = Get-Records $c; $n = $r[-1]; Copy-Item "$env:SystemRoot\System32\hostname.exe" $n.Path -Force
$sha = (Get-FileHash $n.Path).Hash.ToLower()
[IO.File]::WriteAllText("$($c.Dir)\lineage.log", [IO.File]::ReadAllText("$($c.Dir)\lineage.log").Replace($n.Sha, $sha))
$k = Wait-NewChild $c $old 10; $l = Read-Log $c; $prev = Split-Path $r[-2].Path -Leaf
Write-Result 'edited record + matching foreign file: rejected, walks back' ($k -and $l -match 'rejected lineage record, line \d+: bad HMAC' -and (Split-Path $k.ExecutablePath -Leaf) -eq $prev) "newest gen $($n.Gen) refused, relaunched $(Split-Path $k.ExecutablePath -Leaf)"
Stop-Case $c

# 4 every record edited, kill child: fresh mutant from memory
$c = Start-Case 'edit_all_records' '--watchdog --interval 999'; $null = Wait-Log $c 'mutant created: gen 1' 10
$old = Invoke-KillChild $c
[IO.File]::WriteAllText("$($c.Dir)\lineage.log", [IO.File]::ReadAllText("$($c.Dir)\lineage.log").Replace('pad_mutate', 'copy_rename'))
$k = Wait-NewChild $c $old 10; $l = Read-Log $c
Write-Result 'all records edited: fresh mutant from memory' ($k -and $l -match 'bad HMAC' -and $l -match 'writing a fresh mutant from memory') "relaunched $(Split-Path $k.ExecutablePath -Leaf)"
Stop-Case $c

# 5 edit a record while running: monitor detects, restores the log
$c = Start-Case 'edit_live' '--watchdog --interval 999'; $null = Wait-Log $c 'mutant created: gen 1' 10
$good = [IO.File]::ReadAllText("$($c.Dir)\lineage.log"); [IO.File]::WriteAllText("$($c.Dir)\lineage.log", $good.Replace('1|', '7|'))
$ok = Wait-Log $c '\[REPAIR\] restored lineage log' 15
Write-Result 'edit record while running: rejected and log restored' ($ok -and (Read-Log $c) -match 'bad HMAC' -and [IO.File]::ReadAllText("$($c.Dir)\lineage.log") -eq $good) ''
Stop-Case $c

# 6-8 damage the newest mutant while running: repaired by the monitor
foreach ($a in 'corrupt', 'delete', 'rename') {
  $c = Start-Case "repair_newest_$a" '--watchdog --interval 999'; $null = Wait-Log $c 'mutant created: gen 1' 10
  $m = (Get-Records $c)[-1].Path
  switch ($a) { 'corrupt' { Set-Corrupt $m } 'delete' { Remove-Item $m -Force } 'rename' { Rename-Item $m "$(Split-Path $m -Leaf).bak" } }
  $ok = Wait-Log $c '\[REPAIR\] restored generation 1 in \d+ ms' 15; $l = Read-Log $c
  $line = [regex]::Match($l, '\[REPAIR\] restored generation.* ms').Value
  Write-Result "$a newest mutant: repaired" ($ok -and (Test-Newest $c) -and (Get-Records $c)[-1].Path -ne $m -and $l -match 'integrity check failed') $line
  Stop-Case $c
}

# 9-11 the same attacks on the file the child is executing (a mutant, after one relaunch)
foreach ($a in 'corrupt', 'delete', 'rename') {
  $c = Start-Case "repair_running_$a" '--watchdog --interval 999'; $null = Wait-Log $c 'mutant created: gen 1' 10
  $old = Invoke-KillChild $c; $k = Wait-NewChild $c $old 10; $null = Wait-Log $c 'mutant created: gen 2' 10
  $m = $k.ExecutablePath; $err = ''
  try { switch ($a) { 'corrupt' { Set-Corrupt $m } 'delete' { Remove-Item $m -Force } 'rename' { Rename-Item $m "$(Split-Path $m -Leaf).bak" } } } catch { $err = $_.Exception.GetBaseException().Message }
  if ($err) {
    $intact = (Get-FileHash $m).Hash -eq ((Get-Records $c) | Where-Object { $_.Path -and (Split-Path $_.Path -Leaf) -eq (Split-Path $m -Leaf) }).Sha
    Write-Result "$a RUNNING mutant: blocked by Windows, file intact" $intact $err
  } else {
    $ok = Wait-Log $c '\[REPAIR\] restored generation 1 in \d+ ms' 15; $l = Read-Log $c; $line = [regex]::Match($l, '\[REPAIR\] restored generation.* ms').Value
    $g1 = (Get-Records $c) | Where-Object Gen -eq 1
    Write-Result "$a RUNNING mutant: repaired" ($ok -and (Get-FileHash $g1.Path).Hash -eq $g1.Sha -and $l -match 'running image') $line
  }
  Stop-Case $c
}

# 12 kill the watchdog: child exits
$c = Start-Case 'kill_watchdog' '--watchdog --interval 999'; $null = Wait-Log $c 'mutant created: gen 1' 10
$k = Get-Child1 $c; $cp = Get-Process -Id $k.ProcessId; $null = $cp.Handle; $sw = [Diagnostics.Stopwatch]::StartNew()
Stop-Process -Id $c.Proc.Id -Force; $gone = $cp.WaitForExit(5000)
Write-Result 'kill watchdog: child exits' $gone "child gone after $($sw.ElapsedMilliseconds) ms"
if (-not $gone) { Stop-Process -Id $k.ProcessId -Force }

# 13 repeated failures back off
$c = Start-Case 'backoff' '--watchdog --interval 999'; $null = Wait-Log $c 'mutant created: gen 1' 10; $old = 0
1..3 | ForEach-Object { $k = Wait-NewChild $c $old 10; $old = $k.ProcessId; Start-Sleep -Milliseconds 300; Stop-Process -Id $old -Force }
Write-Result 'repeated failures: backs off' (Wait-Log $c '3 quick failures in a row - backing off 4000 ms' 5) ''
Stop-Case $c

# 14 the key is not visible: argv has only the flag
$c = Start-Case 'secrecy' '--watchdog --interval 999 --max-generations 2'; $null = Wait-Log $c 'mutant created: gen 1' 10
$cl = (Get-Child1 $c).CommandLine
Write-Result 'no secret in argv (and --max-generations is passed on)' ($cl -match '--key-stdin' -and $cl -notmatch '[0-9a-fA-F]{32}' -and $cl -match '"--max-generations" "2"') $cl.Substring($cl.IndexOf('--key-stdin') - 1)
Stop-Case $c

# 15 one-shot chain and pruning (Exp 4/7 usage) still work
$d = "$Root\oneshot"; New-Item -ItemType Directory $d | Out-Null; Copy-Item $Bin "$d\seed.exe"; Push-Location $d
$cur = '.\seed.exe'; 1..4 | ForEach-Object { & $cur --mutate-once --max-generations 2 *> "g$_.log"; $cur = (Get-ChildItem 'polymorph_g*' | Sort-Object LastWriteTime -Descending | Select-Object -First 1).FullName }
$gens = @([IO.File]::ReadAllLines("$d\lineage.log") | ForEach-Object { $_.Split('|')[0] }) -join ','; $n = @(Get-ChildItem 'polymorph_g*').Count; Pop-Location
Write-Result 'one-shot chain with pruning' ($gens -eq '3,4' -and $n -eq 2) "gens $gens, $n files"

$script:results | Export-Csv "$Root\results.csv"
$bad = @($script:results | Where-Object Result -eq 'FAIL').Count
Write-Host "$($script:results.Count - $bad)/$($script:results.Count) passed; leftovers: $(@(Get-Process | Where-Object { $_.Path -like "$Root*" }).Count)"
exit $bad
