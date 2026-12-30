#!/usr/bin/env bash
# Reruns on the repaired build (combined fix + startup false-alarm fix), macOS.
# DRAFT of 2026-12-17, not yet run anywhere. Read ../README.md first.
#
# What is different from run_experiments*.sh:
#   * Every trial runs in its own new folder under $RUN/work with a COPY of the
#     binary and of the samples. The build folder, the original Code folder and
#     every earlier results folder are only read, never written.
#   * Processes are tracked by PID (the one this script started and its
#     descendants), never killed by name. A leak check looks only at processes
#     whose working folder is inside $RUN/work.
#   * Act-and-wait timing is done in one helper process (rr.py, ~5 ms).
#   * Exp 1 counts the program's own threat count and a clean-only control,
#     not a case-insensitive "Eicar" that also matched the file name.
#   * Exp 5 has control / single / persistent conditions, because the repaired
#     build repairs a single tamper before [CRITICAL] can be reached.
#
# Usage:
#   BIN=/path/to/repaired/polymorphic_av ./run_reruns.sh calibrate
#   BIN=... ./run_reruns.sh 1 2 4 5 6 7 8          # or: all
#   BIN=... TRIALS=30 ./run_reruns.sh 5
#   BIN=... BIN_BEFORE=/path/to/code-folder-build/polymorphic_av ./run_reruns.sh 5
#   BIN=... SCAN_CORPUS=/path/to/folder ./run_reruns.sh 1c
# Exp 3 is not in here: use run_experiments_secfix.sh (see README).
set -u

# ----------------------------- configuration --------------------------------
HERE="$(cd "$(dirname "$0")" && pwd)"
RR="python3 -I $HERE/rr.py"
BIN="${BIN:-}"
BIN_BEFORE="${BIN_BEFORE:-}"            # optional: build without the false-alarm fix (Exp 5 control)
TRIALS="${TRIALS:-30}"
SEED="${SEED:-20261217}"
N_CLEAN="${N_CLEAN:-5}"                 # clean files per Exp 1 trial (paper: 5)
SCAN_CORPUS="${SCAN_CORPUS:-}"          # Exp 1c: a folder to scan read-only
TRIALS_CORPUS="${TRIALS_CORPUS:-10}"
INTERVAL="${INTERVAL:-30}"
OVERHEAD_SECONDS="${OVERHEAD_SECONDS:-60}"
STARTUP_TIMEOUT_MS="${STARTUP_TIMEOUT_MS:-120000}"   # first scan on a 4 GB VM can be slow
RESULTS_ROOT="${RESULTS_ROOT:-$HOME/poly-av-reruns}"  # outside every source folder

# Log lines matched (check with "calibrate" first):
RX_READY='engine ready'
RX_CYCLE='\[Scanner\] cycle complete: ([0-9]+) threat'
RX_EICAR_SIG="${RX_EICAR_SIG:-Eicar-Test-Signature}"
RX_LAUNCH='\[Watcher\] launching child'
RX_START='PolymorphicAV starting'
RX_MUTANT='mutant created: gen'
RX_OK='integrity OK'
RX_FAIL='integrity check failed'
RX_PENDING='integrity pending'
RX_REPAIR='\[REPAIR\] restored generation'
RX_CRIT='\[CRITICAL\]'

EICAR='X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'

# --------------------------------- setup ------------------------------------
die() { echo "ERROR: $*" >&2; exit 1; }
log() { printf '[%s] %s\n' "$(date +%H:%M:%S)" "$*"; }
[ -n "$BIN" ] && [ -x "$BIN" ] || die "set BIN to the repaired build's polymorphic_av"
BIN="$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")"
[ -z "$BIN_BEFORE" ] || [ -x "$BIN_BEFORE" ] || die "BIN_BEFORE not executable: $BIN_BEFORE"
command -v python3 >/dev/null || die "python3 needed"
command -v lsof >/dev/null || die "lsof needed"
[ -e /remove-poly ] && die "kill-switch folder /remove-poly exists - the program would purge itself"
unset POLYMORPH_AV_KILL_SWITCH
RANDOM=$SEED

RUN="$RESULTS_ROOT/reruns-$(hostname -s 2>/dev/null || echo host)-$(date +%Y%m%d-%H%M%S)"
WORK="$RUN/work"; LOGS="$RUN/logs"
mkdir -p "$WORK" "$LOGS" || die "cannot create $RUN"
case "$BIN" in "$RUN"/*) die "BIN must not be inside the results folder";; esac

sha() { shasum -a 256 "$1" 2>/dev/null | awk '{print $1}'; }

write_meta() {
  {
    echo "date_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "script_sha256=$(sha "$0")"
    echo "rr_sha256=$(sha "$HERE/rr.py")"
    echo "bin=$BIN"; echo "bin_sha256=$(sha "$BIN")"
    [ -n "$BIN_BEFORE" ] && { echo "bin_before=$BIN_BEFORE"; echo "bin_before_sha256=$(sha "$BIN_BEFORE")"; }
    echo "trials=$TRIALS seed=$SEED n_clean=$N_CLEAN interval=$INTERVAL overhead_s=$OVERHEAD_SECONDS"
    echo "uname=$(uname -a)"
    command -v sw_vers >/dev/null && echo "macos=$(sw_vers -productVersion) build $(sw_vers -buildVersion)"
    echo "hw_model=$(sysctl -n hw.model 2>/dev/null)"
    echo "cpu=$(sysctl -n machdep.cpu.brand_string 2>/dev/null)"
    echo "ncpu=$(sysctl -n hw.ncpu 2>/dev/null || nproc)"
    echo "memsize_bytes=$(sysctl -n hw.memsize 2>/dev/null)"
    echo "in_vm=$(sysctl -n kern.hv_vmm_present 2>/dev/null || echo unknown)   # 1 = virtual machine"
    echo "clamav=$(clamscan --version 2>/dev/null || pkg-config --modversion libclamav 2>/dev/null)"
  } > "$RUN/meta.txt"
}

# ---------------------------- process handling -------------------------------
descendants() { local c; for c in $(pgrep -P "$1" 2>/dev/null); do descendants "$c"; echo "$c"; done; }
tree_pids() { echo "$1 $(descendants "$1")" | xargs; }

kill_tree() {   # TERM the tree, then KILL what is left
  local all p i
  all="$(tree_pids "$1")"
  kill -TERM $all 2>/dev/null
  for i in $(seq 1 30); do
    p=""; for x in $all; do kill -0 "$x" 2>/dev/null && p="$p $x"; done
    [ -z "$p" ] && return 0; sleep 0.1
  done
  kill -KILL $p 2>/dev/null; sleep 0.3
}

# Any program process still running from inside $WORK is a leak (each child
# holds ~1 GB of ClamAV signatures). Kill those, and stop if they will not go.
sweep() {
  local p cwd leaked=""
  for p in $(lsof -a -c polymorph -d cwd -Fp 2>/dev/null | sed -n 's/^p//p'); do
    cwd="$(lsof -a -p "$p" -d cwd -Fn 2>/dev/null | sed -n 's/^n//p' | head -1)"
    case "$cwd" in "$WORK"/*) leaked="$leaked $p";; esac
  done
  [ -z "$leaked" ] && return 0
  log "leak:$leaked - killing"; kill -KILL $leaked 2>/dev/null; sleep 0.5
  for p in $leaked; do kill -0 "$p" 2>/dev/null && die "process $p will not stop"; done
}
# Ctrl+C or any exit: stop every program copy still running from $WORK.
if [ "${RR_LIB:-}" != 1 ]; then
  trap 'sweep' EXIT
  trap 'log "interrupted - stopping program copies"; exit 130' INT TERM
fi

# new_trial ID [BIN] -> sets D (work folder) and L (log); copies binary + samples
new_trial() {
  local src="${2:-$BIN}"
  sweep
  D="$WORK/$1"; L="$LOGS/$1.log"
  # Always a fresh folder and a fresh file: copying over an executable that
  # already ran makes macOS kill the next launch (Code Signature Invalid),
  # which spoiled the first Exp 4 run on Dec 17.
  rm -rf "$D"; mkdir -p "$D/samples"
  cp "$src" "$D/polymorphic_av"; chmod +x "$D/polymorphic_av"
  : > "$L"
}
make_samples() {   # $1 = with_eicar|clean_only
  local i
  [ "$1" = with_eicar ] && printf '%s' "$EICAR" > "$D/samples/EICAR.txt"
  for i in $(seq 1 "$N_CLEAN"); do echo "clean sample $i" > "$D/samples/clean_$i.txt"; done
}
end_trial() {      # $1 = root pid; keeps the lineage files, removes the work folder
  # Marker: a mutant self-test that fails after this line was stopped by the
  # harness (often during the Gatekeeper first-launch check), not by macOS.
  echo "[harness] stopping trial $($RR now)" >> "$L"
  [ -n "${1:-}" ] && kill_tree "$1"
  for f in lineage.log lineage.rejected.log; do [ -f "$D/$f" ] && cp "$D/$f" "$LOGS/$(basename "$D").$f"; done
  [ -d "$D/quarantine" ] && ls -l "$D/quarantine" > "$LOGS/$(basename "$D").quarantine.txt"
  [ -n "${KEEP_WORK:-}" ] || rm -rf "$D"
}

# spawn ARGS... (in $D, output to $L) -> PID
spawn() { $RR watch --log "$L" --action spawn --spawn-cwd "$D" --timeout 0 -- "$@" | sed -n 's/^pid=//p'; }
# kv KEY TEXT -> value of KEY=... in rr output
kv() { printf '%s\n' "$2" | sed -n "s/^$1=//p" | head -1; }
waitlog() { $RR watch --log "$L" --event "x:${2:-1}:$1" --timeout "${3:-$STARTUP_TIMEOUT_MS}" | sed -n 's/^x=//p'; }
offset_sleep() { local ms=$(( (RANDOM * 32768 + RANDOM) % $1 )); sleep "$(printf '%d.%03d' $((ms/1000)) $((ms%1000)))"; echo "$ms"; }
newest_mutant() {  # path of the newest record in lineage.log, made absolute
  local p; p="$(tail -1 "$D/lineage.log" 2>/dev/null | cut -d'|' -f5)"
  [ -z "$p" ] && return
  case "$p" in /*) echo "$p";; *) echo "$D/${p#./}";; esac
}
newest_valid() {   # 1 if the newest record's file exists, matches its hash and is not $1
  local p h; p="$(newest_mutant)"; h="$(tail -1 "$D/lineage.log" 2>/dev/null | cut -d'|' -f4)"
  [ -n "$p" ] && [ -f "$p" ] && [ "$p" != "$1" ] && [ "$(sha "$p")" = "$h" ] && echo 1 || echo 0
}
cnt() { grep -Ec "$1" "$L" 2>/dev/null || true; }

# -------------------------------- calibrate ---------------------------------
# One short run of each mode; prints the lines every pattern above relies on.
calibrate() {
  new_trial calibrate_child; make_samples with_eicar
  local pid; pid="$(spawn ./polymorphic_av --scan-dir ./samples --interval 999 --strategy pad_mutate)"
  waitlog "$RX_OK" 1 >/dev/null
  sleep 1; end_trial "$pid"
  echo "== child log (first 40 lines) =="; head -40 "$L"
  new_trial calibrate_watchdog; make_samples with_eicar
  pid="$(spawn ./polymorphic_av --watchdog --scan-dir ./samples --interval "$INTERVAL")"
  waitlog "$RX_OK" 1 >/dev/null
  echo "== processes under the watchdog =="; ps -o pid=,ppid=,rss=,command= -p "$(tree_pids "$pid" | tr ' ' ',')"
  sleep 1; end_trial "$pid"
  echo "== watchdog log (first 40 lines) =="; head -40 "$L"
  echo
  echo "Check, before any real run:"
  echo "  1. 'engine ready' and '[Scanner] cycle complete: N threat(s) found' appear in the child log."
  echo "  2. The EICAR detection line names '$RX_EICAR_SIG' (else set RX_EICAR_SIG)."
  echo "  3. NO 'integrity check failed' or [CRITICAL] appears. ('integrity pending' shows only if a heartbeat comes before gen 1.)"
  echo "  4. The watchdog log has '[Watcher] launching child' and one child process is listed."
}

# --------------------------------- Exp 1 ------------------------------------
# Detection is an integration check (detection quality is ClamAV's). Two
# conditions per trial: EICAR + N clean files, and the N clean files alone.
# detected  = the program reports >= 1 threat AND logs the EICAR signature name
# false pos = threats reported in clean_only (and threats beyond 1 with EICAR)
# db_load_ms = launch -> 'engine ready';  scan_ms = 'engine ready' -> 'cycle complete'
exp1() {
  local csv="$RUN/exp1_detection.csv" t c out pid ready done thr sig det fp
  echo "trial,condition,eicar_files,clean_files,threats_reported,eicar_signature_logged,detected,false_positives,db_load_ms,scan_ms,total_ms" > "$csv"
  for t in $(seq 1 "$TRIALS"); do for c in with_eicar clean_only; do
    new_trial "exp1_${c}_t$t"; make_samples "$c"
    out="$($RR watch --log "$L" --action spawn --spawn-cwd "$D" --event "ready:1:$RX_READY" --event "done:1:$RX_CYCLE" \
           --timeout "$STARTUP_TIMEOUT_MS" -- ./polymorphic_av --scan-dir ./samples --interval 999 --strategy copy_rename)"
    pid="$(kv pid "$out")"; ready="$(kv ready "$out")"; done="$(kv done "$out")"
    end_trial "$pid"
    thr="$(sed -nE "s/.*$RX_CYCLE.*/\1/p" "$L" | head -1)"
    sig=0; grep -q "$RX_EICAR_SIG" "$L" && sig=1
    if [ "$c" = with_eicar ]; then
      det=0; [ "${thr:-0}" -ge 1 ] && [ "$sig" = 1 ] && det=1
      fp=$(( ${thr:-0} > 1 ? ${thr:-0} - 1 : 0 )); ne=1
    else det=""; fp="${thr:-}"; ne=0; fi
    local scan=""; [ -n "$ready" ] && [ -n "$done" ] && scan=$(( done - ready ))
    echo "$t,$c,$ne,$N_CLEAN,${thr:-},$sig,$det,$fp,$ready,$scan,$done" >> "$csv"
    log "exp1 t$t $c: threats=${thr:-none} sig=$sig load=${ready:-?}ms scan=${scan:-?}ms"
  done; done
}

# Exp 1c: scan throughput over a realistic folder (review: Exp 8 comment).
# The folder is only read (--scan-dir points at it); nothing is copied.
exp1c() {
  [ -n "$SCAN_CORPUS" ] && [ -d "$SCAN_CORPUS" ] || { log "exp1c skipped: set SCAN_CORPUS"; return; }
  local csv="$RUN/exp1c_corpus.csv" t out pid ready done files bytes
  files="$(find "$SCAN_CORPUS" -type f 2>/dev/null | wc -l | tr -d ' ')"
  bytes="$(find "$SCAN_CORPUS" -type f -exec stat -f %z {} + 2>/dev/null | awk '{s+=$1} END{print s+0}')"
  echo "trial,corpus,files,bytes,threats_reported,db_load_ms,scan_ms" > "$csv"
  for t in $(seq 1 "$TRIALS_CORPUS"); do
    new_trial "exp1c_t$t"
    out="$($RR watch --log "$L" --action spawn --spawn-cwd "$D" --event "ready:1:$RX_READY" --event "done:1:$RX_CYCLE" \
           --timeout 1800000 -- ./polymorphic_av --scan-dir "$SCAN_CORPUS" --interval 999 --strategy copy_rename)"
    pid="$(kv pid "$out")"; ready="$(kv ready "$out")"; done="$(kv done "$out")"
    end_trial "$pid"
    echo "$t,\"$SCAN_CORPUS\",$files,$bytes,$(sed -nE "s/.*$RX_CYCLE.*/\1/p" "$L" | head -1),$ready,$([ -n "$done" ] && [ -n "$ready" ] && echo $((done-ready)))" >> "$csv"
    log "exp1c t$t: load=${ready:-?} scan_end=${done:-?}"
  done
}

# --------------------------------- Exp 2 ------------------------------------
# Kill the scanning child once it is in steady state (after its first scan,
# plus a random 0-5 s), then measure relaunch, engine ready and first scan.
# Protocol change: the old harness killed 2 s after launch, often mid DB load.
exp2() {
  local csv="$RUN/exp2_proc_termination.csv" t m pid child off out
  echo "trial,mode,kill_offset_ms,killed_pid,relaunched,relaunch_ms,child_start_ms,ready_ms,first_scan_ms,new_child_alive" > "$csv"
  for t in $(seq 1 "$TRIALS"); do for m in protected baseline; do
    new_trial "exp2_${m}_t$t"; make_samples with_eicar
    if [ "$m" = protected ]; then pid="$(spawn ./polymorphic_av --watchdog --scan-dir ./samples --interval "$INTERVAL")"
    else pid="$(spawn ./polymorphic_av --scan-dir ./samples --interval "$INTERVAL")"; fi
    [ -n "$(waitlog "$RX_CYCLE" 1)" ] || { log "exp2 t$t $m: no first scan"; echo "$t,$m,,,,,,," >> "$csv"; end_trial "$pid"; continue; }
    off="$(offset_sleep 5000)"
    if [ "$m" = protected ]; then child="$(pgrep -P "$pid" | head -1)"; else child="$pid"; fi
    out="$($RR watch --log "$L" --action "kill:$child" --event "relaunch:1:$RX_LAUNCH" --event "start:1:$RX_START" \
           --event "ready:1:$RX_READY" --event "scan:1:$RX_CYCLE" --timeout "$([ "$m" = protected ] && echo 60000 || echo 15000)")"
    local rl rd sc st alive=0 nc
    rl="$(kv relaunch "$out")"; st="$(kv start "$out")"; rd="$(kv ready "$out")"; sc="$(kv scan "$out")"
    if [ "$m" = protected ]; then nc="$(pgrep -P "$pid" | head -1)"; [ -n "$nc" ] && [ "$nc" != "$child" ] && alive=1
    else nc=""; fi
    echo "$t,$m,$off,$child,$([ -n "$rl$st$rd" ] && echo 1 || echo 0),$rl,$st,$rd,$sc,$alive" >> "$csv"
    end_trial "$([ "$m" = protected ] && echo "$pid")"
    log "exp2 t$t $m: relaunch=${rl:-none} ready=${rd:-none} first_scan=${sc:-none}"
  done; done
}

# --------------------------------- Exp 4 ------------------------------------
# Mutation chain, 3 generations. differs_from_seed and new_in_chain replace the
# old "distinct" column, which counted generation 1 of copy_rename as distinct.
exp4() {
  local csv="$RUN/exp4_mutation_chain.csv" s t g cur seedsha seen m sha sz rc st cs
  echo "trial,strategy,generation,mutant,sha256,size_bytes,selftest_rc,selftest_pass,codesign_ok,differs_from_seed,new_in_chain" > "$csv"
  for s in copy_rename pad_mutate; do for t in $(seq 1 "$TRIALS"); do
    new_trial "exp4_${s}_t$t"
    mv "$D/polymorphic_av" "$D/_chain_seed"; seedsha="$(sha "$D/_chain_seed")"; cur=./_chain_seed; seen=" $seedsha "
    for g in 1 2 3; do
      (cd "$D" && "$cur" --mutate-once --strategy "$s") >> "$L" 2>&1
      m="$(cd "$D" && ls -t polymorph_g* 2>/dev/null | head -1)"
      if [ -z "$m" ]; then echo "$t,$s,$g,NONE,,,,,,," >> "$csv"; break; fi
      sha="$(sha "$D/$m")"; sz="$(wc -c < "$D/$m" | tr -d ' ')"
      (cd "$D" && "./$m" --self-test) >/dev/null 2>&1; rc=$?; st=$([ $rc = 0 ] && echo 1 || echo 0)
      cs=""; command -v codesign >/dev/null && { codesign --verify "$D/$m" 2>/dev/null && cs=1 || cs=0; }
      local new=1; case "$seen" in *" $sha "*) new=0;; esac; seen="$seen$sha "
      echo "$t,$s,$g,$m,$sha,$sz,$rc,$st,$cs,$([ "$sha" != "$seedsha" ] && echo 1 || echo 0),$new" >> "$csv"
      cur="./$m"
    done
    end_trial ""
    log "exp4 t$t $s done"
  done; done
}

# --------------------------------- Exp 5 ------------------------------------
# The repaired build repairs a tampered mutant at the first failed check, so a
# single tamper no longer reaches [CRITICAL]. Conditions:
#   control         no tampering, 6 heartbeats: false alarms (expect 0)
#   control_before  same on BIN_BEFORE (if set): shows the old startup alarm
#   single          one tamper at a random point of the 10 s cycle: detect, repair, no CRITICAL in 40 s
#   persistent      tamper again every time a repair appears: time to [CRITICAL] (threshold 3)
exp5_start() {     # start standalone child; wait for a healthy check after the first mutant
  E5PID="$(spawn ./polymorphic_av --scan-dir ./samples --interval 999 --strategy pad_mutate)"
  [ -n "$(waitlog "$RX_OK" 1)" ]
}
exp5() {
  local csv="$RUN/exp5_integrity_monitor.csv" t c conds out tgt off fa pend
  echo "trial,condition,tamper_offset_ms,warn_ms,repair_ms,internal_repair_ms,critical_ms,failures_logged,max_consecutive,false_alarms_before_tamper,pending_lines,tampers,repairs,replacement_valid,quarantined" > "$csv"
  conds="control single persistent"; [ -n "$BIN_BEFORE" ] && conds="control_before $conds"
  for t in $(seq 1 "$TRIALS"); do for c in $conds; do
    new_trial "exp5_${c}_t$t" "$([ "$c" = control_before ] && echo "$BIN_BEFORE" || echo "$BIN")"; make_samples clean_only
    if ! exp5_start; then log "exp5 t$t $c: no healthy check"; echo "$t,$c,,,,,,,,,,,,," >> "$csv"; end_trial "$E5PID"; continue; fi
    case "$c" in
    control*)
      $RR watch --log "$L" --event "x:5:$RX_OK" --timeout 70000 >/dev/null
      fa="$(cnt "$RX_FAIL")"; pend="$(cnt "$RX_PENDING")"
      echo "$t,$c,,,,,$(grep -q "$RX_CRIT" "$L" && echo present),$fa,$(sed -nE 's/.*\(([0-9]+) consecutive\).*/\1/p' "$L" | sort -n | tail -1),$fa,$pend,0,0,," >> "$csv"
      log "exp5 t$t $c: false_alarms=$fa pending=$pend" ;;
    single)
      off="$(offset_sleep 9500)"; fa="$(cnt "$RX_FAIL")"; pend="$(cnt "$RX_PENDING")"; tgt="$(newest_mutant)"
      out="$($RR watch --log "$L" --action "append:$tgt" --event "warn:1:$RX_FAIL" --event "repair:1:$RX_REPAIR" \
             --event "critical:1:$RX_CRIT" --stop critical --timeout 40000)"
      local q=0; ls "$D/quarantine/$(basename "$tgt")".* >/dev/null 2>&1 && q=1
      echo "$t,$c,$off,$(kv warn "$out"),$(kv repair "$out"),$(sed -nE 's/.*\[REPAIR\] restored generation [0-9]+ in ([0-9]+) ms.*/\1/p' "$L" | head -1),$(kv critical "$out"),$(( $(cnt "$RX_FAIL") - fa )),$(sed -nE 's/.*\(([0-9]+) consecutive\).*/\1/p' "$L" | sort -n | tail -1),$fa,$pend,1,$(cnt "$RX_REPAIR"),$(newest_valid "$tgt"),$q" >> "$csv"
      log "exp5 t$t single: offset=$off warn=$(kv warn "$out") repair=$(kv repair "$out") critical=$(kv critical "$out")" ;;
    persistent)
      off="$(offset_sleep 9500)"; fa="$(cnt "$RX_FAIL")"; pend="$(cnt "$RX_PENDING")"; tgt="$(newest_mutant)"
      out="$($RR persist --log "$L" --target "$tgt" --workdir "$D" --timeout 60000)"
      echo "$t,$c,$off,$(kv first_warn "$out"),,,$(kv critical "$out"),$(( $(cnt "$RX_FAIL") - fa )),$(kv max_consecutive "$out"),$fa,$pend,$(kv tampers "$out"),$(kv repairs "$out"),," >> "$csv"
      log "exp5 t$t persistent: critical=$(kv critical "$out") tampers=$(kv tampers "$out") max_consecutive=$(kv max_consecutive "$out")" ;;
    esac
    end_trial "$E5PID"
  done; done
}

# --------------------------------- Exp 6 ------------------------------------
# Kill switch on a copy, with the trigger folder inside the trial folder.
exp6() {
  local csv="$RUN/exp6_kill_switch.csv" t pid pids out sd
  echo "trial,shutdown_ms,procs_at_trigger,mutants_left,lineage_left,rejected_log_left,quarantine_left,seed_removed" > "$csv"
  for t in $(seq 1 "$TRIALS"); do
    new_trial "exp6_t$t"; make_samples clean_only
    pid="$($RR watch --log "$L" --action spawn --spawn-cwd "$D" --spawn-env "POLYMORPH_AV_KILL_SWITCH=$D/trigger" --timeout 0 \
           -- ./polymorphic_av --watchdog --scan-dir ./samples --interval "$INTERVAL" | sed -n 's/^pid=//p')"
    waitlog "$RX_MUTANT" 1 >/dev/null
    pids="$(tree_pids "$pid")"
    out="$($RR watch --log "$L" --action "mkdir:$D/trigger" --gone "$(echo "$pids" | tr ' ' ',')" --timeout 10000)"
    sd="$(kv gone "$out")"; sleep 0.5
    echo "$t,${sd:-TIMEOUT},$(echo "$pids" | wc -w | tr -d ' '),$(ls "$D"/polymorph_g* 2>/dev/null | wc -l | tr -d ' '),$([ -e "$D/lineage.log" ] && echo 1 || echo 0),$([ -e "$D/lineage.rejected.log" ] && echo 1 || echo 0),$([ -e "$D/quarantine" ] && echo 1 || echo 0),$([ -e "$D/polymorphic_av" ] && echo 0 || echo 1)" >> "$csv"
    end_trial "$pid"
    log "exp6 t$t: shutdown=${sd:-TIMEOUT}ms"
  done
}

# --------------------------------- Exp 7 ------------------------------------
exp7() {
  local csv="$RUN/exp7_lineage_pruning.csv" t g cur n=2 m c r
  echo "trial,max_generations,generations_made,mutants_on_disk,lineage_records,pass" > "$csv"
  for t in $(seq 1 "$TRIALS"); do
    new_trial "exp7_t$t"; mv "$D/polymorphic_av" "$D/_prune_seed"; cur=./_prune_seed
    for g in 1 2 3 4; do
      (cd "$D" && "$cur" --mutate-once --max-generations "$n" --strategy pad_mutate) >> "$L" 2>&1
      m="$(cd "$D" && ls -t polymorph_g* 2>/dev/null | head -1)"; [ -n "$m" ] && cur="./$m"
    done
    c="$(ls "$D"/polymorph_g* 2>/dev/null | wc -l | tr -d ' ')"
    r="$([ -f "$D/lineage.log" ] && grep -c . "$D/lineage.log" || echo 0)"
    echo "$t,$n,4,$c,$r,$([ "$c" = "$n" ] && [ "$r" = "$n" ] && echo 1 || echo 0)" >> "$csv"
    end_trial ""
    log "exp7 t$t: mutants=$c records=$r"
  done
}

# --------------------------------- Exp 8 ------------------------------------
# protected    watchdog + pad_mutate every 2 s (as before)
# mutate_only  no watchdog, pad_mutate every 2 s  (new: separates the two costs)
# baseline     no watchdog, one scan, no further mutation (as before)
# Whole process tree, 1 sample/s for OVERHEAD_SECONDS (default 60, was 20);
# "steady" columns start 5 s after 'engine ready'. Raw samples kept per trial.
exp8() {
  local csv="$RUN/exp8_overhead.csv" t m pid out disk nm cyc mt0 mt1 k
  echo "trial,mode,samples,ready_s,tree_pcpu_mean,tree_cpu_core_pct,tree_cpu_core_pct_steady,tree_rss_mean_mb,tree_rss_peak_mb,tree_rss_steady_mb,root_pcpu_mean,root_rss_mean_mb,scan_cycles,mutants_on_disk,disk_bytes,mutation_ms" > "$csv"
  for t in $(seq 1 "$TRIALS"); do for m in protected mutate_only baseline; do
    new_trial "exp8_${m}_t$t"; make_samples with_eicar
    case "$m" in
      protected)   pid="$(spawn ./polymorphic_av --watchdog --scan-dir ./samples --interval 2 --strategy pad_mutate)";;
      mutate_only) pid="$(spawn ./polymorphic_av --scan-dir ./samples --interval 2 --strategy pad_mutate)";;
      baseline)    pid="$(spawn ./polymorphic_av --scan-dir ./samples --interval 999 --strategy copy_rename)";;
    esac
    out="$($RR sample --root "$pid" --seconds "$OVERHEAD_SECONDS" --out "$LOGS/exp8_${m}_t$t.samples.jsonl" --log "$L")"
    cyc="$(cnt "$RX_CYCLE")"; nm="$(ls "$D"/polymorph_g* 2>/dev/null | wc -l | tr -d ' ')"
    disk=0; for k in "$D"/polymorph_g*; do [ -f "$k" ] && disk=$(( disk + $(wc -c < "$k") )); done
    end_trial "$pid"
    # one-off cost of a single --mutate-once, in its own fresh folder
    new_trial "exp8_${m}_t${t}_mut"
    mt0="$($RR now)"; (cd "$D" && ./polymorphic_av --mutate-once --strategy pad_mutate) >> "$L" 2>&1; mt1="$($RR now)"
    end_trial ""
    echo "$t,$m,$(for k in samples ready_s tree_pcpu_mean tree_cpu_core_pct tree_cpu_core_pct_steady tree_rss_mean_mb tree_rss_peak_mb tree_rss_steady_mb root_pcpu_mean root_rss_mean_mb; do printf '%s,' "$(kv $k "$out")"; done)$cyc,$nm,$disk,$(( mt1 - mt0 ))" >> "$csv"
    log "exp8 t$t $m: cpu=$(kv tree_cpu_core_pct "$out")% peak=$(kv tree_rss_peak_mb "$out")MB cycles=$cyc"
  done; done
}

# --------------------------------- runner -----------------------------------
[ "${RR_LIB:-}" = 1 ] && return 0   # lets another script source the helpers
[ $# -gt 0 ] || die "usage: BIN=... $0 calibrate | all | 1 1c 2 4 5 6 7 8"
write_meta
log "reruns start: bin=$BIN ($(sha "$BIN")) trials=$TRIALS out=$RUN"
for e in "$@"; do
  case "$e" in
    calibrate) calibrate;;
    all) exp1; exp1c; exp2; exp4; exp5; exp6; exp7; exp8;;
    1) exp1;; 1c) exp1c;; 2) exp2;; 4) exp4;; 5) exp5;; 6) exp6;; 7) exp7;; 8) exp8;;
    3) log "Exp 3: run run_experiments_secfix.sh 3 (see README)";;
    *) log "unknown: $e";;
  esac
done
sweep
log "done. Results: $RUN   Analyse: python3 -I $(dirname "$HERE")/analysis/analyze_reruns.py $RUN"
