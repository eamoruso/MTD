#!/usr/bin/env bash
# PolymorphicAV evaluation harness (macOS / Linux host, ClamAV enabled).
# Runs each protocol TRIALS times and writes CSV + raw logs. No value is
# fabricated: every number is measured on this machine.
#
# Usage:
#   ./run_experiments.sh all
#   ./run_experiments.sh 2 3 4
#   ./run_experiments.sh --trials 50 all
#
# v1 — calibrate the *_PATTERN variables below against probe.sh output.
set -u

# ----------------------------- configuration --------------------------------
BIN="${BIN:-./polymorphic_av}"          # prototype binary
TRIALS="${TRIALS:-30}"
SCAN_DIR="${SCAN_DIR:-./samples}"
INTERVAL="${INTERVAL:-30}"              # mutation interval (s); some experiments override
RECOVERY_TIMEOUT="${RECOVERY_TIMEOUT:-15}"   # s to wait for watchdog recovery
SETTLE="${SETTLE:-2}"                   # s to let a process come up before acting
POLL_MS="${POLL_MS:-5}"                 # recovery poll granularity (ms)

PROC_PATTERN="${PROC_PATTERN:-polymorph}"    # matches polymorphic_av and polymorph_g*
MUTANT_GLOB="${MUTANT_GLOB:-polymorph_g*}"
LINEAGE="${LINEAGE:-lineage.log}"

# Patterns grepped in the binary's stdout/stderr — CALIBRATE with probe.sh:
EICAR_PATTERN="${EICAR_PATTERN:-Eicar}"
INTEGRITY_PATTERN="${INTEGRITY_PATTERN:-integrity check failed}"
CRITICAL_PATTERN="${CRITICAL_PATTERN:-\\[CRITICAL\\]}"

# --------------------------- small helpers ----------------------------------
now_ms() { python3 -c 'import time;print(int(time.time()*1000))'; }
HOSTTAG="$(hostname -s 2>/dev/null || echo host)"
STAMP="$(date +%Y%m%d-%H%M%S)"
OUT="${OUT:-results/${HOSTTAG}-${STAMP}-resume}"
LOGS="$OUT/logs"
mkdir -p "$LOGS"

log() { printf '[%s] %s\n' "$(date +%H:%M:%S)" "$*"; }

# pids matching the scanner pattern (excludes this script and grep)
scanner_pids() { pgrep -f "$PROC_PATTERN" 2>/dev/null | tr '\n' ' '; }

# kill everything matching the pattern, wait for it to clear
kill_all() {
  pkill -f "$PROC_PATTERN" 2>/dev/null
  for _ in $(seq 1 40); do [ -z "$(scanner_pids)" ] && return 0; sleep 0.1; done
  # RESUME FIX: a child still loading the ClamAV DB ignores SIGTERM for seconds;
  # never let it leak into the next trial (~1 GB each on a 4 GB VM).
  pkill -9 -f "$PROC_PATTERN" 2>/dev/null; sleep 0.5
  [ -z "$(scanner_pids)" ] || { log "ABORT: leaked scanner processes: $(scanner_pids)"; exit 3; }
}

clean_artifacts() { rm -f $MUTANT_GLOB "$LINEAGE" 2>/dev/null; }

# wait until a scanner pid appears that is NOT in $1 (space list); echo recovery ms or TIMEOUT
wait_recovery() {
  local before="$1" t0="$2" deadline
  deadline=$(( t0 + RECOVERY_TIMEOUT*1000 ))
  while [ "$(now_ms)" -lt "$deadline" ]; do
    for p in $(scanner_pids); do
      case " $before " in *" $p "*) : ;; *) echo $(( $(now_ms) - t0 )); return 0;; esac
    done
    sleep "0.$(printf '%03d' "$POLL_MS")"
  done
  echo TIMEOUT
}

ensure_samples() {
  mkdir -p "$SCAN_DIR"
  # EICAR test string (safe, detected as Eicar-Test-Signature)
  if [ ! -f "$SCAN_DIR/EICAR.txt" ]; then
    printf '%s' 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' > "$SCAN_DIR/EICAR.txt"
  fi
  for i in 1 2 3 4 5; do [ -f "$SCAN_DIR/clean_$i.txt" ] || echo "clean sample $i $(date)" > "$SCAN_DIR/clean_$i.txt"; done
}

# ------------------------------ experiments ---------------------------------

exp1_baseline_scan() {   # macOS/Linux only: EICAR detection + false positives
  local csv="$OUT/exp1_baseline_scan.csv"
  echo "trial,eicar_detected,false_positives,scan_seconds" > "$csv"
  ensure_samples
  local clean_count; clean_count=$(ls "$SCAN_DIR"/clean_* 2>/dev/null | wc -l | tr -d ' ')
  for t in $(seq 1 "$TRIALS"); do
    kill_all; clean_artifacts
    local lg="$LOGS/exp1_t${t}.log" t0 t1
    t0=$(now_ms)
    # one scan cycle: run child mode, capture first scan, then stop
    ( "$BIN" --scan-dir "$SCAN_DIR" --interval 999 --strategy copy_rename >"$lg" 2>&1 ) &
    local pid=$!
    # wait until a scan result appears or timeout
    for _ in $(seq 1 100); do grep -Eiq "$EICAR_PATTERN|scan (complete|finished|done)" "$lg" && break; sleep 0.1; done
    t1=$(now_ms)
    kill "$pid" 2>/dev/null; kill_all
    local eicar=0 fp
    grep -Eiq "$EICAR_PATTERN" "$lg" && eicar=1
    # false positives: any clean_* flagged as FOUND/infected
    fp=$(grep -Ei "clean_[0-9]+.*(FOUND|infected|signature)" "$lg" | wc -l | tr -d ' ')
    printf '%s,%s,%s,%s\n' "$t" "$eicar" "$fp" "$(python3 -c "print(($t1-$t0)/1000.0)")" >> "$csv"
    log "exp1 trial $t: eicar=$eicar fp=$fp/${clean_count}"
  done
}

exp2_proc_termination() {   # watchdog recovery after kill; + unprotected baseline
  local csv="$OUT/exp2_proc_termination.csv"
  echo "trial,mode,killed_pid,recovered,recovery_ms" > "$csv"
  for t in $(seq 1 "$TRIALS"); do
    # --- protected: watchdog mode ---
    kill_all; clean_artifacts
    "$BIN" --watchdog --scan-dir "$SCAN_DIR" --interval "$INTERVAL" >"$LOGS/exp2_prot_t${t}.log" 2>&1 &
    sleep "$SETTLE"
    local before pid t0 rec
    before="$(scanner_pids)"
    pid="$(echo $before | awk '{print $NF}')"   # kill the most recent (child) pid
    t0=$(now_ms); kill -9 "$pid" 2>/dev/null
    rec="$(wait_recovery "$before" "$t0")"
    if [ "$rec" = TIMEOUT ]; then echo "$t,protected,$pid,0," >> "$csv"; else echo "$t,protected,$pid,1,$rec" >> "$csv"; fi
    kill_all
    log "exp2 trial $t protected: recovery=$rec"

    # --- baseline: no watchdog, expect NO recovery ---
    kill_all; clean_artifacts
    "$BIN" --scan-dir "$SCAN_DIR" --interval "$INTERVAL" >"$LOGS/exp2_base_t${t}.log" 2>&1 &
    sleep "$SETTLE"
    before="$(scanner_pids)"; pid="$(echo $before | awk '{print $NF}')"
    t0=$(now_ms); kill -9 "$pid" 2>/dev/null
    rec="$(wait_recovery "$before" "$t0")"
    if [ "$rec" = TIMEOUT ]; then echo "$t,baseline,$pid,0," >> "$csv"; else echo "$t,baseline,$pid,1,$rec" >> "$csv"; fi
    kill_all
    log "exp2 trial $t baseline: recovery=$rec (expected TIMEOUT)"
  done
}

# SECFIX harness. repaired = the newest lineage record points at an existing file that
# matches its recorded hash AND is not the attacked file (checked here, not from the log).
# recovered = live mode: the original child is still running after the repair;
#             kill mode: the watchdog launched a new child whose scanner became ready.
# repair_ms = attack -> repaired. internal_ms = the build's own "[REPAIR] ... in N ms".
log_count() { grep -Ec "$1" "$2" 2>/dev/null; }
wait_mutant_ready() {
  for _ in $(seq 1 300); do grep -q 'mutant created' "$1" && return 0; sleep 0.1; done; return 1
}
field() { tail -1 "$LINEAGE" 2>/dev/null | cut -d'|' -f"$1"; }
newest_valid() {
  local p h; p="$(field 5)"; h="$(field 4)"
  [ -n "$p" ] && [ -f "$p" ] && [ "$p" != "$1" ] && [ "$(shasum -a 256 "$p" | awk '{print $1}')" = "$h" ]
}
secfix_clean() { clean_artifacts; rm -rf ./quarantine ./lineage.rejected.log ./lineage.log.tmp*; }
exp3_binary_replacement() {
  local csv="$OUT/exp3_binary_replacement.csv"
  echo "trial,mode,attack,attack_applied,repaired,repair_ms,internal_ms,repair_line,recovered,recovery_ms,ready_ms,attacked_launched,new_selftest" > "$csv"
  local t a mode
  for t in $(seq 1 "$TRIALS"); do for mode in live kill; do for a in delete rename corrupt; do
      kill_all; secfix_clean
      local lg="$LOGS/exp3_${mode}_${a}_t${t}.log" wd child
      "$BIN" --watchdog --scan-dir "$SCAN_DIR" --interval "$INTERVAL" >"$lg" 2>&1 & wd=$!
      wait_mutant_ready "$lg" || log "exp3 trial $t $mode $a: no mutant"
      sleep 0.2
      local target t0 l0 r0 fix= rec= rdy= int= rl=0 applied=0 h0 deadline launched=0 st=0
      child="$(pgrep -P "$wd" | head -1)"
      target="$(field 5)"; h0="$(shasum -a 256 "$target" | awk '{print $1}')"
      l0="$(log_count 'launching child' "$lg")"; r0="$(log_count 'engine ready' "$lg")"
      t0=$(now_ms)
      case "$a" in
        delete)  rm -f "$target" ;;
        rename)  mv "$target" "${target}.moved" ;;
        corrupt) dd if=/dev/urandom of="$target" bs=1 count=64 conv=notrunc 2>/dev/null ;;
      esac
      [ "$mode" = kill ] && kill -9 "$child"
      case "$a" in corrupt) [ "$(shasum -a 256 "$target" | awk '{print $1}')" != "$h0" ] && applied=1 ;; *) [ ! -e "$target" ] && applied=1 ;; esac
      deadline=$(( t0 + RECOVERY_TIMEOUT*1000 ))
      while [ "$(now_ms)" -lt "$deadline" ]; do
        [ -z "$fix" ] && newest_valid "$target" && fix=$(( $(now_ms) - t0 ))
        if [ "$mode" = kill ]; then
          [ -z "$rec" ] && [ "$(log_count 'launching child' "$lg")" -gt "$l0" ] && rec=$(( $(now_ms) - t0 ))
          [ -z "$rdy" ] && [ "$(log_count 'engine ready' "$lg")" -gt "$r0" ] && rdy=$(( $(now_ms) - t0 ))
          [ -n "$fix" ] && [ -n "$rdy" ] && break
        else [ -n "$fix" ] && break; fi
        sleep 0.02
      done
      sleep 0.2
      [ "$(log_count '\[REPAIR\] restored generation' "$lg")" -gt 0 ] && rl=1
      int="$(sed -n 's/.*\[REPAIR\] restored generation.* in \([0-9]*\) ms.*/\1/p' "$lg" | head -1)"
      tail -n +"$(( $(grep -n 'mutant created' "$lg" | head -1 | cut -d: -f1) + 1 ))" "$lg" | grep 'launching child' | grep -qF "${target#./}" && launched=1
      local rcv=0
      if [ "$mode" = live ]; then kill -0 "$child" 2>/dev/null && [ -n "$fix" ] && rcv=1; else [ -n "$rdy" ] && rcv=1; fi
      [ -n "$fix" ] && "$(field 5)" --self-test >/dev/null 2>&1 && st=1
      echo "$t,$mode,$a,$applied,$([ -n "$fix" ] && echo 1 || echo 0),$fix,$int,$rl,$rcv,$rec,$rdy,$launched,$st" >> "$csv"
      kill_all
      log "exp3 trial $t $mode $a: applied=$applied repaired=${fix:-NO} internal=${int:-} recovered=$rcv relaunch=${rec:-} ready=${rdy:-} attacked_launched=$launched"
  done; done; done
  secfix_clean
}

# RESUME FIX: tamper only after a healthy "integrity OK" heartbeat, at a random point
# in the 10 s heartbeat cycle, and count only post-tamper "hash mismatch" warnings
# (the old check matched the startup "no lineage record found" warning).
exp5_integrity_monitor() {
  local csv="$OUT/exp5_integrity_monitor.csv"
  echo "trial,warning_detected,warning_ms,critical_detected,critical_ms,failures_to_critical,false_alarms_before_tamper,tamper_offset_ms" > "$csv"
  local t
  for t in $(seq 1 "$TRIALS"); do
    kill_all; clean_artifacts
    local lg="$LOGS/exp5_t${t}.log"
    "$BIN" --scan-dir "$SCAN_DIR" --interval 999 --strategy pad_mutate >"$lg" 2>&1 &
    for _ in $(seq 1 600); do grep -q 'integrity OK' "$lg" && break; sleep 0.05; done
    local target t0 off wms= cms= f2c=0 fa deadline
    off=$(( RANDOM % 9500 )); sleep "$(printf '%d.%03d' $((off/1000)) $((off%1000)))"
    target="$(ls -t $MUTANT_GLOB 2>/dev/null | head -1)"
    fa="$(log_count 'hash mismatch|lineage file missing' "$lg")"
    t0=$(now_ms); [ -n "$target" ] && printf 'TAMPER' >> "$target"
    deadline=$(( t0 + 60000 ))
    while [ "$(now_ms)" -lt "$deadline" ]; do
      [ -z "$wms" ] && grep -q 'hash mismatch' "$lg" && wms=$(( $(now_ms) - t0 ))
      grep -Eq "$CRITICAL_PATTERN" "$lg" && { cms=$(( $(now_ms) - t0 )); break; }
      sleep 0.02
    done
    f2c="$(log_count 'hash mismatch' "$lg")"
    echo "$t,$([ -n "$wms" ] && echo 1 || echo 0),$wms,$([ -n "$cms" ] && echo 1 || echo 0),$cms,$f2c,$fa,$off" >> "$csv"
    kill_all
    log "exp5 trial $t: offset=$off warn=${wms:-none} critical=${cms:-none} failures=$f2c"
  done
}

exp6_kill_switch() {   # shutdown time + purge after trigger
  local csv="$OUT/exp6_kill_switch.csv"
  echo "trial,shutdown_ms,artifacts_purged,seed_removed,mutant_present_at_trigger,procs_at_trigger" > "$csv"
  local trig="$OUT/trigger_dir"
  for t in $(seq 1 "$TRIALS"); do
    kill_all; clean_artifacts; rm -rf "$trig" ./_ks_polymorph_seed
    cp "$BIN" ./_ks_polymorph_seed; chmod +x ./_ks_polymorph_seed
    POLYMORPH_AV_KILL_SWITCH="$trig" ./_ks_polymorph_seed --watchdog --scan-dir "$SCAN_DIR" --interval "$INTERVAL" >"$LOGS/exp6_t${t}.log" 2>&1 &
    sleep "$SETTLE"
    for _ in $(seq 1 50); do ls $MUTANT_GLOB >/dev/null 2>&1 && break; sleep 0.1; done
    local t0 sd=TIMEOUT mp=0 np seedgone=1
    ls $MUTANT_GLOB >/dev/null 2>&1 && mp=1
    np="$(scanner_pids | wc -w | tr -d ' ')"
    t0=$(now_ms); mkdir -p "$trig"
    local deadline=$(( t0 + 10000 ))
    while [ "$(now_ms)" -lt "$deadline" ]; do
      [ -z "$(scanner_pids)" ] && { sd=$(( $(now_ms) - t0 )); break; }
      sleep "0.$(printf '%03d' "$POLL_MS")"
    done
    sleep 0.5
    local purged=1; ls $MUTANT_GLOB >/dev/null 2>&1 && purged=0; [ -f "$LINEAGE" ] && purged=0
    [ -e ./_ks_polymorph_seed ] && seedgone=0
    echo "$t,$sd,$purged,$seedgone,$mp,$np" >> "$csv"
    rm -rf "$trig" ./_ks_polymorph_seed; kill_all
    log "exp6 trial $t: shutdown=$sd purged=$purged seed_removed=$seedgone mutant_present=$mp procs=$np"
  done
}

exp7_lineage_pruning() {   # mutants retained vs --max-generations N
  local csv="$OUT/exp7_lineage_pruning.csv"
  echo "trial,max_generations,mutants_on_disk,lineage_records,pass" > "$csv"
  local N=2
  for t in $(seq 1 "$TRIALS"); do
    kill_all; clean_artifacts
    cp "$BIN" ./_prune_seed 2>/dev/null
    local cur=./_prune_seed
    for gen in 1 2 3 4; do
      "$cur" --mutate-once --max-generations "$N" --strategy pad_mutate >"$LOGS/exp7_t${t}_g${gen}.log" 2>&1
      cur="$(ls -t $MUTANT_GLOB 2>/dev/null | head -1)"; if [ -z "$cur" ]; then cur=./_prune_seed; else cur="./$cur"; fi
    done
    local cnt rec pass
    cnt="$(ls $MUTANT_GLOB 2>/dev/null | wc -l | tr -d ' ')"
    rec="$([ -f "$LINEAGE" ] && wc -l < "$LINEAGE" | tr -d ' ' || echo 0)"
    pass=0; [ "$cnt" -le "$N" ] && pass=1
    echo "$t,$N,$cnt,$rec,$pass" >> "$csv"
    kill_all
    log "exp7 trial $t: N=$N mutants=$cnt records=$rec pass=$pass"
  done
  rm -f ./_prune_seed
}

exp8_overhead() {   # CPU%, RSS, disk written, mutation cost; protected vs baseline
  local csv="$OUT/exp8_overhead.csv"
  echo "trial,mode,cpu_pct,rss_mb,disk_bytes,mutation_ms,tree_cpu_pct,tree_rss_mb,tree_rss_peak_mb" > "$csv"
  local DUR="${OVERHEAD_SECONDS:-20}"
  for t in $(seq 1 "$TRIALS"); do
    for mode in protected baseline; do
      kill_all; clean_artifacts
      local args
      if [ "$mode" = protected ]; then args="--watchdog --scan-dir $SCAN_DIR --interval 2 --strategy pad_mutate";
      else args="--scan-dir $SCAN_DIR --interval 999 --strategy copy_rename"; fi
      "$BIN" $args >"$LOGS/exp8_${mode}_t${t}.log" 2>&1 &
      sleep "$SETTLE"
      local pid cpu rss
      pid="$(scanner_pids | awk '{print $1}')"
      # sample ps a few times over DUR, average
      local csum=0 rsum=0 n=0 i tree="$LOGS/exp8_${mode}_t${t}.tree"; : > "$tree"
      for i in $(seq 1 "$DUR"); do
        read -r c r <<<"$(ps -o %cpu=,rss= -p "$pid" 2>/dev/null)"
        [ -n "${c:-}" ] && { csum=$(python3 -c "print($csum+$c)"); rsum=$(( rsum + ${r:-0} )); n=$((n+1)); }
        ps -o %cpu=,rss= -p "$(scanner_pids | xargs | tr ' ' ',')" 2>/dev/null | awk '{c+=$1;r+=$2} END{if(NR)print c,r}' >> "$tree"
        sleep 1
      done
      cpu=$(python3 -c "print(round($csum/max($n,1),2))")
      rss=$(python3 -c "print(round($rsum/max($n,1)/1024.0,2))")
      local tstats; tstats="$(awk '{c+=$1;r+=$2;if($2>m)m=$2} END{if(NR)printf "%.2f,%.2f,%.2f",c/NR,r/NR/1024,m/1024; else printf ",,"}' "$tree")"
      # disk written by mutation = sum of mutant sizes
      local disk=0 m
      for m in $MUTANT_GLOB; do [ -f "$m" ] && disk=$(( disk + $(wc -c < "$m") )); done
      # mutation cost: time one --mutate-once
      kill_all
      local mt0 mt1
      mt0=$(now_ms); "$BIN" --mutate-once --strategy pad_mutate >/dev/null 2>&1; mt1=$(now_ms)
      echo "$t,$mode,$cpu,$rss,$disk,$(( mt1 - mt0 )),$tstats" >> "$csv"
      kill_all; clean_artifacts
      log "exp8 trial $t $mode: cpu=$cpu%% rss=${rss}MB disk=${disk}B"
    done
  done
}

# ------------------------------- runner -------------------------------------
if ! [ -x "$BIN" ]; then echo "BIN not found or not executable: $BIN" >&2; exit 1; fi

ARGS=()
while [ $# -gt 0 ]; do
  case "$1" in
    --trials) TRIALS="$2"; shift 2;;
    all) ARGS=(1 2 3 4 5 6 7 8); shift;;
    *) ARGS+=("$1"); shift;;
  esac
done
[ "${#ARGS[@]}" -eq 0 ] && { echo "usage: $0 [--trials N] all | <experiment numbers>"; exit 1; }

log "harness start — bin=$BIN trials=$TRIALS out=$OUT"
for e in "${ARGS[@]}"; do
  case "$e" in
    1) exp1_baseline_scan;;
    2) exp2_proc_termination;;
    3) exp3_binary_replacement;;
    4) exp4_mutation_chain;;
    5) exp5_integrity_monitor;;
    6) exp6_kill_switch;;
    7) exp7_lineage_pruning;;
    8) exp8_overhead;;
    *) echo "unknown experiment: $e" >&2;;
  esac
done
kill_all; clean_artifacts
log "done. CSVs in $OUT — run: python3 analyze.py $OUT"
