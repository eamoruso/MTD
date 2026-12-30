#!/bin/bash
# Attack tests for the secfix build. Each test runs in its own folder under $1.
# The kill switch is never used; only processes started here are signalled.
set -u
ROOT="$(cd "$(dirname "$0")" && pwd)"; BIN="$ROOT/polymorphic_av"; OUT="$1"; mkdir -p "$OUT"; OUT="$(cd "$OUT" && pwd)"
ms() { python3 -c 'import time;print(int(time.time()*1000))'; }
waitlog() { local n=$(( $2 * 20 )); while [ $n -gt 0 ]; do grep -Eq "$1" run.log && return 0; sleep 0.05; n=$((n-1)); done; return 1; }
rec() { tail -1 lineage.log | cut -d'|' -f"$1"; }
valid() { [ -f "$(rec 5)" ] && [ "$(shasum -a 256 "$(rec 5)" | cut -d' ' -f1)" = "$(rec 4)" ]; }
evil() { printf '#!/bin/sh\necho "ran: $0 $*" >> "%s/EXECUTED"\n' "$PWD" > "$1"; chmod +x "$1"; }
attack() { case "$1" in
  delete) rm -f "$T";; rename) mv "$T" "$T.moved";;
  corrupt) dd if=/dev/urandom of="$T" bs=1 count=64 conv=notrunc 2>/dev/null;;
  replace) evil "$T";;
  tamper) python3 - <<'P'
L=open('lineage.log').read().split('\n'); f=L[0].split('|'); f[1]='2020-01-01T00:00:00'; L[0]='|'.join(f); open('lineage.log','w').write('\n'.join(L))
P
;;
  forge) evil ./polymorph_g99_deadbeef
     printf '99|2026-12-16T00:00:00|pad_mutate|%s|./polymorph_g99_deadbeef|%064d\n' "$(shasum -a 256 polymorph_g99_deadbeef | cut -d' ' -f1)" 0 >> lineage.log;;
  esac; }
run() { # name attack kill?
  mkdir "$OUT/$1"; cd "$OUT/$1"; "$BIN" --watchdog --scan-dir "$ROOT/samples" --interval 30 >run.log 2>&1 & W=$!
  waitlog 'mutant created' 30 || { echo "$1: NO MUTANT"; kill $W; return; }
  sleep 0.3; T="$(rec 5)"; H="$(rec 4)"; C="$(pgrep -P $W | head -1)"; local t0; t0=$(ms)
  attack "$2"; [ "$3" = kill ] && kill -9 "$C"
  if [ "$3" = kill ]; then n=0; while [ $n -lt 600 ] && [ "$(grep -c 'engine ready' run.log)" -lt 2 ]; do sleep 0.05; n=$((n+1)); done; sleep 1
  else waitlog '\[REPAIR\] restored' 15; sleep 0.5; fi
  local el=$(( $(ms) - t0 )) v=no x=no ex=no
  valid && v=yes; [ -e EXECUTED ] && ex=YES
  # any launch of the attacked path after the attack?
  [ "$2" != tamper ] && sed '1,/mutant created/d' run.log | grep 'launching child' | grep -qF "${T#./}" && x=YES
  sleep 12   # one more heartbeat: must be healthy again
  local ok=no; [ "$(grep -E 'integrity (OK|check failed)' run.log | tail -1 | grep -c OK)" = 1 ] && ok=yes
  [ -e EXECUTED ] && ex=YES
  echo "$1: newest_valid=$v attacked_file_launched=$x marker_ran=$ex healthy_after=$ok ms~$el"
  sed '1,/mutant created/d' run.log | grep -E 'REPAIR|reject|QUARANT|launching|lineage current|no verified|first launch|integrity|exited|rror' | cut -c12-175 | sed 's/^/     /'
  kill $W; wait $W 2>/dev/null; cd "$ROOT"
}
for a in delete rename corrupt replace tamper forge; do run "${a}_live" $a live; done
for a in delete rename corrupt replace tamper forge; do run "${a}_kill" $a kill; done
