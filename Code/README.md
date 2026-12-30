# PolymorphicAV — Integrated Prototype

A proof-of-concept **self-mutating, self-protecting antimalware scanner**, built as
part of the *Polymorphic Self-Protecting Antimalware: Applying Moving-Target Defense
to an Open-Source AV Engine* research project.

**Platforms:** macOS (ClamAV scanning + mutation + watchdog) and Windows 11
(mutation + lineage + monitor + watchdog; ClamAV is unavailable natively on
Windows, so scanning degrades gracefully). For the Windows-in-a-VM (UTM)
guide, see **[WINDOWS.md](WINDOWS.md)**.

This folder integrates the two earlier prototypes:

| Previous prototype | What it contributed | Status in this build |
|---|---|---|
| `Code_ClamAV/` (PolyMorphAV POC) | ClamAV scanning, copy-and-rename "mutation", heartbeat, watchdog relaunch | Integrated and extended |
| `Code/` (polymorph_runner skeleton) | Binary-level mutation engine concept (mutators, parsers, lineage idea) | Concept integrated; engine reimplemented as working strategies |

## Architecture

```
                ┌────────────────────────────────────────────┐
                │              WATCHDOG MODE                 │
                │  (--watchdog: twin monitoring)             │
                │  reads lineage.log → relaunches the        │
                │  NEWEST mutant whenever the child dies     │
                └──────────────────┬─────────────────────────┘
                                   │ spawns
                                   ▼
                ┌────────────────────────────────────────────┐
                │               CHILD MODE                   │
                │                                            │
                │  loop every --interval seconds:            │
                │    1. Scanner   → ClamAV scan of --scan-dir│
                │    2. Mutator   → produce a new mutant of  │
                │                   itself + lineage record  │
                │                                            │
                │  background thread:                        │
                │  Monitor     → heartbeat + integrity check │
                │                of the current mutant       │
                └────────────────────────────────────────────┘
                                   │ appends
                                   ▼
                        lineage.log (generation | timestamp |
                        strategy | sha256 | path)
```

### Components

- **`src/scanner.cpp`** — ClamAV-backed scanner (`cl_engine_new` / `cl_load` /
  `cl_scanfile`). ClamAV is **optional at build time**: if `libclamav` is not
  found via pkg-config, the project still builds and every scanning call
  degrades gracefully (`Scanner::available() == false`).
- **`src/mutator.cpp`** — the self-mutation engine. Two strategies:
  - `copy_rename` — baseline from the original POC: byte-identical copy of the
    running binary under a random name (simulated mutation).
  - `pad_mutate` — **real byte mutation**: appends a random-length block of
    random bytes to the binary, changing its size, layout, and SHA-256. On
    macOS the mutant is then **re-signed ad-hoc** (`codesign --force --sign -`)
    so it remains executable on Apple Silicon — this addresses the
    "code signing / OS trust" challenge raised in the paper's evaluation plan.
  - Every mutant is recorded in `lineage.log` with its generation number,
    timestamp, strategy, and SHA-256.
- **`src/monitor.cpp`** — heartbeat thread that *also* verifies the newest
  lineage record against the file on disk (integrity verification — the
  original POC's monitor only printed a heartbeat). It tracks consecutive
  integrity failures and, after a configurable threshold (default 3), logs a
  `[CRITICAL]` anomaly alert so repeated tampering or corruption of the
  current mutant is surfaced as an escalation event.
- **`src/main.cpp`** — orchestrator. Child mode (scan → mutate → sleep) and
  watchdog mode. The watchdog relaunches the **newest mutant from the lineage
  log**, not merely "the binary on disk" as in the original POC.
- **`src/sha256.cpp`** — dependency-free SHA-256 used for lineage integrity.

## Build

### Prerequisites

| Tool | Required | Notes |
|---|---|---|
| cmake | Yes | ≥ 3.18 |
| clang++ / g++ | Yes | C++17 |
| ClamAV | Optional | `brew install clamav` then `freshclam` to enable scanning |

### Quick start (macOS)

```sh
./build_macos.sh          # configures + builds into build/
./run.sh --help           # builds if needed, then shows usage
```

Without ClamAV installed the build succeeds and runs with scanning disabled —
useful for demonstrating the mutation/watchdog components alone.

### Quick start (Windows 11)

```bat
build_windows.bat         # Visual Studio generator; output in build\Release\
```

See [WINDOWS.md](WINDOWS.md) for the full UTM VM setup, Defender notes, and
the macOS/Windows behavior differences.

## Usage

```sh
# Normal child mode: scan ./samples, mutate itself every 30 s
./run.sh

# One-shot mutation (good for demos/tests)
./run.sh --mutate-once --strategy pad_mutate

# Watchdog (twin monitoring): keeps a child alive, relaunching the newest mutant
./run.sh --watchdog

# Options
#   --scan-dir DIR            directory to scan (default ./samples)
#   --interval SEC            seconds between mutation cycles (default 30)
#   --strategy NAME           copy_rename | pad_mutate (default pad_mutate)
#   --max-generations N       keep only the N most recent generations in the
#                             lineage log; older mutants are deleted each cycle
#                             (default: 0 = unlimited, pruning disabled)
#   --self-test               print a status line and exit (used internally
#                             to verify mutants are still executable)
```

If `freshclam` installed signatures somewhere non-standard, point the scanner
at them with `CLAMAV_DB_DIR=/path/to/db ./run.sh` (probed by default:
`/opt/homebrew/var/lib/clamav`, `/usr/local/var/lib/clamav`, `/var/lib/clamav`).

### Kill switch (self-removal)

If a folder named **`remove-poly`** exists at the drive root —
`/remove-poly` on Unix, `%SystemDrive%\remove-poly` (e.g. `C:\remove-poly`)
on Windows — the program removes itself:

1. **From memory:** the child and/or watchdog notice the trigger within
   ~100 ms (checked during every sleep), shut down their threads, and exit.
   The watchdog also stops its child.
2. **From startup:** every artifact is purged from disk — all `polymorph_g*`
   mutants, `lineage.log`, and the running executable itself — so there is
   nothing left to relaunch. (The prototype registers no autostart entries;
   purging the binaries *is* startup removal. On Windows a running `.exe`
   cannot be deleted, so it is scheduled for deletion at next reboot via
   `MoveFileEx(MOVEFILE_DELAY_UNTIL_REBOOT)`.)

```sh
# macOS (root required to create a folder at /):
sudo mkdir /remove-poly          # next cycle: program removes itself
sudo rmdir /remove-poly          # re-arm

# Windows (in the VM):
md C:\remove-poly                # triggers removal
rmdir C:\remove-poly             # re-arm
```

For demos/tests without root, override the trigger location with the
`POLYMORPH_AV_KILL_SWITCH` env var (any existing path triggers it):

```sh
POLYMORPH_AV_KILL_SWITCH=/tmp/my-trigger ./run.sh
```

The program also refuses to *start* (and purges immediately) if the trigger
is already present when launched.

### Verifying mutation

```sh
./run.sh --mutate-once                 # creates polymorph_g1_<hex>
shasum -a 256 polymorph_g1_*           # hash differs from the original binary
cat lineage.log                        # generation | timestamp | strategy | sha256 | path
./polymorph_g1_<hex> --mutate-once     # the mutant itself runs and mutates again
```

### Scanning the EICAR test file

`samples/EICAR.txt` is the industry-standard EICAR test string (safe). With
ClamAV + signatures installed, a scan cycle reports it as `Eicar-Signature`.

## Notes & limitations (prototype scope)

- `pad_mutate` changes file bytes/hash but does not alter executed code; a
  full metamorphic engine (instruction substitution, section re-encoding with
  a decryption bootstrap) is future work. `copy_rename` is kept as the
  baseline for comparison experiments.
- Lineage and mutant files are written to the current working directory.
- **Code signing (macOS/Apple Silicon):** appending trailing padding makes
  `codesign` reject *strict* validation, but the kernel validates signatures
  page-by-page — trailing bytes outside the mapped pages leave every signed
  page intact, so mutants remain executable. The prototype verifies this
  empirically with a `--self-test` spawn after every mutation instead of
  assuming. Production deployments would still want a trusted signing
  identity (discussed in the paper's OS-trust section).
- On POSIX the watchdog `fork`/`exec`s children and owns their PIDs, so a
  watchdog shutdown (SIGINT/SIGTERM) also stops the child cleanly — no
  orphans. The Windows fallback uses `system()`.
- Every mutant is self-tested (`--self-test`) after creation; a failed
  self-test is logged as an error but the mutant is kept for analysis.

## Verified behavior (macOS arm64, ClamAV 1.5.5)

- EICAR test file detected each scan cycle (`Eicar-Test-Signature`).
- Mutation chain: gen 1 mutant runs, mutates itself into gen 2, etc.; each
  generation has a distinct SHA-256 recorded in `lineage.log`.
- Monitor reports `integrity OK` and hashes the current mutant each cycle.
- Watchdog relaunches the **newest lineage mutant** after a child kill, and
  shuts its child down cleanly on SIGTERM (no orphaned processes).
- Kill switch: trigger folder appearing mid-run stops child and watchdog
  within ~100 ms and purges all mutants, the lineage log, and the running
  executable (tested in both child and watchdog modes).