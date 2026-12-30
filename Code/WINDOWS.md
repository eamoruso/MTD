# Running PolymorphicAV on Windows 11 (UTM VM)

This guide covers building and running the prototype inside a **Windows 11
ARM64 virtual machine on Apple Silicon via UTM**.

## 1. Create the VM (on macOS)

1. Install [UTM](https://mac.getutm.app/) (or download the free build from
   GitHub if you don't need the Mac App Store version).
2. Download a **Windows 11 ARM64 ISO** (UTM's gallery offers one directly:
   *Virtualization → Create a New VM → Apple Virtualization → Windows*, or
   grab the ISO from Microsoft's Windows 11 ARM evaluation center).
3. Suggested VM settings:
   - **4+ GB RAM**, **2+ CPU cores**, **60+ GB disk**
   - Display: `retina` mode for a usable resolution
   - Enable **Install drivers (SPICE tools)** after first boot — this gives
     you shared clipboard, better display, and network. In Windows: mount the
     SPICE ISO drive and run `spice-guest-tools.exe`.
4. During Windows setup on ARM64 you may be asked for a network bypass
   (OOBE\BYPASSNRO) if you want a local account — optional.

## 2. Get the code into the VM

Any of these work:
- **Shared directory** (UTM: VM settings → Drivers/Shared Directory, requires
  SPICE guest tools), or
- **Copy/paste** via the SPICE clipboard, or
- Push the folder to a **GitHub repo** in the VM and `git clone` it.

You'll end up with a `Code/` folder inside the VM, e.g.
`C:\Users\ed\Desktop\Code`.

## 3. Install build tools (inside the VM)

PolymorphicAV needs **CMake** and an **MSVC C++17 compiler**. The easiest
path is Visual Studio 2022 Community (free):

1. Download *Visual Studio 2022 Community* → in the installer select the
   **"Desktop development with C++"** workload (this includes the ARM64
   toolset and bundled CMake).
2. No separate ClamAV install is needed (see limitations below).

Alternative: `winget install Kitware.CMake` plus LLVM's Windows ARM64 build —
but Visual Studio is the smoothest.

## 4. Build

From **"Developer PowerShell for VS 2022"** (or a plain cmd if cmake is on
PATH), in the `Code/` folder:

```bat
build_windows.bat
```

or manually:

```bat
cmake -S . -B build -G "Visual Studio 17 2022" -A ARM64
cmake --build build --config Release
```

Result: `build\Release\polymorphic_av.exe`.

## 5. Run

```bat
cd build\Release

REM One-shot mutation (creates polymorph_g1_<hex>.exe + lineage.log)
polymorphic_av.exe --mutate-once

REM Normal mode: scan + mutate every 30 s (scanning is disabled on Windows,
REM mutation/lineage/monitor/watchdog all work)
polymorphic_av.exe --interval 10

REM Watchdog (twin monitoring): relaunches the newest mutant on child death.
REM Press Ctrl+C to stop both processes.
polymorphic_av.exe --watchdog --interval 10
```

Verify mutation like on macOS:

```bat
certutil -hashfile polymorph_g1_*.exe SHA256
type lineage.log
polymorph_g1_<hex>.exe --mutate-once
```

## Kill switch (self-removal)

Creating a folder named `remove-poly` at the system drive root makes the
program remove itself — from memory (processes exit within ~100 ms, watchdog
stops its child) and from startup (all mutants, `lineage.log`, and the
executable are purged from disk):

```bat
md C:\remove-poly      :: triggers removal on the next check
rmdir C:\remove-poly   :: re-arm
```

Windows quirk: a running `.exe` cannot be deleted while the process lives,
so the executable is scheduled for deletion **at next reboot** via
`MoveFileEx(MOVEFILE_DELAY_UNTIL_REBOOT)`; mutants and the lineage log (not
locked) are deleted immediately. For demos without touching `C:\`, set
`POLYMORPH_AV_KILL_SWITCH=C:\some\path` to override the trigger location.

## Windows behavior notes

- **ClamAV is not available natively on Windows.** The project builds in
  "scan disabled" mode: `Scanner::available()` returns false, the scanner
  logs a warning each cycle, and the mutation / lineage / monitor / watchdog
  components run unchanged. For a full scan demo in a VM, run the Linux
  build inside **WSL2** instead (same source tree, `brew`→`apt install
  clamav`).
- **Code signing:** unlike macOS, Windows does not enforce code signatures
  for locally built executables, so appending padding to the `.exe` and
  running the mutant works without any re-signing step.
- **Windows Defender:** expect Defender to (a) detect `samples\EICAR.txt` —
  that's the intended demo — and (b) possibly flag/quarantine the mutant
  `.exe` files as "unrecognized app". For a smooth demo, add the build
  folder as a Defender **exclusion** (Windows Security → Virus & threat
  protection → Exclusions), or be ready to restore from quarantine.
- **Watchdog shutdown:** the Windows watchdog uses `system()` to spawn the
  child; Ctrl+C is delivered to the whole console, so both processes shut
  down together (no orphans).
- Paths with spaces (e.g. `C:\Users\Ed Amoruso\...`) are handled — the code
  quotes every path it passes to the shell.

## Cross-platform source map

| Concern | macOS | Windows |
|---|---|---|
| Executable path | `_NSGetExecutablePath` | `GetModuleFileNameA` |
| Child spawn | `fork`/`execv` + `waitpid` | `system()` (console Ctrl+C stops both) |
| Mutant re-signing | ad-hoc `codesign` attempt | not needed |
| Self-test redirect | `>/dev/null` | `>nul` |
| Scanning | ClamAV via pkg-config | unavailable (graceful) |