@echo off
REM Build PolymorphicAV on Windows 11 (ARM64 or x64).
REM ClamAV is not available natively on Windows, so this builds in
REM "scan disabled" mode: the mutation, lineage, monitor and watchdog
REM components all work; scanning reports unavailable.
REM
REM Prerequisite: Visual Studio 2022 with "Desktop development with C++"
REM (run this from a "Developer PowerShell for VS 2022", or anywhere if
REM cmake and the VS generator are on PATH).

cd /d "%~dp0"

cmake -S . -B build -G "Visual Studio 17 2022" -A ARM64
if errorlevel 1 (
    echo ARM64 generator failed; falling back to default architecture...
    cmake -S . -B build -G "Visual Studio 17 2022"
    if errorlevel 1 goto :fail
)
cmake --build build --config Release
if errorlevel 1 goto :fail

echo.
echo Build complete: build\Release\polymorphic_av.exe
echo Try: build\Release\polymorphic_av.exe --help
exit /b 0

:fail
echo Build FAILED - see messages above.
exit /b 1