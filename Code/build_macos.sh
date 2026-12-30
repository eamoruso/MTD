#!/bin/sh
# Build PolymorphicAV on macOS.
# ClamAV is optional: if libclamav is not found the project still builds
# with scanning disabled (mutation + watchdog components remain active).
set -e
cd "$(dirname "$0")"

cmake -S . -B build -DUSE_SYSTEM_CLAMAV=AUTO
cmake --build build -j

echo ""
echo "Build complete: build/polymorphic_av"
echo "Try: ./run.sh --help"