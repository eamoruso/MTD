#!/bin/sh
# Convenience runner: builds if needed, makes sure ./samples exists,
# then runs the AV with the given arguments (default: normal child mode).
set -e
cd "$(dirname "$0")"

if [ ! -x build/polymorphic_av ]; then
    ./build_macos.sh
fi

mkdir -p samples

exec ./build/polymorphic_av "$@"