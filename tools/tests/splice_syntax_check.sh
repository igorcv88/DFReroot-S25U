#!/bin/sh
# Host syntax pass over the injected helper, with no NDK installed.
#
# splicehelper.c is the most dangerous file in the tree to get wrong: patch #1
# writes it into crash_dump64's page cache and patch #2 executes it there. It is
# built only by build-splice.sh with the NDK, so before this check the first
# reader of a change to it was the compiler inside CI and the first executor was
# the device.
#
# It is aarch64 freestanding code with register clobbers the host compiler
# rejects, so this compiles it FOR aarch64 with -nostdinc against the
# declarations in tools/tests/splicestub/. That checks it PARSES AND TYPES for
# the target it actually runs on - not that it links, and not that it works.
set -eu
cd "$(dirname "$0")/../.."
CC="${CC:-clang}"
if ! "$CC" --print-targets 2>/dev/null | grep -q aarch64; then
    echo "skip  app/src/main/jni/splicehelper.c (no aarch64 target in $CC)"
    exit 0
fi
"$CC" -fsyntax-only -target aarch64-linux-android30 -ffreestanding -nostdinc \
    -std=gnu17 -include tools/tests/splicestub/splicestub.h \
    -D DFR_SPLICE_SYNTAX_CHECK=1 \
    app/src/main/jni/splicehelper.c
echo "ok  app/src/main/jni/splicehelper.c (host syntax pass, aarch64)"
