#!/bin/sh
# Build and run the host-side target-profile test suite (no Android required).
set -eu
cd "$(dirname "$0")/../.."
JNI=app/src/main/jni
CC="${CC:-cc}"
OUT="$(mktemp -d)"
trap 'rm -rf "$OUT"' EXIT
"$CC" -std=c11 -Wall -Wextra -I "$JNI" \
    -o "$OUT/test_tp" \
    tools/tests/test_target_profile.c \
    "$JNI/target_profile.c" \
    "$JNI/sha256.c"
"$OUT/test_tp"

# The Apply Modules transport hashes and execs one fd with execveat. Prove the
# mismatch refusal and the task name required by the paired module on the host.
sh tools/tests/test_verified_exec.sh

# The soft-reboot root transport: the fork, the two channels, the deadline and
# one negative case per privileged step, with KernelSU faked. The device half
# cannot run here, which is exactly why the steps are behind an interface.
sh tools/tests/test_su_core.sh

# The JNI payload holds every fail-closed gate; syntax-check it here too so a
# typo in one costs a second on any host instead of a whole signed NDK build.
sh tools/tests/exp_syntax_check.sh

# The job probe's per-job block extractor. It has been wrong twice - a fixed
# line count that bled into the next job, then a header matcher that required
# `#` and so excluded every NAMESPACED job, i.e. both of ours. Fixtures carry
# both real header shapes, because the second defect passed a test whose
# fixture was invented from memory.
sh tools/tests/test_job_probe_extractor.sh

# Gate G rule tests: the modversion coverage requirement, on synthetic .ko files.
# Pure host Python - no kernel, no NDK, no device.
python3 tools/tests/test_ko_audit.py

# AVB provenance gate: every element's negative case, on scratch copies of the
# committed evidence. Nothing here touches the device.
python3 tools/tests/test_verify_zzic_avb.py

# Gate G derived-symvers route: the derivation rules and ko_audit's demand for a
# provenance record. Synthetic witness modules; no firmware binary needed.
python3 tools/tests/test_derive_symvers.py

# Assembly/native/UI ordering cannot run on the host, so guard the exact
# branch/order shape that keeps finit_module errors and dfm3 fail-closed.
python3 tools/tests/test_post_root_contract.py
# The remote NetworkStack preflight must remain before transaction 5 and must
# exercise only non-destructive syscall families.
python3 tools/tests/test_dzif_preflight_static.py


# The companion's attestation script, EXTRACTED from Attestation.kt and run
# against a fake daemon. Kotlin cannot be compiled here, so the script was
# guarded only by static text checks - and those cannot see that
# `S=$(... | head -1); RC=$?` records head's status rather than the daemon's.
# That defect shipped and was found in review, not by this suite.
python3 tools/tests/test_companion_attest_script.py
# Refuse missing build identities before importing the transient DFR candidate.
python3 tools/tests/test_dfr_transient_import.py

# The descriptor-passing helper. Both of these existed, passed, and were called
# by nothing - which is the same defect as a gate enforced in one entry point
# (AGENTS.md 3.2) wearing a test's clothes, and worse here because dfr_scm.h
# claims in its own comment that the round trip is tested.
#
# The syntax pass compiles splicehelper.c for aarch64 against declaration-only
# stubs: the helper is freestanding, runs inside crash_dump64, and a typo in it
# is a silent fallback to the slow path rather than a build failure.
sh tools/tests/splice_syntax_check.sh
# A real socketpair round trip over the exact byte layout the helper sends, plus
# one negative case per way a control message can be malformed. A misplaced
# field does not fail to compile - it delivers no descriptor and the chain takes
# the slow path forever while looking healthy.
cc -I app/src/main/jni -o "${TMPDIR:-/tmp}/dfr_scm_test.$$" tools/tests/test_dfr_scm.c
"${TMPDIR:-/tmp}/dfr_scm_test.$$"
rm -f "${TMPDIR:-/tmp}/dfr_scm_test.$$"
# The loop helper's control protocol, run against the SHIPPED splicehelper.c
# with only its three syscall wrappers swapped. A short read on the control
# pipe that is not reassembled desynchronises the offset stream, and every
# splice afterwards writes the WRONG WORD into the page cache while still
# reporting 16 bytes moved. The syntax pass cannot see that.
cc -O1 -Wall -Werror -o "${TMPDIR:-/tmp}/dfr_loop_test.$$" tools/tests/test_helper_loop.c
"${TMPDIR:-/tmp}/dfr_loop_test.$$"
rm -f "${TMPDIR:-/tmp}/dfr_loop_test.$$"
# Whether a bundled ksud implements the contract the app blocks on, which no
# digest can say. Written after a run completed the whole native chain and
# then failed at POST_ROOT because the daemon shipped was built for a
# different staging profile and never writes the record.
python3 -I tools/tests/test_ksud_contract_host.py
