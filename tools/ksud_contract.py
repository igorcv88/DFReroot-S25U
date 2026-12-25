"""Does a bundled ksud implement the contract DFReroot waits on?

This module exists because a physical run failed for want of it on
2026-12-25, and the failure was invisible to every gate the repository had.

The OWO daemon asset was replaced with a build promoted to RMGLabs-Payloads'
LAB feed. That promotion workflow builds with `staging_profile=rmg`, so the
daemon it produces stages through /data/local/tmp and carries none of the
DFR post-root machinery. The chain then did this:

    TRIG ok i=4 t_ms=600
    [DFR][BOOTSTRAP] PASS helper=-E2BIG namespace=private bind=complete
    runAll done res=0
    [DFR][POST_ROOT] FAIL timeout after 120s: stale boot_id
    [DFR][RUN] FAIL no verified same-boot POST_ROOT_COMPLETE

Every identity gate passed - the digest agreed with the C profile, the JSON
profile, KsudStage and the staged copy, and the staged copy was re-verified
from its own bytes. The native chain completed in full. The daemon ran. It
simply was never going to write /data/system/dfreroot-post-root, because
that string is not in it.

The lesson is AGENTS.md 3.5 applied one layer out: a digest is evidence about
WHICH bytes shipped, and carries nothing about what those bytes do. The app
blocks for 120 s on a record only a dfreroot-profile daemon publishes, so the
presence of that contract has to be read out of the bytes like any other
claim.

Two groups, for two different reasons:

  - the DFR records are REQUIRED, because the app waits on them. Their
    absence is the failure above.
  - the RMG staging paths are FORBIDDEN, and not merely as a proxy for the
    wrong profile: they live under /data/local/tmp, so a chain depending on
    one depends on a world-writable path, which AGENTS.md 3.6 forbids
    outright. That half would still refuse a daemon that somehow carried
    both.

A string search cannot prove the daemon's logic is correct; it proves the
contract's own literals were compiled in. That is strictly more than a digest
says, and the boundary is stated rather than implied.
"""

# The three records the app reads. /data/system/dfreroot-post-root is the one
# whose absence produced the failure; the other two are published by the same
# dfreroot-profile code path, so a build missing any of them is not the build
# the app expects.
DFR_REQUIRED = (
    b"/data/system/dfreroot-post-root",
    b"/data/system/dfreroot-ksu-ready",
    b"/data/system/dfreroot-ko-loaded",
)

# What an rmg-profile build carries in their place.
RMG_FORBIDDEN = (
    b"/data/local/tmp/.ksud-stage",
    b"/data/local/tmp/.rmg-ksu-late-load-ready",
)


def evaluate(asset_bytes):
    """Return (verdict, failures) for one daemon's bytes.

    verdict is PASS, FAIL or UNVERIFIED. UNVERIFIED is for bytes that could
    not be read at all: absence of evidence is not a pass, and the caller
    decides whether a missing asset is itself a refusal - it already does,
    separately, since the digest gate cannot run either.
    """
    if asset_bytes is None:
        return "UNVERIFIED", []
    failures = []
    missing = [t.decode() for t in DFR_REQUIRED if t not in asset_bytes]
    present = [t.decode() for t in RMG_FORBIDDEN if t in asset_bytes]
    if missing:
        failures.append(
            "the bundled daemon does not carry the DFR post-root contract "
            "(%s absent); a build with another staging profile never writes "
            "the record the app waits on, so POST_ROOT times out with a stale "
            "boot_id while every identity gate passes" % ", ".join(missing))
    if present:
        failures.append(
            "the bundled daemon stages through a world-writable path (%s); "
            "that is the dependency AGENTS.md 3.6 forbids, and the dfreroot "
            "staging profile exists to avoid it" % ", ".join(present))
    return ("FAIL" if failures else "PASS"), failures
