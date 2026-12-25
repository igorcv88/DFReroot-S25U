#!/usr/bin/env python3
"""Negative cases for tools/ksud_contract.py.

AGENTS.md 5: "Every new gate needs its negative cases, one per element. A
gate that cannot fail is not a gate." This one was written after a gate that
did not exist let a wrong daemon ship, so each element is exercised against
bytes that are missing it.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import ksud_contract as kc  # noqa: E402

failures = []
checks = 0


def check(label, ok):
    global checks
    checks += 1
    print(("  ok  - " if ok else "  FAIL- ") + label)
    if not ok:
        failures.append(label)


GOOD = b"x" + b"".join(kc.DFR_REQUIRED) + b"y"

check("a daemon with all three DFR records passes",
      kc.evaluate(GOOD) == ("PASS", []))

# One negative per required record. Each on its own, because a gate that only
# notices when all three are gone would have passed the RMG daemon if a
# future build happened to carry one of them.
for missing in kc.DFR_REQUIRED:
    bytes_ = GOOD.replace(missing, b"")
    verdict, msgs = kc.evaluate(bytes_)
    check("a daemon missing %s refuses" % missing.decode(), verdict == "FAIL")
    check("the refusal names %s" % missing.decode(),
          any(missing.decode() in m for m in msgs))

# One negative per forbidden path, and each refuses on its own merits: these
# are world-writable, so one is enough even beside a complete DFR contract.
for bad in kc.RMG_FORBIDDEN:
    verdict, msgs = kc.evaluate(GOOD + bad)
    check("a daemon carrying %s refuses" % bad.decode(), verdict == "FAIL")
    check("the refusal names %s as world-writable" % bad.decode(),
          any(bad.decode() in m and "world-writable" in m for m in msgs))

# The RMG daemon's actual shape: no DFR records, both staging paths.
rmg = b"junk" + b"".join(kc.RMG_FORBIDDEN) + b"junk"
verdict, msgs = kc.evaluate(rmg)
check("the rmg-profile shape refuses", verdict == "FAIL")
check("and gives both reasons, not one", len(msgs) == 2)
check("one of them is the post-root record the app waits on",
      any("/data/system/dfreroot-post-root" in m for m in msgs))

# Missing evidence is never a pass (AGENTS.md 2).
check("unreadable bytes are UNVERIFIED, not PASS",
      kc.evaluate(None) == ("UNVERIFIED", []))
check("UNVERIFIED is not PASS", kc.evaluate(None)[0] != "PASS")

# The literals are byte strings. A str would silently never match a bytes
# haystack, which is the same class of mistake as comparing a verdict to a
# subcommand.
check("every required literal is bytes",
      all(isinstance(t, bytes) for t in kc.DFR_REQUIRED))
check("every forbidden literal is bytes",
      all(isinstance(t, bytes) for t in kc.RMG_FORBIDDEN))
check("every forbidden literal is under a world-writable directory",
      all(t.startswith(b"/data/local/tmp") for t in kc.RMG_FORBIDDEN))

# The real assets, as shipped.
for name in ("ksud", "ksud-dzif", "ksud-dzif-owo"):
    asset = ROOT / "app/src/main/assets" / name
    if asset.is_file():
        check("bundled %s carries the DFR contract" % name,
              kc.evaluate(asset.read_bytes())[0] == "PASS")

print("ksud_contract: %d checks, %d failures" % (checks, len(failures)))
sys.exit(1 if failures else 0)
