#!/usr/bin/env python3
"""Import the *reviewed* DFR transient ksud from an RMGLabs workflow artifact.

Usage (from DFReroot-S25U repository root):
  python3 tools/import_dfr_transient_owo.py /path/to/unpacked-review --run-id N --verify-only
  python3 tools/import_dfr_transient_owo.py /path/to/unpacked-review --run-id N

Only the OWO daemon asset and its existing C/Kotlin/JSON pins are updated.
The original RMGLabs /data/adb/ksud, all other firmware profiles and the DFR
root-status rules are untouched. Run this only after the exact private build
finished successfully, then review the Git diff before committing.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ksud_contract  # noqa: E402  (needs the path above)

ROOT = Path(__file__).resolve().parent.parent
# Which reviewed dfreroot candidate this run imports. Both are built by the
# same workflow from the same patch chain; keepsf adds the zygote-only teardown
# patch, so its daemon carries a second subcommand and nothing else differs.
#
# The candidate is named explicitly rather than sniffed, because the build
# provenance cannot tell them apart: ksu_patches lists neither
# managerless-app-grants nor restricted-teardown, so two different binaries
# produce provenance that reads identically but for the digest and the name.
# What actually binds the keepsf candidate to its patch is REQUIRED_MARKERS
# below, read out of the compiled bytes.
CANDIDATES = {
    "transient": (
        "ksud-pa3q-S938BXXUCDZIF-OWO-dfreroot-transient-review-v3.3.0",
        "android15-6.6_kernelsu-pa3q-S938BXXUCDZIF-OWO-"
        "dfreroot-managerless-review-v3.3.0.ko",
    ),
    "keepsf": (
        "ksud-pa3q-S938BXXUCDZIF-OWO-dfreroot-keepsf-review-v3.3.0",
        "android15-6.6_kernelsu-pa3q-S938BXXUCDZIF-OWO-"
        "dfreroot-managerless-review-v3.3.0.ko",
    ),
}
NAME = None  # bound from --candidate in main()
KO = None
TARGET = "pa3q-S938BXXUCDZIF"
KERNEL = "6.6.127-android15-8-p33f4ffe-abogkiS938BXXUCDZIF-4k"
# The predecessor this import replaces: the audited managerless Secure Late-Load
# daemon from run 43296818818, pinned in f1597e1.
# The predecessor is DERIVED from the bundled asset's own bytes and then
# required to be named by every pin site, rather than hardcoded.
#
# It used to be a constant, and the constant went stale: it still named the
# be457826 daemon after the 51395669856 import moved the tree to d717d192, so
# the tool would have refused every tree it was pointed at - fail-closed, and
# useless. Deriving it is not weaker, because what the constant actually
# protected was "the tree is the one I think it is", and requiring all five
# copies to agree proves that directly. A disagreement refuses, which is the
# AGENTS.md 3.10 drift the audits also catch.
#
# --expect-predecessor still asserts one explicitly when the caller knows it.
OLD = None  # derived in main()
OLD_SIZE = None
META = Path("tools/dzif_owo_profile.json")
C = Path("app/src/main/jni/target_profile.c")
KT = Path("app/src/main/java/com/polygraphene/df/reroot/KsudStage.kt")
# The host test pins the digest independently, as a drift guard, and this tool
# did not know about it: the 51395669856 import updated the three files above
# and left the test asserting the predecessor, so run_tests.sh failed with "the
# DZIF/OWO daemon pins the audited DFR managerless build". That is the guard
# doing its job, and the fix is to sync the fourth copy rather than delete it -
# a test that reads its expectation out of the profile asserts nothing.
TEST_C = Path("tools/tests/test_target_profile.c")
ASSET = Path("app/src/main/assets/ksud-dzif-owo")
REQUIRED_MARKERS = (
    b"DFR_RUNTIME=TRANSIENT",
    b"DFR_PERSISTENT_HANDOVER=SKIPPED",
    b"DFR_PERSISTENT_INSTALL=SKIPPED",
    b"DFR_PERSISTENT_RESTORECON=SKIPPED",
    b"POST_ROOT_KSU_CONTROL_AFTER_RESTORE",
    b"POST_ROOT_COMPLETE=PASS",
)

# Only the keepsf candidate. These are the restricted teardown's own literals:
# the subcommand the app asks for, the Samsung service init cycles that AOSP
# does not have, and the wakelock init holds across a zygote restart. A build
# without the patch has none of them, so importing a plain managerless daemon
# under the keepsf name is refused by its bytes rather than by its filename.
KEEPSF_MARKERS = (
    b"soft-reboot-keep-sf",
    b"perfmond",
    b"zygote_kwl",
    b"abort_fuse",
)


def split_c_hex(value):
    """Render a 64-char digest the way tools/tests/test_target_profile.c does.

    Two adjacent string literals, split at 55 characters, which is where that
    file's own line length puts the break. A flat hex string does not occur
    there, so replace_once would refuse the file as unchanged.
    """
    require(len(value) == 64, "digest is not 64 hex characters")
    return '"%s"\n                  "%s"' % (value[:55], value[55:])


def digest(data):
    return hashlib.sha256(data).hexdigest()


def properties(file):
    lines = file.read_text(encoding="utf-8").splitlines()
    return dict(line.split("=", 1) for line in lines if "=" in line)


def require(test, reason):
    if not test:
        raise RuntimeError(reason)


def require_build_ids(provenance, contract):
    # None == None is not provenance. Require each SHA-1 ELF build ID to
    # exist and be structurally valid before checking paired identity.
    for key in ("ksud_build_id", "module_build_id"):
        value = provenance.get(key)
        require(isinstance(value, str) and re.fullmatch(r"[0-9a-f]{40}", value),
                f"provenance {key} is absent or malformed")
        require(contract.get(key) == value,
                f"managerless contract {key} does not match provenance")


def replace_once(src, old, new, name):
    require(src.count(old) == 1,
            f"{name}: expected one old identity/size occurrence, got {src.count(old)}")
    return src.replace(old, new, 1)


def verify_sidecars(directory):
    checksums = (directory / "SHA256SUMS").read_text(encoding="utf-8")
    entries = {}
    for row in checksums.splitlines():
        fields = row.split(maxsplit=1)
        require(len(fields) == 2 and re.fullmatch(r"[0-9a-f]{64}", fields[0]),
                "malformed artifact SHA256SUMS")
        filename = fields[1].removeprefix("*").strip()
        require(filename and filename == Path(filename).name,
                "checksum name must be a top-level filename")
        require(filename not in entries, "duplicate checksum entry")
        entries[filename] = fields[0]
    for filename in (
        NAME, KO, NAME + ".module-provenance.txt", "BUILD_RUN.txt",
        NAME + ".secure-late-load-attestation.json",
        "secure-late-load-capability-report.json", "embedded-module-audit.txt",
    ):
        require(filename in entries, f"checksum for {filename} absent")
        require(digest((directory / filename).read_bytes()) == entries[filename],
                f"SHA256SUMS mismatch for {filename}")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("artifact_dir", type=Path)
    ap.add_argument("--run-id", required=True, type=int)
    ap.add_argument("--verify-only", action="store_true",
                    help="validate the CI artifact and capability report without modifying the worktree")
    ap.add_argument("--candidate", choices=sorted(CANDIDATES), required=True,
                    help="which reviewed dfreroot candidate this artifact is")
    ap.add_argument("--expect-predecessor", metavar="SHA256",
                    help="assert the bundled asset being replaced is this digest")
    args = ap.parse_args()

    global NAME, KO, OLD, OLD_SIZE
    NAME, KO = CANDIDATES[args.candidate]

    # Derive the predecessor from the asset, then require every pin to name it.
    # Done before anything reads OLD, and before the artifact is touched, so a
    # tree whose five copies disagree refuses without having looked at the
    # candidate at all.
    asset_path = ROOT / ASSET
    require(asset_path.is_file(), "the OWO asset is not bundled")
    old_bytes = asset_path.read_bytes()
    OLD, OLD_SIZE = digest(old_bytes), str(len(old_bytes))
    if args.expect_predecessor:
        require(OLD == args.expect_predecessor,
                "bundled OWO asset is %s, --expect-predecessor says %s"
                % (OLD, args.expect_predecessor))
    pin_sites = {
        str(META): json.loads((ROOT / META).read_text(encoding="utf-8")),
        str(C): (ROOT / C).read_text(encoding="utf-8"),
        str(KT): (ROOT / KT).read_text(encoding="utf-8"),
        str(TEST_C): (ROOT / TEST_C).read_text(encoding="utf-8"),
    }
    meta = pin_sites.pop(str(META))
    require(meta.get("id") == "S25U_DZIF_OWO"
            and meta.get("ksud_sha256") == OLD
            and meta.get("ksud_size") == int(OLD_SIZE),
            "the JSON profile does not pin the bundled OWO asset")
    for where, text in pin_sites.items():
        needle = split_c_hex(OLD) if where == str(TEST_C) else OLD
        require(needle in text,
                "%s does not pin the bundled OWO asset %s" % (where, OLD))
        require(OLD_SIZE in text,
                "%s does not pin the bundled asset's size %s" % (where, OLD_SIZE))

    directory = args.artifact_dir.resolve(strict=True)
    verify_sidecars(directory)
    p = properties(directory / (NAME + ".module-provenance.txt"))
    build = properties(directory / "BUILD_RUN.txt")
    require(build.get("run_id") == str(args.run_id), "artifact is from another workflow run")
    require(re.fullmatch(r"[0-9a-f]{40}", build.get("source_commit", "")),
            "source commit not recorded")
    for key, expected in {
        "source_commit": build["source_commit"],
        "target": TARGET,
        "kernel_release": KERNEL,
        "staging_profile": "dfreroot",
        "secure_late_load": "true",
        "managerless_app_grants": "true",
        "cargo_features": "secure-late-load,managerless-app-grants",
        "ksu_commit": "932014ab5b2c9b74a3d11e2ec4d17dd10fc9442e",
        "ksud_name": NAME,
        "module_name": KO,
    }.items():
        require(p.get(key) == expected, f"provenance {key}: {p.get(key)!r} != {expected!r}")

    binary = (directory / NAME).read_bytes()
    kernel = (directory / KO).read_bytes()
    new_hash, new_size = digest(binary), len(binary)
    require(p.get("ksud_sha256") == new_hash
            and p.get("ksud_size") == str(new_size),
            "daemon digest/size differs from provenance")
    require(p.get("module_sha256") == digest(kernel)
            and p.get("module_size") == str(len(kernel)),
            "embedded module does not match provenance")
    require(all(marker in binary for marker in REQUIRED_MARKERS),
            "transient/closeout strings missing from compiled daemon")

    # The contract the app blocks on, read out of the candidate's bytes before
    # it is bundled. tools/ksud_contract.py holds the run that failed for want
    # of this: an rmg-profile daemon passed every identity gate, completed the
    # whole native chain, and then timed out at POST_ROOT because it does not
    # contain /data/system/dfreroot-post-root at all. The audits catch it after
    # the fact; refusing it here means it never reaches the worktree.
    verdict, contract_failures = ksud_contract.evaluate(binary)
    require(verdict == "PASS",
            "candidate daemon fails the DFR contract: "
            + "; ".join(contract_failures))

    # And, for keepsf, the restricted teardown's own literals - because the
    # provenance cannot distinguish the candidates (see CANDIDATES above).
    if args.candidate == "keepsf":
        absent = [m.decode() for m in KEEPSF_MARKERS if m not in binary]
        require(not absent,
                "candidate was imported as keepsf but its bytes carry no "
                "restricted teardown (%s absent); the provenance names neither "
                "the managerless nor the teardown patch, so these literals are "
                "what bind the candidate to its build"
                % ", ".join(absent))
    else:
        require(b"soft-reboot-keep-sf" not in binary,
                "candidate carries the restricted teardown but was imported as "
                "%s; import it as keepsf or the app would select a teardown "
                "the pins do not describe" % args.candidate)

    # Audit the exact bytes before accepting the sidecar's claimed identity.
    # String markers alone do not show that the restricted native capability
    # profile and paired managerless module were successfully audited.
    attestation = json.loads(
        (directory / (NAME + ".secure-late-load-attestation.json"))
        .read_text(encoding="utf-8"))
    report = json.loads(
        (directory / "secure-late-load-capability-report.json")
        .read_text(encoding="utf-8"))
    require(isinstance(attestation, dict) and isinstance(report, dict),
            "candidate attestation/audit is not a JSON object")
    require(attestation.get("dfr_transient") is True
            and attestation.get("secure_late_load") is True
            and attestation.get("build_features") ==
                ["secure-late-load", "managerless-app-grants"]
            and attestation.get("ksud_sha256") == new_hash
            and attestation.get("ksu_commit") == p["ksu_commit"],
            "transient build attestation missing or detached from ksud")
    contract = attestation.get("app_grants_contract")
    require(isinstance(contract, dict)
            and contract.get("module_name") == KO
            and contract.get("module_sha256") == digest(kernel)
            and contract.get("target") == "pa3q-S938BXXUCDZIF-OWO"
            and contract.get("boot_partition_writes") is False,
            "managerless module contract does not match the candidate pair")
    require_build_ids(p, contract)
    require(report.get("verdict") == "SECURE_LATE_LOAD_INDICATORS_CONSISTENT"
            and report.get("attestation_binding") == "BOUND_TO_THIS_BINARY"
            and report.get("dfr_transient_compiled") is True
            and report.get("ksud_sha256") == new_hash
            and report.get("forbidden_present") == []
            and report.get("required_missing") == []
            and report.get("authorized_app_grants_contract") == contract,
            "compiled capability audit did not positively approve this exact pair")
    if args.verify_only:
        print(f"VERIFIED run={args.run_id} sha256={new_hash} bytes={new_size}")
        print("  transient capabilities, managerless contract and paired module: PASS")
        print("  worktree unchanged")
        return

    old_asset = (ROOT / ASSET).read_bytes()
    require(digest(old_asset) == OLD and len(old_asset) == int(OLD_SIZE),
            "existing OWO asset is not the pinned predecessor; aborting")
    profile_path = ROOT / META
    profile = json.loads(profile_path.read_text(encoding="utf-8"))
    require(profile["id"] == "S25U_DZIF_OWO"
            and profile["ksud_sha256"] == OLD
            and profile["ksud_size"] == int(OLD_SIZE),
            "OWO profile no longer matches expected predecessor")

    candidates = {}
    for path in (META, C, KT):
        text = (ROOT / path).read_text(encoding="utf-8")
        text = replace_once(text, OLD, new_hash, str(path))
        text = replace_once(text, OLD_SIZE, str(new_size), str(path))
        candidates[path] = text.encode("utf-8")
    # The host test spells the digest as two C string literals so the line fits,
    # so it is not the flat hex replace_once looks for. Same transition, same
    # single-occurrence requirement, different rendering.
    text = (ROOT / TEST_C).read_text(encoding="utf-8")
    text = replace_once(text, split_c_hex(OLD), split_c_hex(new_hash),
                        str(TEST_C))
    text = replace_once(text, OLD_SIZE, str(new_size), str(TEST_C))
    candidates[TEST_C] = text.encode("utf-8")
    candidates[ASSET] = binary

    # Validate everything before touching the worktree. The replacements are
    # confined to the known OWO digest and size, not any other firmware.
    temp = []
    try:
        for path, data in candidates.items():
            target = ROOT / path
            fd, name = tempfile.mkstemp(prefix=".owo-transient-", dir=target.parent)
            with os.fdopen(fd, "wb") as file:
                file.write(data)
                file.flush()
                os.fsync(file.fileno())
            temp.append((Path(name), target))
        for prepared, target in temp:
            os.replace(prepared, target)
    finally:
        for prepared, _ in temp:
            prepared.unlink(missing_ok=True)

    print(f"IMPORTED {NAME} from run {args.run_id}")
    print(f"  source={build['source_commit']} sha256={new_hash} bytes={new_size}")
    print("  updated: OWO asset, C profile, Kotlin spec, JSON profile, "
          "host test pin")
    print("  root validation and other profiles were not relaxed")
    print("Review git diff; commit the new asset and pins together.")


if __name__ == "__main__":
    try:
        main()
    except (OSError, KeyError, ValueError, RuntimeError) as err:
        print("REFUSED: " + str(err), file=sys.stderr)
        sys.exit(1)
