# S25U DZIF/OWO physical qualification plan

**This qualification is not accepted.** Physical attempts on 2026-11-12
failed: one before the daemon, another at the daemon's ownership gate with
`EPERM` under `u:r:vendor_modprobe:s0`. See
`docs/S25U_DZIF_OWO_COMPATIBILITY.md` for the physical observations.
This document remains an acceptance plan, not authorisation to retry.

Scope: the owner's SM-S938B, `S938BXXUCDZIF` on the OWO multi-CSC, with
ephemeral KernelSU root and **no Manager APK**, keeping Google Wallet working
and Play Integrity at BASIC + DEVICE + STRONG.

Companion to `docs/PHYSICAL_TESTING.md` (the general procedure) and
`docs/S25U_DZIF_OWO_COMPATIBILITY.md` (the evidence record, which is
authoritative about what is *proven*).

## Why this is split into four gates

The chain changes two independent things, and a single pass/fail verdict cannot
say which one broke what:

1. **persisting a certificate** in `android.uid.system`'s `pastSigs` — a
   durable edit to `/data/system/packages.xml` that survives reboots and is the
   step that can bootloop the device or disturb certification;
2. **running DirtyFrag** — ephemeral page-cache writes plus an LKM load, all of
   which a reboot undoes.

A prior incident reported an integrity investigation after `pastSigs` was
removed, with no causal conclusion. So Wallet and Integrity are re-checked
**between** those two steps. A regression first observed at Gate 2 belongs to
the interval after the certificate edit and before DirtyFrag; a regression
first observed at Gate 4 belongs to the later interval. That timing narrows
the investigation but does **not** by itself establish the edit, kernel or
daemon as the cause.

## Preconditions

Every one of these must hold before anything is written.

| # | Precondition | How it is satisfied |
|---|---|---|
| 1 | PRs #88, #89 and `RMGLabs-Payloads` #28 reviewed and merged | **DONE** — integrated into their respective `main` branches |
| 2 | A DFR managerless Secure Late-Load pair **built and audited** | **DONE (offline)** — Payloads run `43296818818`, SHA-256 `ea71739be0f800d9669491ae77408dd309e86aa569c8447ff869536e7685fa2c`; not qualified physically |
| 3 | Exact OWO daemon pinned to the bundled asset and checked byte-for-byte | **DONE (offline)** — `ksud-dzif-owo`, 5,822,240 bytes, SHA-256 `ea71739be0f800d9669491ae77408dd309e86aa569c8447ff869536e7685fa2c`; final acceptance remains pending |
| 4 | Both APKs signed with the **same** key, and the release certificate the same one already trusted on the device | `release.yml` compares the APKs with each other; continuity with the device-trusted certificate still requires an independent comparison |
| 5 | `df_reroot.apk` embedded in DFInstaller byte-identical to the published APK | `tools/ci_build_audit.sh` |
| 6 | A verified `packages.xml` backup, stock firmware for this exact build, and a **tested** restore path | owner |
| 7 | `AUTO_ROOT=OFF`, Early Integrated Root disarmed, Apply Modules not attempted | `docs/AUTO_ROOT.md`, `docs/EARLY_ROOT.md` |
| 8 | `su -c id` confirmed to work **from DFInstaller's own uid** | PR #88 makes the answer legible; it does not answer it |

Preconditions 1–3 are now satisfied offline. They do not authorise device use:
the CLI-level refusal test, signing-certificate continuity, root authorisation
from DFInstaller's own uid and the remaining physical prerequisites are still
unverified. The daemon pin is a build identity, not a physical PASS.

## Baseline (read-only, before any change)

Record, and keep, with the `boot_id` on every line:

- `ro.build.fingerprint`, `ro.boot.vbmeta.digest`, `ro.boot.verifiedbootstate`,
  `ro.boot.flash.locked`, `ro.boot.veritymode`, `getenforce`
- SHA-256 and size of `/data/adb/ksud` (expected `95b2cc36…`, 5797976 B)
- the **loaded** KernelSU module's identity — `lsmod` plus its build-id if it
  can be read at all. The 2026-11-11 capture reported
  `loaded_kernelsu_build_note_hex=UNREADABLE`, so this is an open item: the
  Wallet/Integrity state the owner reports is attributable to the *daemon*
  digest, not yet to a specific module build
- KernelSU root grants currently held (Termux, Swift Backup), via
  `ksud profile list-grants` — read-only
- installed DFReroot / DFInstaller versions, and whether `pastSigs` already
  carries the certificate (`InjectMain --check`)
- Wallet: a **functional** transaction test, not just app launch
- Play Integrity: BASIC / DEVICE / STRONG, naming the app and version used
- Play Protect certification status

**STRONG is not the same thing as Wallet working**, and a pass before the
injection does not predict acceptance after it. Record both.

Do not export the keybox, attestation keys, account credentials or any private
data into this record.

## Gate 1 — PMS and the certificate

Persisting the certificate is the only durable change in the whole plan.

1. `InjectMain --dump`, then `--check`, then `--dry-run`. Compare the dry-run's
   intended result against the dump.
2. Inject. `SafeWrite` preserves `uid/gid/mode/SELinux context` and takes a
   transactional backup; confirm the backup exists, is non-empty and parses.
3. Re-read `packages.xml` and confirm the certificate is present **once**, and
   that no other package's entry changed.
4. Soft reboot so PMS re-reads the file.
5. Confirm DFReroot installed as `android.uid.system` with exactly the expected
   certificate, and that **no root manager was installed**.

**Stop if:** the backup is missing, empty or unparsable; two certificates or an
unexpected `pastSigs` history appear; any other package's entry moved; the
device does not boot. On a boot failure, restore `packages.xml` from the backup
— do not reboot again to "try it once more" with a partially modified database.

## Gate 2 — Wallet and Integrity, before DirtyFrag has ever run

Re-run the full baseline set: Wallet functional test, BASIC/DEVICE/STRONG, Play
Protect certification.

This gate establishes a measurement boundary before DirtyFrag. **Do not
proceed to Gate 3 until it is clean**, and do not run DirtyFrag "just to see" —
that would remove the ability to locate when a regression first appeared.

**Stop if:** Wallet fails a real transaction, STRONG is lost, or certification
changes. The recovery is `InjectMain --uninstall` and a reboot, then re-measure
whether the regression persists. Recovery after rollback is additional
evidence of temporal association, not conclusive proof of cause.

## Gate 3 — one manual DirtyFrag run

One attempt. No Auto Root, no Early Root, no retry in the same boot.

Acceptance, all in the **same boot**:

- `POST_ROOT_COMPLETE=PASS` in `/data/system/dfreroot-post-root`, with the
  current `boot_id`
- KernelSU version 32601 and UAPI 2 as the profile pins them
- `POST_ROOT_KSU_CONTROL=PASS` and `POST_ROOT_KSU_CONTROL_AFTER_RESTORE=PASS`
- `SELINUX_RESTORE=PASS`, and `/sys/fs/selinux/enforce` reads `1`
- `transport_fix=kdp-cred-1`, and `DFR_KO_LOADED=PASS` bound to the SHA-256 of
  the module this daemon actually embeds
- a root command that works under the managerless authorisation

`dfm3` and `stage2` are **not** success. A marker from another boot, or one that
names a different fix, is not success either.

**Stop if:** any gate refuses (that is the tool working — do not weaken it); a
panic or rollback occurs; the marker is absent or stale; SELinux is left
permissive. After any attempt that ends in an uncertain state: **full reboot**,
then investigate. Never a second trigger in the same boot.

## Gate 4 — managerless behaviour, then Wallet and Integrity again

1. Confirm root grants can be listed and changed **only** within the scope
   already authorised, with no Manager APK installed.
2. Confirm the RMG pair at `/data/adb/ksud` was not silently replaced — compare
   its digest against the baseline.
3. Confirm LSPosed / Zygisk Next and the owner's existing modules are unchanged.
4. Re-measure Wallet (functional) and BASIC/DEVICE/STRONG.

**Stop if:** any grant appears that was not requested; the RMG daemon was
overwritten; Wallet or STRONG regress.

## Out of scope, deliberately

- **Apply Modules / soft-reboot transport.** `System.loadLibrary("dfrsu")` in
  `system_server` has a known failure and needs real AVC and linker evidence;
  `docs/POSTFLASH_TRANSPORT_REVIEW.md` holds the detail. Qualify separately,
  after the manual chain is proven. Not with permissive SELinux or a generic
  relabel.
- **Early Integrated Root.** The exact current OWO pair was authorized for a
  one-shot physical trial on 2026-12-19. A different DZIF pair panicked in
  KernelSU's manager scanner; authorization is not physical qualification.
  Test Early Root alone first, then the optional pre-unlock soft reboot; three
  consecutive clean boots are required for a consolidated PASS.
- **Auto Root.** Off until Gates 1–4 all pass.
- **A ZTO-exclusive gate.** The property names are known
  (`ro.boot.sales_code`, `ro.csc.sales_code`, `ro.boot.carrierid`) but the
  profile is OWO-compatibility by decision; see the compatibility record.

## What a green CI run does not prove

The pinned daemon's capability audit reports
`reachability_claim=NOT_ESTABLISHED_BY_THIS_TOOL`: each forbidden CLI subcommand
still needs a refusal test on a suitable device or emulator. Do not count a
compiled-out indicator as a demonstrated CLI refusal.

CI proves host logic, compilation and packaging. It proves nothing about
`system_server`, the Samsung linker, kernel stability under the LKM, Wallet
acceptance, or the durability of the `packages.xml` edit. Preserving Wallet and
STRONG is a **stop condition**, not a property static analysis can demonstrate.

The earlier offline daemon rows document `ea71739...`; the current transient
DFR asset is 5,819,432 bytes with SHA-256 `be45782669c199c63666e15bb7abaa68cbb5dc0a741d4486805ee96d92514591`
(imported in PR #104). Neither the old offline rows nor Auto Root acceptance
qualify this daemon's early-load timing or its pre-unlock soft reboot.

## 2026-12-19 physical sequence

On a full boot, first test Auto Root followed by an immediate manual Apply
Modules request, without waiting for BootChecker. Record `[DFR][SOFT_REBOOT]`,
`[DFR][SOFT_REBOOT_HEALTH]`, the current `boot_id`, post-root status and the
framework's return. Next arm and test Early Root without the chained option.
Only after that run passes should a separate full boot test the chained option.
In each soft-reboot test, observe the same boot for at least five minutes after
the framework returns; inspect CrashRecovery, rollback and full-reboot reasons.
Three consecutive Early Root boots without a relevant `_KP` entry are needed
for physical PASS, including an observation of the following boot.

The existing collection scripts are `tools/earlyroot_collect_timeline.sh` and
`tools/earlyroot_collect_pass.sh`; use their existing device instructions in
`docs/EARLY_ROOT.md`. For a short immediate log capture on the device:

```sh
su -c 'cat /proc/sys/kernel/random/boot_id; cat /data/system/dfreroot-post-root'
logcat -d -v threadtime -s DFReroot:* > /sdcard/Download/DFR_early_softreboot.log
```

## 2026-12-19 result, and what the next two boots are for

The sequence above was executed and the chained variant reached a functional
pass on its first boot. The capture, with every reading, is in
`docs/S25U_DZIF_OWO_COMPATIBILITY.md` — **that file is authoritative** for what
was observed; this one records only what the plan still requires.

Boot `099b44dd`, build `2.0.46-dzif-preview` (20046): Early Root dispatched from
the persisted job at 16.097 s, one native attempt, post-root at 23.289 s with
`user_unlocked=0`, SELinux Enforcing, the chained soft reboot dispatched 2 ms
later over `BOOT_HEALTH_PENDING`, the framework restarted under the same
`boot_id` (`system_server` pid 2576 → 9117), `BOOT_HEALTH_CONVERGED` at 75.136 s,
no `_KP` entry and no new rollback through 860 s of uptime. The owner observed a
single continuous boot animation and a system that came up already rooted with
Zygisk Next and LSPosed running.

### What that does not settle

- **Reproducibility.** One boot. Two more consecutive Early Root boots with the
  chained option are required, plus the collection in the boot *following* the
  third, to exclude a late incident attributable to it.
- **The build identity.** The installed APK has not been bound to a CI run, so
  the physical result names the version pair and not a commit. Record the run id
  before promoting anything.
- **The old incidents.** The 2026-10-01 and 2026-10-12 rollbacks have no
  post-restart property record, so this converged run is *evidence against* the
  `bootchecker` hypothesis and not a refutation of it. A non-deterministic
  failure is free to take the hypothesised branch only on the runs where it
  fails.
- **`EARLY_ROOT_POST_ROOT_BEFORE_FIRST_BOOTANIM_EXIT`**, which is NOT MET and
  stays recorded as such. See `docs/EARLY_ROOT.md` §8 for the split criteria and
  §11 for why no scheduling change reaches it.

### Collect in each of the two remaining boots

The same two scripts, unchanged: `tools/earlyroot_collect_timeline.sh` then
`tools/earlyroot_collect_pass.sh`. Both now also read the `.prev` cycle records
and the standing-enablement record, so a boot whose arming was refreshed at
shutdown is still auditable. Record, per boot:

- the owner's own visual observation, written down before reading any log;
- `phase=COMPLETE` / `attempts=1`, and that the native chain ran **once**;
- `user_unlocked` at the post-root step;
- SELinux Enforcing read independently, and `ksud --version`;
- Zygisk Next and LSPosed initialised;
- the soft-reboot health record's pre/post pair and the two pids;
- `extra_info`, the DropBox listing (`_KP` vs `_RP`), and which of the `/proc`
  pair existed;
- that Auto Root declined rather than running a second chain.

Do not change the build between these boots unless a concrete defect is found.
