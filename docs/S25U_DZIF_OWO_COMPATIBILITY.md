# S25U DZIF/OWO compatibility and evidence record

Authoritative gate matrix and evidence record for `S25U_DZIF_OWO`, the exact
profile for One UI 9 Stable `S938BXXUCDZIF` on the **OWO** multi-CSC.

Companion to `docs/S25U_DZIF_COMPATIBILITY.md` (the OXM sibling) and
`docs/S25U_ZZIC_COMPATIBILITY.md`. Per AGENTS.md §4, when this file and
`AGENTS.md` disagree about what is *proven*, this file wins.

## Identity

| Field | Value |
|---|---|
| profile id | `S25U_DZIF_OWO` |
| class | `DFR_TARGET_S25U_DZIF_OWO` (4) |
| model / device | `SM-S938B` / `pa3q` |
| display | `CP2A.260605.016.S938BXXUCDZIF` |
| fingerprint | `samsung/pa3qxxx/pa3q:17/CP2A.260605.016/S938BXXUCDZIF_OWOCDZIF:user/release-keys` |
| SDK / release | 37 / 17 |
| kernel | `6.6.127-android15-8-p33f4ffe-abogkiS938BXXUCDZIF-4k` |
| `uname -v` | `#1 SMP PREEMPT Sat Sep 19 07:11:26 UTC 2026` |
| arch / page / ABI | `aarch64` / 4096 / `arm64-v8a` |

### Regional scope — read this before describing the profile

This profile pins the `_OWOCDZIF` fingerprint and **nothing else about
region**. It is an **OWO-compatibility** profile, not a ZTO-exclusive one.

The capture does record the sales code, and the property names are now known
rather than guessed:

```
ro.boot.sales_code=ZTO
ro.csc.sales_code=ZTO
ro.boot.carrierid=ZTO
ro.omc.multi_csc=OWO
ro.omc.build.version=S938BOWOCDZIF
mdc.omc.config_version=SAOMC_SM-S938B_OWO_ZTO_17_0008
```

So a ZTO-exclusive gate is *possible*. It is deliberately **not built**: the
owner's decision was OWO compatibility. The consequence is explicit — another
ZTO-less OWO device on this exact firmware classifies as exact, and that is the
documented intent, not an oversight.

`ro.boot.carrier_id`, `ro.csc.carrierid`, `ro.csc.omc_version`, `ro.omc.version`
and `persist.sys.omc_sales_code` all read `UNAVAILABLE` on this firmware. If a
ZTO gate is ever added, use a property that was actually observed, and read it
from the domain that does the checking.

## Evidence provenance

One read-only capture, one boot, no writes:

| | |
|---|---|
| `boot_id` | `52ee18f7-3937-4f99-8dca-c0f51d5d5204` (begin == end) |
| captured | 2026-11-11T12:21:51Z → 12:21:53Z; AVB blobs 09:27Z, same `boot_id` |
| reader | `uid=0(root) gid=0(root) context=u:r:ksu:s0` |
| SELinux | `Enforcing` (`/sys/fs/selinux/enforce` = 1) |
| completeness | `COLLECTION_COMPLETE=YES` |

Evidence from two boots would not be a chain, which is why the `boot_id` is
recorded on both halves and why the AVB manifest's on-device path carries it.

## Artefact hashes

Every value below was read **directly on the OWO device** in that boot. All four
written artefacts hash **identically to OXM** — that was previously an
assumption nobody was allowed to act on, and it is now an observation.

| Artefact | Path | Size | SHA-256 |
|---|---|---|---|
| crash_dump64 | `/apex/com.android.runtime/bin/crash_dump64` | 567912 | `9249d664…1151f` |
| vendor ELF | `/vendor/lib64/libstagefrighthw.so` | 51632 | `308b254a…f8049` |
| libc | → `/apex/com.android.runtime/lib64/bionic/libc.so` | 1330432 | `88fba68b…e861` |
| libc++ | `/system/lib64/libc++.so` | 1152760 | `cb118e98…4d78` |
| BTF | `/sys/kernel/btf/vmlinux` | 6425607 | `e13df32a…950c` |

`kernel_image_sha256` (`b1b300e7…13aa`) was **not** read live — a running kernel
does not expose its own Image. It is carried over from the OWO kernel reference
ZIP recorded in `RMGLabs-Payloads` `support/candidates/pa3q-DZIF-OWO.pending.json`.
The live BTF match is what makes that a carry-over of *evidence* rather than an
assumption, and it remains the weaker of the two kernel anchors.

## Vendor-ELF provenance (AGENTS.md §3.3)

`/vendor/lib64/libstagefrighthw.so` cannot be `open`ed from
`u:r:system_server:s0` or `u:r:network_stack:s0`, so the runtime establishes its
identity through the AVB chain instead. All eleven anchors are pinned and were
observed in the capture boot:

| Anchor | Value |
|---|---|
| `ro.boot.vbmeta.digest` | `b9e6d6cf…14c7` |
| `vbmeta.avb_version` / `hash_alg` | `1.2` / `sha256` |
| `verifiedbootstate` | `green` |
| `vbmeta.device_state` | `locked` |
| `flash.locked` | `1` |
| `veritymode` | `enforcing` |
| `/vendor` fstype / mount | `erofs` / read-only (`dm-10`) |
| vendor ELF size / label | 51632 / `u:object_r:vendor_file:s0` |

**The digest is not merely observed.** It is reproduced offline from the four
committed vbmeta blobs by `tools/verify_dzif_owo_avb.py`:

```
reproduced : b9e6d6cfa5bb6c1f542bcb94dbf68b803126bcac62c05da6eab1ea0ee4b014c7
pinned     : b9e6d6cfa5bb6c1f542bcb94dbf68b803126bcac62c05da6eab1ea0ee4b014c7
chain      : dtbo -> optics -> prism   (avbtool 1.4.0)
VBMETA_DIGEST_REPRODUCIBLE = PASS
```

The signed `vendor` hashtree descriptor also matches the **live** dm-verity
table captured in the same boot, on every parameter — root digest, salt,
version, algorithm, block sizes, 860461 data blocks, hash start, fec offset and
2 fec roots. See `evidence/dzif-owo/avb/README.md`.

`tools/dzif_owo_profile_binding_audit.py` refuses if the reproduced digest, the
JSON profile and the native profile do not all three agree, and refuses if the
live-table comparison is ever skipped.

## NetworkStack

Observed live: pid 4310, `Uid 1073`, `context=u:r:network_stack:s0`,
`CapEff 0000000800003c00`. Pinned as `0x800003c00`.

## Gate matrix

| Gate | State | Basis |
|---|---|---|
| A — identity | **PASS** | every compared field read in the capture boot; 103/103 host checks |
| B — artefact hashes | **PASS (host)** | all four pinned from direct reads; one negative case per field |
| F — ELF | inherited from DZIF | same `/system` and `/vendor` bytes as OXM, confirmed by hash |
| G — module | **as DZIF** | same kernel image; live BTF equals the digest the DZIF witness table was derived from. Shares `DFR_DZIF_KO_*`, so a demotion moves both profiles |
| V — vendor provenance | **PASS** | eleven anchors pinned; digest reproduced offline; live dm table compared |
| ksud / daemon | **PASS (host)** | pinned to the audited DFR managerless build; digest, size and asset bytes agree — see below |
| Physical | **FAIL** | one run, 2026-11-12, refused at the closeout; see below |
| Early Root + chained soft reboot | **FUNCTIONAL PASS (1 boot)** | 2026-12-19, boot `099b44dd`: one native attempt, post-root pre-unlock, Enforcing, framework restarted under the same `boot_id`, boot health converged, no `_KP`. **Not** a physical qualification — three boots and the following boot's record are owed |

## The physical run — 2026-11-12, FAIL

One run. The bootstrap completed (`runAll=0`) and the closeout did not, so the
chain reported FAIL and no `POST_ROOT_COMPLETE` record was published. The
refusal was correct; what this record exists for is what happened before it.

**The device was already rooted by the RMG managerless pair when the run
started.** That single fact produced everything observed:

| Observation | Cause |
|---|---|
| DFR daemon skipped `load_module()` | `ksuinit::has_kernelsu()` was true — the RMG module was live |
| no `/data/system/dfreroot-ko-loaded` | the record is written inside the load branch, which was skipped. Correct, and by design: no record means no `transport_fix`, which means `PostRootStatus.transportFixAllowed()` refuses the supercall |
| `finish_install()` → `EPERM` | its first step relabels `/data/adb/ksud`, and upstream states the precondition in one line: *"The remaining install steps require KernelSU policy"*. That policy arrives when `load_module()` changes the process's security context. On the skip path it never arrives, so the process kept its DirtyFrag bootstrap credentials |
| `/data/adb/ksud` changed from `95b2cc36…` (5 797 976 B) to `6b7246e5…` (5 817 624 B) | `utils::stage_daemon_from()` completes the handoff with `rename(2)` onto that path, unconditionally, **before** the `has_kernelsu()` check. The RMG daemon was replaced by a run that then failed |
| `/data/system/dfreroot-ksud` gone | same `rename(2)` — it was the source |
| cleanup `EACCES` with Enforcing preserved | the daemon's `dfr_restore_selinux_enforcing()` failed from the same constrained context. Enforcing held because `stage1.S` performs its own proven restoration (`x28` + `/system/bin/setenforce 1`); the daemon's attempt is redundant |

Two reporting defects were found while reconstructing this and are fixed:
`apply_modules_offered=true` was logged after `success=false` (the line logged
the caller's parameter, not the action actually attached — none was), and the
coordinator's post-root reader collapsed every read error into "record absent".

### What this does and does not prove

It does **not** demote gate A, B, G or V: every host-side anchor still holds,
and the chain reached its own closeout, which means identity, module and
transport all behaved. It does not promote anything either.

What it establishes is a **contract boundary that was not stated before**:
one device, one persistent KernelSU daemon. `utils::finish_install` has no
parameterised destination — disassembly of this exact daemon shows it does two
things about the daemon, `lsetxattr security.selinux` on `/data/adb/ksud` and a
symlink of `/data/adb/ksu/bin/ksud` at it — so DFReroot and the RMG pair cannot
both own that path. The chain must refuse on a device carrying the other pair,
rather than take the path from it. `RMGLabs-Payloads` PR #29 proposes the two
gates that would make it a refusal before the `rename(2)` instead of after.

**The newly pinned daemon carries both DFR ownership gates.** It was built in
RMGLabs-Payloads workflow `43271383389` and passed the host-side source,
KernelSU module and Secure Late-Load audits. These checks are in the new
candidate, unlike the older `6b7246e5â€¦def2` daemon used in the failed physical
run recorded above. The earlier run and its filesystem changes remain an
unaltered historical observation; the gates have **not** been physically
qualified on this device.

**Another DirtyFrag run is not authorized on a device that still has the RMG
KernelSU module loaded or its foreign daemon persisted.** The new daemon will
refuse before touching `/data/adb/ksud`, but that daemon gate runs after the
native DirtyFrag stage. The owner must separately approve a recovery or
migration procedure before pursuing a new physical Gate 3.

## New ownership-gated candidate: two physical failures, 2026-11-12

The replacement DFR daemon (`30428cd2…9232a33`) was used in two attempts,
with different boot IDs and a full reboot between them. Neither qualified
physical root.

| Boot ID | DirtyFrag bootstrap | Post-root observation | Verdict |
|---|---|---|---|
| `200c9cb5-d329-4c4c-a92f-b20b5fcd40f2` | `df=1 helper=0 ns=0 bind=0`, `runAll=4` | Helper did not take over; daemon never reached | FAIL before daemon |
| `577fab44-5f22-4082-ac9a-616025f500fe` | `df=1 helper=1 ns=1 bind=1`, `runAll=0` | `POST_ROOT_COMPLETE` absent after 120 s | FAIL |

For the **second** boot, the RISH/Shizuku shell (UID 2000) captured decisive
`logcat` lines without root:

```text
16:29:54.307 late-load bootstrap pid=17844 uid=0 selinux=u:r:vendor_modprobe:s0
16:29:54.308 POST_ROOT_COMPLETE=FAIL error=DFR_DAEMON_OWNERSHIP=UNREADABLE
             refusing to replace a daemon whose current bytes could not be read:
             Operation not permitted (os error 1)
16:29:54.323 POST_ROOT_FAILURE_CLEANUP=FAILED
             SELINUX_RESTORE_FAIL=READ_AFTER: Permission denied (os error 13)
```

The daemon **ran**, reached ownership gate 2 and refused before staging over
`/data/adb/ksud`. Since gate 1 did not refuse, that invocation did not
identify a live KernelSU module. The command read of `/data/adb/ksud`
returned EPERM in the `vendor_modprobe` bootstrap context; UID 0 did
not grant access. RISH could also not read its hash, so **the identity of the
persistent daemon is still unknown**. `UNREADABLE` is not proof of FOREIGN.
No same-boot `dfreroot-post-root`, `dfreroot-ko-loaded` or readiness
marker was found. SELinux was Enforcing when observed via RISH, despite
the daemon's failed read-back.

The ownership fix must therefore remain *fail-closed*. The follow-up
RMGLabs patch distinguishes `phase=metadata` from `phase=read` and refuses
non-regular entries, including dangling symlinks; it does not grant access
to the protected daemon. The follow-up DFReroot app preflight tries to
establish presence and, where possible, byte identity **before** another
DirtyFrag transaction. A denied lookup/read is an early refusal; matching
bytes only passes the early tripwire and never bypasses the daemon gate.
These are source-level changes until built and reviewed.

No third physical attempt is authorised by these changes. A safe, explicit
migration or restore procedure for the RMG pair remains separate work.

## The persistent daemon's identity, read as root — 2026-11-12

Closed. The owner captured this through a root shell in boot
`19671080-6ce0-431e-a034-7b5c2b79e1d2` — the same boot in which the app's
preflight answered `errno=13`.

| Reading | Value |
|---|---|
| root identity | `uid=0(root)`, context `u:r:ksu:s0` |
| SELinux | Enforcing |
| `/data/adb/ksud` | `-rwxr-xr-x root root u:object_r:ksu_file:s0`, 5,797,976 bytes |
| SHA-256 | `95b2cc363f420b075c1b1301cb959d29d2cd5845372eb3e89b849d020981d8a5` |
| mtime | 2026-11-12 17:55:46 −0300 |
| `/data/adb/ksu/bin/ksud` | symlink → `/data/adb/ksud` |
| `/proc/modules` | `kernelsu 180224 2 - Live 0x0 (O)` |
| `/sys/module/kernelsu` | ENOENT |

What this establishes:

- **The daemon at that path is the RMG managerless build**, by digest — the same
  `95b2cc36…981d8a5` the dossier recorded before the failed run. The earlier
  note that the 2026-11-12 run "replaced its on-disk daemon with the older DFR
  binary" is superseded for the current state: whatever happened, the RMG binary
  is what is there now, and the mtime says it was written at 17:55. **Which
  operation wrote it is not established** by this capture.
- **The failed run did not damage the RMG installation.** It refused at
  `DFR_DAEMON_OWNERSHIP` before `stage_daemon_from()`, which is the gate working.
- **Root works through the RMG pair in that boot**, which is what makes the
  companion route worth building before anything else.

What it does **not** establish, and must not be read as:

- **It is not an attestation of the loaded module's bytes.** `/proc/modules`
  names `kernelsu` and says `Live`; the name is shared by both pairs and the
  entry carries no digest. A working `su` plus a pinned daemon on disk is strong
  circumstantial evidence and is not the same claim (AGENTS.md §3.12). So this
  capture does not promote `RMG_ACTIVE_VERIFIED`, and the classifier is right to
  report `FOREIGN_KSU_ACTIVE` from it.
- **The missing `/sys/module/kernelsu` is not evidence of absence.**
  `/proc/modules` reports the module Live with a refcount of 2. The sysfs
  directory's absence is unexplained here and nothing depends on it.
- The 5,797,976-byte size alone would classify `DAEMON_FOREIGN` against this
  profile's pinned 5,822,240 — *if* the app could `lstat` it, which from
  `u:r:system_server:s0` it cannot. The evidence above exists only because it
  was read through root.

## `/proc/modules` from an unprivileged shell — 2026-11-12

Captured through RISH/Shizuku (`u:r:shell:s0`, uid 2000), **without root**:

```text
$ stat -c %a /proc/modules
444
$ cat /proc/modules
kernelsu 180224 1 - Live 0x0000000000000000 (O)
... ~400 further vendor/Samsung modules ...
```

What it settles:

- **DAC is not the obstacle.** Mode `0444`, so the file is world-readable, and a
  domain that is allowed it can read the whole list.
- **The RMG pair does not hide itself from this file**, at least in this boot:
  `kernelsu` is listed `Live`. Read with no privilege at all.
- **Exact-match is the right comparison.** The capture contains one entry the
  probe's name set selects (`kernelsu`) out of roughly four hundred. A substring
  match over a list that size is how a vendor driver becomes a false
  `FOREIGN_KSU_ACTIVE`, and a false FOREIGN refuses a route the owner is
  entitled to — which is why `RootEnvironmentProbe` compares the first column
  for equality.

What it does **not** settle, and it is the half that matters:

- **Whether `u:r:system_server:s0` may read it.** `shell` is a different domain,
  and on AOSP `/proc/modules` is labelled `proc_modules` with read granted per
  domain — the file mode says nothing about that. Every component of this app
  runs in `system_server` (`android:process="system"`), so the `shell` capture
  does not transfer. Recording it as settled would be the same error as reading
  a wrapper's success as a fact about a path (AGENTS.md §3.5.1).

**No further manual probe is needed to close it.** This build prints the route
reading at startup on this profile, so the next install answers it from logcat
in one line: `[DFR][ROOT_ENV] PROC_MODULES=KSU_LIKE_LOADED name=kernelsu`
(readable, and the state becomes `FOREIGN_KSU_ACTIVE`) or
`PROC_MODULES=UNREADABLE …` (denied, and the state stays `UNKNOWN`). Either
answer is fail-closed; only the precision of the refusal differs.

## The reuse route, evidenced — 2026-11-12

`RMG_ACTIVE_VERIFIED` was unreachable by construction when the route classifier
landed, because no component running at `u:r:system_server:s0` can attest the
loaded module. The companion closes that: it holds the grant this uid cannot
hold, and its attestation is recorded in `docs/COMPANION.md` §0.

| Element | Value |
|---|---|
| attestation | `RMG_CONTRACT` (re-derived client-side, not taken on trust) |
| root operation | PASS, bound to the call's nonce (`a9d2897721ef…`) |
| ksud digest, before / after | `95b2cc36…981d8a5` both reads |
| contract ioctl round-trip | PASS (`0xc0104b1e`, revision 1, operation 0 — no write) |
| SELinux | Enforcing, provider **and** local read |
| grant | `com.polygraphene.df.companion` uid 10516, `profile=present root=true` |

What this promotes: nothing that was gated on DFR's own acquisition. The
acquisition route still refuses on this device, `/data/adb/ksud` is untouched,
and `ROOT_RESULT=SUCCESS` remains a claim about DFR and only DFR.

What it does not establish: a cryptographic attestation of the loaded module's
bytes. The round-trip proves the module *implements* the managerless contract;
no userspace reading can prove more, and every consumer inherits that boundary.

## Route classification replaces the unconditional ownership preflight

**Source-level change only. It qualifies no gate and authorises no physical
attempt.** What it changes is which question is asked, where, and by a reader
that can answer it.

The preflight imported with the candidate above asked "do we own
`/data/adb/ksud`?" ahead of *every* run, from `u:r:system_server:s0`. On this
device the lookup answers `EACCES`, so the run refused with
`[DFR][DAEMON_PREFLIGHT] UNREADABLE phase=lstat errno=13` and the refusal was
unfalsifiable: the process demanding the evidence could not obtain it. That is
the AGENTS.md §3.5.1 defect (a gate whose own reader cannot read) and §3.3's
correction applies — an unreadable artefact changes which proof is required,
never whether one is required.

The reading is unchanged, byte for byte, in
`RootEnvironmentProbe.readPersistentDaemon()`. What moved is the decision:
`RootEnvironment` (pure, host-tested) classifies the boot and says which route
it permits, because taking the persistent daemon over is the only operation
that needs that answer.

| State | Reached when | Permits |
|---|---|---|
| `DFR_ACTIVE_VERIFIED` | a same-boot `PostRootStatus` verdict is complete | reuse of that session; no second run |
| `RMG_ACTIVE_VERIFIED` | an authorized provider attests the loaded module is the RMG pair | the reuse route |
| `FOREIGN_KSU_ACTIVE` | a KernelSU-like module is loaded, provenance unestablished | nothing |
| `INCOMPLETE_DFR_BOOT` | our module loaded, or a marker armed, with no completion | nothing |
| `NO_ACTIVE_KSU` | attested that no module is loaded | the acquisition route, **only** with the daemon absent or pinned |
| `UNKNOWN` | everything else | nothing |

Three properties are what make this not a relaxation:

- **`RMG_ACTIVE_VERIFIED` is currently unreachable, by construction.** Granting
  the reuse route needs a positive attestation of the loaded module. Nothing at
  `u:r:system_server:s0` can produce one: `/proc/modules` names a module, and
  both pairs load as `kernelsu`, so a hit is `FOREIGN_KSU_ACTIVE` and an empty
  read is `UNKNOWN` (a module can hide itself from that file). The KernelSU
  prctl UAPI is out of reach for the same reason the transport is — this domain
  has `map`/`read` but not `execute`/`execmod` on `apk_data_file`. So the state
  is modelled, negative-tested, and stays unreachable until an authorized
  companion provider exists.
- **`NO_ACTIVE_KSU` is equally unreachable today**, because it also requires an
  attestation. The practical consequence on this device is that the acquisition
  route still refuses — with a verdict that names the state and the missing
  evidence instead of an errno, and without spending the boot's destructive
  transaction.
- **The persistent-daemon migration is a constant refusal**, not an input:
  `Classification.persistentMigrationAllowed()` returns `false` and is derived
  from no observation, so no data can flip it. `tools/profile_binding_audit.py`
  fails if it becomes a parameter.

Scoped to `S25U_DZIF_OWO` (`KsudStage.requiresRootEnvironmentGate()`). ZZIC and
DZIF/OXM keep the boot contracts they were physically qualified under; this
change re-earned no evidence for them and therefore changes nothing there.

Evidence for the change itself is host-side only: `RootEnvironmentTest` 49/49
(one negative per element, including every unrecognised enum value and the
default-constructed observation), `test_post_root_contract` 59/59, and the
routing guards in `tools/profile_binding_audit.py`.

## The daemon

This APK bundles the DFR-only managerless Secure Late-Load candidate produced
by RMGLabs-Payloads workflow `43296818818`, from source commit
`925046c63123b45874bcfef186d5d22796a725d0`, with
`staging_profile=dfreroot`, `secure_late_load=true`,
`managerless_app_grants=true`, and `publish_artifacts=false`.

| Identity | Audited value |
|---|---|
| Daemon SHA-256 | `ea71739be0f800d9669491ae77408dd309e86aa569c8447ff869536e7685fa2c` |
| Daemon size | 5,822,240 bytes |
| Daemon ELF build-id | `b6a9dfd034da27d17907fa36662d3906ec675fef` |
| Embedded KernelSU module SHA-256 | `4b8965cdd3c733315c84767d3d26c1f71eaec9071b07d13fa08940bd4fe8731c` |
| Embedded module size | 3,634,632 bytes |
| Embedded module build-id | `e61c877018ef31e9e0bf2148e8f556ad3f63473e` |
| KernelSU base | `932014ab5b2c9b74a3d11e2ec4d17dd10fc9442e` (32601, UAPI 2) |
| Capability verdict | `SECURE_LATE_LOAD_INDICATORS_CONSISTENT` |
| Attestation | `BOUND_TO_THIS_BINARY` |
| Physical Gate 3 for this new daemon | **NOT PERFORMED** |

The workflow verified that the module embedded in the daemon matches the
standalone module, and the capability report records
`forbidden_present=[]` and `required_missing=[]`. The new source includes
fail-closed checks for a foreign live KernelSU module and a foreign
`/data/adb/ksud` before `stage_daemon_from()`.

The audit does **not** establish runtime reachability or physical acceptance.
Its `still_owed` items include the forbidden-CLI refusal check and review of
the compiled call graph. A device previously carried the RMG managerless
daemon (`95b2cc36â€¦981d8a5`), but the failed 2026-11-12 run replaced its
on-disk daemon with the older DFR binary. Its current state must be inspected;
do not infer it is already restored to RMG or change it as part of this import.

The original physical FAIL record above remains historically accurate for the
old daemon. This candidate has only a host-side build/audit PASS.

## Verification

```sh
sh      tools/tests/run_tests.sh                       # includes the OWO cases
python3 tools/dzif_owo_profile_binding_audit.py         # profile + AVB + Gate G
python3 tools/verify_dzif_owo_avb.py                    # the chain on its own
python3 tools/dzif_profile_binding_audit.py             # OXM must not regress
python3 tools/verify_zzic_avb.py                        # ZZIC must not regress
```

On a Windows checkout with `core.autocrlf=true`, the Gate-G audits fail because
git rewrites `evidence/*/gate-g/*-derived-minimal.symvers` to CRLF, changing its
SHA-256. The provenance records the LF digest — what `git show :<path>` produces
— so they pass on the Linux runner. Confirmed by comparing all three digests.

## What is still owed

- The CLI-level refusal test on the pinned daemon: every forbidden subcommand
  must be unrecognised. Needs a device or an emulator, so the capability audit
  still reports `reachability_claim = NOT_ESTABLISHED_BY_THIS_TOOL`.
- Every physical gate. A green CI run proves host logic, compilation and
  packaging; it proves nothing about `system_server`, the Samsung linker, kernel
  stability, Wallet or Play Integrity.
- `kernel_image_sha256` is still a carry-over rather than a live read.
- The loaded module's build-id, which the capture could not read.
- **An authorized provider that can attest the loaded module.** Without it
  `RMG_ACTIVE_VERIFIED` and `NO_ACTIVE_KSU` are unreachable, which means both
  routes refuse on this device. This is the single blocker for a functioning
  flow, and it is not a gate that can be promoted by evidence — it needs the
  companion app and grant contract to be built.
- **A DFR runtime mode that does not require taking `/data/adb/ksud` over.**
  Until it exists, `DAEMON_FOREIGN` has no route that can act on it, and the
  only alternative is a migration with its own recovery and rollback evidence.
- ~~The identity of the daemon currently at `/data/adb/ksud`.~~ **Closed
  2026-11-12** by a root capture: it is the RMG build `95b2cc36…981d8a5`. See
  the section above for what that does and does not establish.
- Whether `/proc/modules` is readable from `u:r:system_server:s0`. DAC is
  answered (`0444`, read without root from `u:r:shell:s0`); the SELinux half is
  not, and `shell` does not stand in for `system_server`. This build's own
  startup line answers it on the next install — no manual probe required.

## Early Root and immediate soft reboot, decision 2026-12-19

The exact OWO fingerprint and pinned transient ksud digest
`be45782669c199c63666e15bb7abaa68cbb5dc0a741d4486805ee96d92514591`
are authorized for a one-shot Early Root trial. The current 5,819,432-byte
asset was imported in DFR PR #104 from RMGLabs-Payloads run `43339120879`,
with the corrected embedded module and `throne-tracker-serialise` provenance
recorded in `docs/EARLY_ROOT.md` §11. The older `ea71739...` table above
records the preceding daemon and is not the currently distributed identity.
This authorization does not confer physical PASS. After verified root, Apply
Modules can dispatch without waiting for BootChecker; OEM state is still
recorded before and after restart. The prior rollback incident remains open.

## Early Integrated Root with chained soft reboot — 2026-12-19, FUNCTIONAL PASS

The first physical early run of the authorized OWO pair, and the first chained
pre-unlock soft reboot on this device. **One boot. This is a functional pass,
not a physical qualification:** that needs three consecutive boots and the
following boot's record, and neither exists yet.

### Identity of the run

| Field | Value |
|---|---|
| Build | `2.0.46-dzif-preview`, versionCode 20046 |
| Fingerprint | `samsung/pa3qxxx/pa3q:17/CP2A.260605.016/S938BXXUCDZIF_OWOCDZIF:user/release-keys` |
| `boot_id` | `099b44dd-ba69-4407-99b4-92af00abd6d8` |
| Kernel | `6.6.127-android15-8-p33f4ffe-abogkiS938BXXUCDZIF-4k`, aarch64 |
| KernelSU | ksud 3.3.0, uapi 2, `ksu_version=32601`, `runtime_mode=late-load` |
| Transport fix | `transport_fix=kdp-cred-1` |
| ksud digest **authorized at arming** | `be45782669c199c63666e15bb7abaa68cbb5dc0a741d4486805ee96d92514591` |
| Trigger | persisted job, `job_id=1145459282`, namespace `dfr-early-root` |
| Arming | `armed_soft_reboot=1`, `armed_thermal_status=0`, `armed_thermal_headroom=0.7533333` |
| SELinux | Enforcing, read independently after the run |

The APK's build commit is **not** established by this capture. Binding the
physical result to a commit requires the CI run that produced the installed
APK; until that is recorded, the result names the version pair and nothing more.

### Timeline, from the durable trace

| Step | `elapsed_ms` |
|---|---|
| `EARLY_ROOT_JOB_ENTERED` | 15 893 |
| first `NETWORKSTACK_READY` observation | 15 931 |
| readiness confirmed / `EARLY_ROOT_READINESS_PASS` | 16 048 / 16 051 |
| `EARLY_ROOT_CLAIMED` / `EARLY_ROOT_DISPATCHED` | 16 094 / 16 097 |
| `EARLY_ROOT_SERVICE_ENTERED` | 16 124 |
| `EARLY_ROOT_PREFLIGHT_PASS` | 16 250 |
| `EARLY_ROOT_COORDINATOR_ENTERED` | 16 255 |
| `EARLY_ROOT_REMOTE_PREFLIGHT_PASS` | 16 450 |
| `EARLY_ROOT_BEFORE_NATIVE` (transaction 5) | 16 453 |
| first logical animation exit (Samsung marker) | 17 489 |
| `EARLY_ROOT_LOCKED_BOOT_OBSERVED` | 18 994 |
| `EARLY_ROOT_NATIVE_RETURNED` | 22 753 |
| `EARLY_ROOT_POST_ROOT_COMPLETE`, `SELINUX_ENFORCING` | 23 289 |
| `EARLY_ROOT_CHAIN_SOFT_REBOOT` | 23 291 |
| boot-health pre-dispatch snapshot | 23 294 |
| second logical animation exit | 39 981 |
| `EARLY_ROOT_BOOT_COMPLETED_OBSERVED` | 60 078 |
| boot-health observation window opened | 60 093 |
| `BOOT_HEALTH_CONVERGED` observed | 75 136 |
| window closed | 360 201 |
| last physical collection | 860 060 |

`EARLY_ROOT_NATIVE_PROFILE` recorded `native_ms=6299 reported=147 kept=147
settle_ms=31`. Readiness waited 117 ms over one sweep with all four hop
prerequisites resolved.

### Early Root

`phase=COMPLETE`, `attempts=1`, `native_started=1`. One native attempt; no
repetition. Post-root was verified at 23.289 s with `user_unlocked=0`, so the
run completed **before the first unlock**. `runtime_mode=late-load` describes
how the KernelSU module is loaded and does not contradict that.

### The chained soft reboot

Dispatched 2 ms after the post-root result, with the handshake explicitly
pending — the state that refused under the previous contract:

```text
pre_verdict=BOOT_HEALTH_PENDING
pre_sys_boot_completed=1  pre_dev_bootcomplete=1  pre_dev_platform_bootcomplete=1
pre_init_svc_zygote=running
pre_init_svc_bootchecker=running  pre_init_svc_bootchecker_bootc=stopped
```

**The framework restart is evidenced independently of the exit code.**
`system_server` moved from `pid=2576 starttime=752` to `pid=9117
starttime=2689` while `boot_id` stayed `099b44dd`: userspace was rebuilt and the
kernel was not. `exec_outcome=RETURNED` and `EXEC_RETURNED rc=0` alone would not
have established that.

Final record: `schema_version=3`, `phase=POST_EXEC`, `post_observations=3`,
`post_settled=1`, `post_converged_seen=1`, `post_crash_recovery_seen=0`,
`post_platform_bootcomplete_seen=1`, `post_dev_bootcomplete_seen=1`,
`post_verdict=BOOT_HEALTH_CONVERGED`. The pre half was written by pid 2576 and
the post half by pid 9117 — the two-writer property AGENTS.md 3.6.2 requires.

This is the first record of what `dev.platform_bootcomplete` does during a boot
whose teardown was dispatched **pre-unlock**. It converged. One sample.

### Absence of incidents — bounded by the collection horizon

- `extra_info` and `extrc_info` read successfully and **empty** — a successful
  read of nothing, which is what this firmware writes when there is no panic
  record;
- `/proc/reset_summary` and `/proc/reset_history` were **ENOENT as uid 0**,
  consistent with the unconfirmed mechanism in AGENTS.md 3.6.1; an absent node
  is not proof of a clean boot;
- the DropBox listing was obtained and holds **five `_RP` entries and no `_KP`**,
  all predating the tested run;
- `ro.boot.bootreason` and `sys.boot.reason` both read
  `reboot,dfreroot-early-root`;
- the rollback timeline was unchanged between collections and its entries
  predate this run;
- no early-root incident was recorded (`dfreroot-early-root-incident` absent).

RescueParty's counter read **2**, with no corresponding new rollback or
boot-health failure in the observation window. Kept as telemetry; it is not by
itself evidence of a regression, and it is not evidence of its absence either.

```text
POST_SOFT_REBOOT_STABILITY=PASS_THIS_BOOT
BOOT_HEALTH_SETTLED=PASS
```

Bounded by the collection horizon of 860 s. **The following boot's record is
still owed** to exclude a late incident attributable to this run.

### Module lifecycle after the restart

An independent functional capture confirmed `uid=0(root)`,
`context=u:r:ksu:s0`, Enforcing, `ksud 3.3.0 (uapi: 2)`, and `kernelsu` loaded.
Zygisk Next 1.5.2 (864, `a4a72ce-release`) reported zygote injected with
KernelSU recognised; LSPosed v2.2.3 (7982) was present with `lspd`,
`zn-companion64`, `zn-nsdaemon-zygote` and `zn-zygisk-companion64` running.

Not established: the owner's individual LSPosed hooks were not tested. The
absence of overlay entries in `/proc/1/mountinfo` is **not** evidence of
failure — the installed modules are injection-type and need no visible mount in
that namespace.

### Auto Root did not run a second chain

```text
[DFR][AUTOROOT] REFUSED Early Integrated Root already reached phase COMPLETE
in this boot; a hard reboot is the recovery boundary
```

This is the §3.11 cross-journal rule working: Auto Root read the early path's
journal and declined. The conventional journal still names an earlier boot.
`REFUSED` here is the correct outcome and not a functional failure. The wording
is unchanged deliberately — it already names the specific reason rather than
collapsing it into a generic refusal, and renaming a working protection to read
more pleasantly is not a change this record justifies.

### The resident daemon is not the daemon that was authorized

| Reading | SHA-256 |
|---|---|
| authorized at arming (pinned asset) | `be45782669c199c63666e15bb7abaa68cbb5dc0a741d4486805ee96d92514591` |
| found later at `/data/adb/ksud` | `95b2cc363f420b075c1b1301cb959d29d2cd5845372eb3e89b849d020981d8a5` |

Both report operational compatibility with KernelSU 3.3.0/uapi 2 in the
observed context, and they are **not the same bytes**. The behaviour is
consistent with the KernelSU Manager replacing the resident daemon, which this
project has recorded before; the capture does **not** establish who replaced it
or when. Three identities must be kept apart in any later record — the daemon
**distributed**, the daemon **selected for an operation**, and the daemon
**resident afterwards** — and a later replacement of the daemon is not a change
to the module already loaded. The digest comparison is not relaxed to
accommodate this.

---

## 2026-12-22 — boot `42e3bebb`, standing enablement, discharge-triggered

The second physical Early Root run with the chained soft reboot, and the first
on a build with the standing enablement. **Not a repetition of 2026-12-19**: the
version pair differs (`2.0.46-dzif-ci.89`, code 20046), so this does not advance
the same-configuration reproducibility criterion. It does establish the standing
enablement physically.

### The re-arm happened at shutdown, in the previous boot

| Field | Value |
|---|---|
| `armed_boot_id` | `b3cfca2c-7aa3-401b-9dd1-3147155bfd15` |
| `run_boot_id` | `42e3bebb-71dd-4eb5-9915-cb21ab09a71e` |
| `armed_elapsed_ms` | 124 559 385 (34.6 h of uptime) |
| `armed_soft_reboot` | 1 |
| `minimum_latency_ms` | 10 000 |

Armed at the end of a 34.6-hour boot and consumed in the next one, with the
device powered off by reaching the battery cutoff. That is the runtime
`ACTION_SHUTDOWN` registration doing what it was added for, and the discharge
path specifically — the case the review finding was declined over before the
premise was corrected. `phase=COMPLETE`, `attempts=1`, `native_started=1`,
`POST_ROOT_COMPLETE`, `ksu_version=32601`, `uapi_version=2`,
`runtime_mode=late-load`, `selinux=1`, `transport_fix=kdp-cred-1`.

### Timing, against 2026-12-19

Every milestone is earlier. There is no regression in this build.

| Marker | 2026-12-19 | 2026-12-22 | Δ |
|---|---|---|---|
| `boot_progress_ams_ready` | 14 336 | 12 675 | −1 661 |
| `wm_boot_animation_done` | 17 489 | 16 046 | −1 443 |
| `EARLY_ROOT_JOB_ENTERED` | 15 893 | 14 941 | −952 |
| `EARLY_ROOT_BEFORE_NATIVE` | 16 453 | 15 386 | −1 067 |
| `native_ms` | 6 299 | 5 670 | −629 |
| `EARLY_ROOT_POST_ROOT_COMPLETE` | 23 289 | 21 091 | −2 198 |
| `EARLY_ROOT_CHAIN_SOFT_REBOOT` | 23 291 | 21 094 | −2 197 |

Readiness: `first_at_ms=14982 ready_at_ms=15061 waited_ms=79 sweeps=1`, all four
hop prerequisites PASS. The job entered 41 ms **before** `NETWORKSTACK_READY`
first flipped, so the trigger is not what the start is waiting on — readiness is.

### Where the native chain's time goes

`native_ms=5670`, which is 92% of the 6 150 ms from job entry to verified root
(app-side orchestration is 479 ms in total). From the kept marks:

| Span | ms |
|---|---|
| gates A/B identity | 0 → 14 |
| `[DFR][USERSPACE]_VENDOR_PROV` → `EXACT_VENDO` | **14 → 4 241 (4 227)** |
| exact vendor / libc / libc++ checks, gates PASS | 4 241 → 4 523 |
| patches #3–#6 (844 + 4 + 348 + 4 bytes) | 4 523 → 4 647 |
| `* trying to trigger (0)..` | 4 647 → 5 148 (501) |
| `[DFR][MARKER]` + `[DFR][BOOTSTRAP] PASS` | 5 148 → 5 670 (522) |

**The 4 227 ms span is 69% of the native chain and its interior is unknown**: the
24/56 emit window dropped the 67 marks inside it. By mark position it is the
`patch_ko()` route that writes the vendor ELF through the `crash_dump64` helper
(§3.3), but that is inference from position, not measurement. The window was
widened to 160/96 on 2026-12-22 so the next boot reports the interior; nothing
about the chain itself was changed.

### Second framework

The restart pays a full package re-scan: `Finished scanning system apps
(1289 ms)`, `non-system apps (819 ms)`, `StartPackageManagerService 3070 ms`,
`startOtherServices 3383 ms`, and the second `wm_boot_animation_done` at roughly
38 s. `SETTLE POST_EXEC=PASS`.

### Open, and deliberately not resolved here

- `sys.rescue_boot_count=2` and `crashrecovery.rescue_boot_count=2`, with
  `persist.sys.rescue_level=0`, so nothing escalated. **No baseline exists**: the
  2026-12-19 capture did not record these counters, so this is not established
  as new. Read them in the next boots.
- The instant the lock screen becomes visible is **unmeasured**. See
  `docs/EARLY_ROOT.md` §8 for the owner's visual reading and why the capture
  cannot time it.

---

## 2026-12-22 — the thermal arming gate, measured over four armings

Recorded because `EarlyRootPolicy.ARMING_HEADROOM_MAX` carried, in its own
comment, the instruction to derive its value from exactly this pairing rather
than argue about it. The pairing exists now, and it moved the value.

| boot | armed status | armed headroom | what the job did |
|---|---|---|---|
| `1d9d35be` | 1 | 0.8367 | fired at 822 746 ms — `EARLY_ROOT_PAST_EARLY_WINDOW` |
| `51d8fff2` | 1 | 0.8367 | never fired; held by the scheduler |
| `ddf044b1` | 0 | 0.563 | fired at 15 558 ms; chain `COMPLETE` |

Two samples settle it because the failing dumps name the mechanism outright.
`dumpsys jobscheduler` for job 1145459282 in `51d8fff2`:

```text
Priority: 300 [DEFAULT]          Standby bucket: EXEMPTED
Required constraints:  TIMING_DELAY DEADLINE FLEXIBILITY
Unsatisfied constraints:
Run time: earliest=-3m57s788ms, latest=-3m51s093ms
Restricted due to: thermal.
Ready: false (job=true user=true !restricted=false ...)
```

Nothing about the job was unsatisfied and its deadline was four minutes past.
`Ready: false` rested on one term, and `Thermal status: 2` headed the dump.

This firmware publishes its own mapping — `Temperature headroom thresholds:
[NaN, 0.8333333, 0.9, 1.0, ...]`, so LIGHT at 0.8333 and MODERATE at 0.9 — and
SKIN throttles at `[38.0, 40.0, 42.0, ...]`. An arming at 0.8367 is three
thousandths inside LIGHT and was well within the old 0.85 limit; the reboot
pushed it past MODERATE. **0.85 admitted precisely the band that fails.**

The gate now refuses at `THERMAL_STATUS_LIGHT` (1) and at headroom 0.8333333,
the firmware's own boundary rather than a number chosen between the two. It is a
tightening: both failing armings would have been refused before the reboot, the
successful one passes with margin, and nothing new is authorised (AGENTS.md §2).
The cost — a device sitting at LIGHT in ordinary use cannot arm until it cools —
is the owner's decision, taken in the open on 2026-12-22.

**And the cold boot was also faster**, which is a second reading from the same
cause: `native_ms` fell from 5 670 (`42e3bebb`, armed at status 1) to 3 846
(`ddf044b1`, armed at status 0), −1 824 ms, and post-root from 21 091 to 19 717.
Thermal state is therefore a confound in every duration this project has
recorded. Capture `armed_thermal_status` and `armed_thermal_headroom` beside any
timing that gets compared.

### Where the native chain's time goes, with nothing dropped

The emit window widened to 160/96 earlier the same day returned
`kept=147 reported=147` and resolved the span that 24/56 had hidden. **The
earlier positional guess — "the vendor ELF through the `crash_dump64` helper" —
named the right artefact for the wrong reason: the nine `VENDOR_PROV` marks all
land at 24 ms and cost nothing.** The span is the write itself.

| span | ms | bytes |
|---|---|---|
| gates A/B | 0 → 25 | — |
| `patch #1` (crash_dump64, `use_helper=0`) | 25 → 253 (228) | 832 |
| **`patching #2` (vendor file, `use_helper=1`)** | **253 → 2 665 (2 412)** | **6 592** |
| re-gates + `patch #3`/`#4` | 2 665 → 2 774 (109) | 844 + 4 |
| re-gates + `patch #5`/`#6` | 2 774 → 2 825 (51) | 348 + 4 |
| `usleep(500000)` before the trigger | 2 825 → 3 326 (501) | — |
| `usleep(500000)` + mark probes | 3 326 → 3 846 (520) | — |

`patch_file` works in **four-byte units**: one `add_xfrm_sa` and one
`do_one_write` per word. Patch #2 is 1 648 of each. The SA loop costs 86 ms
(0.05 ms each); the write loop costs 2 326 ms — **1.41 ms per four bytes**, and
1.10 ms for patch #1, which does the same work without the helper. Across the
chain, 8 624 bytes is 2 156 writes at ~1.3 ms = the 2 800 ms measured.

`do_one_write` contains no sleep. Per four bytes it builds and destroys two
sockets, a bind, two `setsockopt`, a `connect` and a pipe — all invariant across
iterations — and with `use_helper` it additionally runs
`clone(CLONE_VFORK|CLONE_VM)` + `execl(crash_dump64)` + `waitpid`, so patch #2
spawns 1 648 processes to write one file. A further 1 001 ms is two
unconditional `usleep(500000)` calls in a trigger loop that has eight iterations
and succeeded on the first.

`[DFR][WRITECOST]` was added to split that 1.41 ms into setup, helper and
transfer. It is diagnostic only and decides nothing; see `docs/EARLY_ROOT.md`
for what each outcome would mean for the early window.

## 2026-12-22 — where the native chain's time actually goes, and what was cut

Boot `1574619d`, `ci.94`, armed at thermal status 0 / headroom 0.7433, one
native attempt, `phase=COMPLETE`, SELinux Enforcing, soft reboot chained, no
incident. The run that finally carried the write-cost split.

`native_ms=5290`, decomposed from the six per-patch `WC` reports (2 156 writes):

| part | ms | share of native |
|---|---|---|
| setup: two sockets, bind, setsockopt x2, connect, pipe, teardown | 1 541 | 29.1% |
| helper: `clone` + `execl(crash_dump64)` + `waitpid`, 1 648 times | 1 579 | 29.8% |
| the primitive itself: `vmsplice`/`splice` | 916 | 17.3% |
| two `usleep(500000)` in the trigger loop | 1 000 | 18.9% |
| gates and the rest | ~254 | 4.8% |

The vendor patch alone (`n=1648`, `h=1`): total 3 527 ms, setup 1 221, helper
1 579, primitive 727, mean 2.14 ms per four bytes. **Only 17.3% of the native
chain is the exploit.** The rest is per-iteration fixed cost and two guesses
about how long to wait.

Three reductions follow from that measurement, and each is a measurement rather
than a hope:

- the setup is invariant in offset and SPI, so it is opened once per patch
  instead of 2 156 times (`struct WriteChannel`). Worth ~1 541 ms. Safe only
  because a non-zero write aborts the patch, which is what keeps a partially
  drained pipe from reaching a second write - see the invariant on that struct;
- the post-root wait's three observations - 33 ms, 535 ms, 1 036 ms - are zero,
  one and two sleeps of 500 ms. They are the sampling interval of
  `awaitPostRootComplete`, not three amounts of work. The first two seconds are
  now sampled at 25 ms. Worth up to ~1 000 ms;
- the trigger loop's first iteration settles for 30 ms instead of 500 ms twice
  over, with every later iteration keeping the original timing as the fallback.
  Three of four observed boots triggered on iteration 0. Worth ~940 ms.

Together ~3 480 ms of a measured 5 290. **This does not reach the goal**: the
keyguard draws roughly 103 ms before the animation ends, which left 1 444 ms
from dispatch in this boot against a 6 859 ms chain. The projection after these
three is ~2.8 s - the lock screen would still appear, for about a second rather
than three.

What remains, named rather than guessed: the helper's 1 579 ms, which needs the
injected `splicehelper` shellcode to accept more than one offset per exec and is
deliberately not in this change; and the primitive's 916 ms, which is not ours.

### `service.bootanim.exit` — permission established, route not

`strings` over this firmware's own `/system/bin/bootanimation` names
`service.bootanim.exit`, `debug.sf.nobootanimation` and `persist.sys.sf.hs_mode`
and nothing else of the kind; `surfaceflinger` carries the same name beside
`service.bootanim.progress` and `!mBootCompleted`. That identifies the gate from
the binaries' bytes.

The device's `property_contexts` cannot establish permission - they give the
type, and give two for this one name (`bootanim_system_prop` from the platform,
`exported_system_prop` from system_ext) while the allow rule is in the compiled
policy. `setprop` from a root shell answers for `u:r:su:s0`, a different domain.

So it was asked from the domain the chain acts from. A probe that re-read the
property and wrote the same bytes back, from this app's own process
(`android:process="system"`), returned **`rc=0`**: `u:r:system_server:s0` MAY
set `service.bootanim.exit`. `property_service` rejects a denied set, so the
return code is positive evidence; the absence of an `avc` denial would not be,
since the policy may `dontaudit`.

**And the route is still closed, for a reason the probe could not see.** The
animation was running when the chain dispatched in every boot measured, so
`service.bootanim.exit` was still `0` at that moment - the value a hold would
write. The lever is not writing `0`; it is preventing the transition to `1`,
which one property write cannot do. Permission here was necessary and is not
sufficient.

Two things remain unread and are recorded as unread: which component sets the
property to `1` on this firmware (`bootFinished` is a C++ symbol, so `strings`
does not answer, and the AOSP call shape is recollection, not evidence), and why
`boot.sfbootcomplete` reads `0` long after boot with `ctl_bootanim_prop` as its
context.

The probe was removed once this was recorded: its question is answered, and a
button that writes a boot property serves nothing further. Holding boot
completion still feeds the watchdog that rebooted this device twice with
`bootchecker_timeout` and no established cause (AGENTS.md 3.6.2), so using the
gate remains an operation needing an operation's evidence.

## 2026-12-23 — boot `d401cfd1`: the reductions measured, and two corrections

`ci.95`, armed at thermal status 0 / headroom 0.6767, one native attempt,
`phase=COMPLETE`, SELinux Enforcing, soft reboot chained, no incident.

| | `ci.94` (1574619d) | `ci.95` (d401cfd1) |
|---|---|---|
| patching total | 4 035 ms | **856 ms** |
| — setup | 1 541 ms | **3.0 ms** |
| — helper | 1 579 ms | **827 ms** |
| — primitive | 916 ms | **26 ms** |
| `native_ms` | 5 290 | **2 140** |
| post-root wait | 1 036 ms | **398 ms** |
| dispatch → soft reboot | 6 859 ms | **2 885 ms** |

### Correction 1: the attribution was wrong, in the conservative direction

The hoist was projected to save ~1 541 ms - the setup's own measured share. It
saved 3 179 ms of patching. Setup fell to 3.0 ms as designed, but the
"primitive, which is not ours" fell from 916 ms to 26 ms and the helper from
1 579 ms to 827 ms, and neither was touched.

So cost measured inside `r_us` and `h_us` was CAUSED by the per-write socket
churn rather than intrinsic to them. A plausible mechanism is that a freshly
connected socket forces a route and xfrm-state lookup on every send while a
persistent one keeps the `dst` cached - **recorded as a hypothesis, not a
finding.** The measured fact is the drop.

The helper's remainder is intrinsic: 827 ms over 1 648 invocations is 502 µs per
`clone`+`execl`+`waitpid`, which is the ordinary price of a fork and exec. An
exec cannot be hoisted, only done fewer times, which is why batching it needs
the injected `splicehelper` shellcode to accept more than one offset.

### Correction 2: the visible deadline, for the third time

`mKeyguardDelegate.onDrawn` at 15 019 ms, `sf_stop_bootanim` at 16 075 ms -
1 063 ms apart, against the 103 ms measured in `ddf044b1` and written into
`docs/EARLY_ROOT.md` as the deadline. The keyguard draws BEHIND the boot
animation, so `onDrawn` is readiness, not visibility. The visible deadline is
the animation's end, which was the original anchor. Retracted in that file.

**Visible exposure in this boot: 17 390 − 16 075 = 1 315 ms**, from a measured
~5.4 s before these changes.

### What the budget actually is

Dispatch and the animation's end track each other, so the quantity that matters
is the gap between them, not two independent distributions:

| boot | dispatch | animation end | budget |
|---|---|---|---|
| `ddf044b1` | 15 558 | 16 502 | 944 |
| `42e3bebb` | 14 941 | 16 046 | 1 105 |
| `1574619d` | 15 688 | 17 235 | 1 547 |
| `d401cfd1` | 14 505 | 16 075 | 1 570 |
| `f8c1bb89` | 14 066 | 15 863 | 1 797 |

944 to 1 797 ms. Against that, the chain's structural cost is 968 ms - 338 ms
from dispatch to the native call, ~224 ms of gates, 406 ms waiting for the
post-root record - and that is required evidence, not overhead.

JobScheduler's own latency is NOT a candidate and was settled earlier: boot
`cea5208c` put `boot_progress_ams_ready` at 13 312 ms with AMS starting no app
process before it, and `OVERRIDE_DEADLINE_MS` already makes the job
deadline-expired the instant the JobStore reads it, which is the earliest the
platform can run it. `setExpedited` is not an alternative because it cannot be
combined with `setPersisted`.

So one question decides whether the goal is reachable, and the trigger backoff
exists to answer it rather than to be a reduction:

| | native | chain | fits the budget? |
|---|---|---|---|
| today | 2 140 | 2 884 | no, by 1 315 ms |
| backoff, second-trigger case | 1 140 | 1 884 | no |
| that case + helper batched | 363 | **1 107** | yes, in 4 of the 5 boots |
| backoff, needed-time case + helper batched | 1 223 | 1 967 | no, in none |

The backoff reports the iteration that succeeded and the cumulative settle it
took (`TRIG ok i=`, `TRIG ok t_ms=`). Succeeding at i=1 after 180 ms says the
second TRIGGER mattered; succeeding only past ~500 ms cumulative says the WAIT
did. The first makes the shellcode work worth its risk; the second means it
cannot close the gap and ~1.3 s of exposure is where this stops.

## 2026-12-23 — the descriptor handoff is REFUSED on this firmware

Boot `9fad602e`, `ci.99`, armed at thermal status 0 / headroom 0.6267, one
native attempt, `phase=COMPLETE`, SELinux Enforcing, soft reboot chained.

### The trigger question is answered: it was the second TRIGGER, not the wait

```
TRIG ok i=1
TRIG ok t_ms=180
```

It succeeded at iteration 1 with 180 ms of cumulative settle. A requirement of
~500 ms of elapsed time makes that impossible, so what the second iteration
supplied was the second `createOrphanProcess()`, not more waiting. The same
case cost 1 060 ms before the backoff.

### And the fast path was refused, with the reading that says where

```
HF rm=0      recvmsg returned 0 - EOF, nothing sent
HF st=256    0x100, so WEXITSTATUS == 1
HF cl=0      no control message
HF fd=0      fell back to the per-write exec
```

The helper exited 1. `splicehelper.c` has exactly two such exits: a failed
`openat` and `sendmsg != 1`.

- `openat` is **excluded**: the 1 648 fallback execs in this same boot each
  performed the identical `openat` on the identical path and succeeded.
- the control-message layout is **excluded**: `tools/tests/test_dfr_scm.c`
  performs a real socketpair round trip over those exact bytes and passes,
  with a negative case per way the message can be malformed.

By elimination the `sendmsg` itself was refused. **The mechanism is not
established.** The plausible one is the domain transition on `crash_dump64`'s
exec - the child does not run as `network_stack`, and a `unix_stream_socket`
created by `network_stack` may well refuse `sendto` from that domain, while the
pipe the splice mode uses is allowed. That is a hypothesis; no `avc` record was
captured, and under AGENTS.md 2 its absence would prove nothing anyway because
the policy may `dontaudit`.

What IS established: the descriptor route does not work here, the fallback cost
one wasted exec, and the bytes written were identical. This is exactly the case
`dfr_scm.h` says is not knowable offline, which is why it falls back rather than
refusing.

### The largest item moved, and it is not the helper any more

`native_ms=1668`, the lowest measured. The whole chain, dispatch 14 395 to soft
reboot 17 619, is 3 224 ms:

| part | ms | share |
|---|---|---|
| **post-root wait** | **1 235** | **38.3%** |
| helper, 1 648 execs at 700 us | 1 155 | 35.8% |
| dispatch → native call | 316 | 9.8% |
| gates and the rest | 281 | 8.7% |
| trigger | 180 | 5.6% |
| the primitive and the setup | 52 | 1.6% |

The post-root wait measured 398 ms, 986 ms and 1 235 ms across three boots. At a
25 ms sampling interval those are real latency and not this loop's
quantisation, and it does not track boot speed: this boot reached
`boot_progress_ams_ready` at 13 016 ms, as fast as `d401cfd1`'s 12 654 ms, and
waited three times as long.

Nothing could say what it was waiting for. The pending reason went to
`host.log` alone, and the logcat of a boot collected two minutes later has
rotated it out - the same defect that lost the WRITECOST numbers to truncation
and left `HF fd=0` unable to say why. `STEP_POST_ROOT_COMPLETE` now carries
`wait_ms` and `waited_on`, the latter being `reason@elapsed_ms` per distinct
pending reason, so the next boot says whether 1 235 ms went to one slow step or
to a sequence.

**Visible exposure: 17 619 − 16 342 = 1 277 ms**, against a 1 947 ms budget
between dispatch and the animation's end - the largest budget measured. The
880 ms the backoff saved went to the post-root wait growing from 398 ms.

### Where that leaves the goal

With the helper route refused, the two items that remain are the helper's
1 155-1 893 ms and the post-root wait's 398-1 235 ms, and only the second is
still open to investigation. No code change is warranted on either until
`waited_on` comes back from a boot.

## 2026-12-23 — boot `5ed57e98`: the post-root wait is ksud's, and the loop helper

`ci.100`, armed at thermal status 0 / headroom 0.75, one native attempt,
`phase=COMPLETE`, SELinux Enforcing, soft reboot chained.

### What the post-root wait was waiting for

```
wait_ms=882   waited_on=stale_boot_id@1
```

One reason, seen at 1 ms, unchanged for 882 ms. The record on disk was readable
the whole time and carried the PREVIOUS boot's `boot_id`. So it is not a
sequence of steps: it is a single wait for ksud to overwrite that record with
this boot's.

That is ksud's own startup latency between the native return and the record
write - module load, daemon start, write. **Nothing of ours is inside it**, and
shortening it means changing the pinned daemon, which changes the pinned digest,
suspends the standing arm record (AGENTS.md 3.11) and invalidates the
qualification. It is an artefact change, not a code change, and this route is
therefore closed. The 398 / 986 / 1 235 / 882 ms spread across four boots is
ksud doing the same work at different speeds.

The 25 ms sampling contributes at most 25 ms of it, so detection is not the cost
and polling faster buys nothing.

### The helper is the variance, not just the mean

| boot | us per exec | helper total |
|---|---|---|
| `d401cfd1` (cool) | 502 | 827 ms |
| `9fad602e` | 700 | 1 155 ms |
| `5ed57e98` | 1 298 | 2 140 ms |

`native_ms=2644`, of which the helper is **81%**. Visible exposure
23 021 − 20 330 = **2 691 ms**, against 1 277 ms in the cool boot, with the
chain unchanged between them. The variance of this one item is larger than every
reduction made so far put together: while 1 648 execs are in the path, the
exposure is a function of temperature rather than of the code.

`HF rm=0 st=256 cl=0` again, byte for byte the previous boot's reading. The
descriptor handoff is refused reproducibly.

`TRIG ok i=0 t_ms=60` - first trigger, the backoff's best case, and it did not
help.

### Loop mode

An inherited pipe is NOT refused - splice mode has always used one - so the
helper is now invoked once per patch and serves one write per round trip: it
reads an 8-byte offset on fd 0, splices 16 bytes to fd 1, answers one byte on
fd 2. 1 648 execs become 1.

**The acknowledgement is what `waitpid(2)` used to provide.** The parent must
not splice its 40 bytes out until the helper's 16 are in the pipe, and in exec
mode the child's exit WAS that ordering. A loop has no exit per write, so the
ordering is carried explicitly. Without it the parent would drain 24 bytes plus
however far the kernel had got, write that into the page cache, and report a
success - the silent corruption this file is arranged to prevent.

**It is a third fallback layer, not a replacement.** The descriptor handoff is
still tried first, loop mode second, the per-write exec third, and every failure
is a fall-back rather than a refusal, for the reason `helper_open_target` was
already written that way: the bytes written are identical on all three paths, so
this decides a cost and never a permission (AGENTS.md 2). `HL on=1` or `HL on=0`
says which ran, as a line of its own rather than a reinterpretation of `WC h=`,
because "the loop served the writes" and "the exec path was needed" are
different facts (3.7).

**Tested against the shipped source.** `tools/tests/test_helper_loop.c` compiles
`splicehelper.c` itself for the host with only its three syscall wrappers
swapped, so `read_exact()` and `loop_and_exit()` are the same code that runs on
the device. 29 checks: a control message split into three pieces is reassembled,
a clean EOF reads as 0 and ends the loop, an EOF mid-message is distinguishable
from both, three offsets served out of ascending order produce their own bytes
in their own order, a message split 5+3 produces no acknowledgement until it is
whole, a short splice answers `'E'` and exits 1 without serving another write,
and a truncated control message exits 1 having written nothing.

A short read on the control pipe that is not reassembled would desynchronise the
offset stream and make every splice afterwards write the WRONG WORD into the
page cache while still reporting 16 bytes moved. That is why `read_exact` loops
over something a pipe will almost never do.

### What this run does NOT establish

Loop mode has never run on the device. The projection is that the helper's
827-2 140 ms becomes about 1 650 pipe round trips, but the measured quantity is
`HL on=` and `WC h_us=`, and until a boot reports them this is arithmetic.
Requalification covers all three stages: `patch_ko`, `patch_libc`, `patch_cxx`.

## 2026-12-23 — boot `d0c8fe93`: the whole chain inside the boot animation

`ci.101`, armed at thermal status 0 / headroom 0.55, one native attempt,
`phase=COMPLETE`, SELinux Enforcing.

**The historical acceptance criterion is met.** Every step carries
`bootanim_exit=0`: the animation was still on the screen when the soft reboot
was dispatched, and the owner reports seeing no lock screen.

```
EARLY_ROOT_JOB_ENTERED         15659   bootanim_exit=0
EARLY_ROOT_BEFORE_NATIVE       15937   (+278)
EARLY_ROOT_NATIVE_RETURNED     16331   (+394)
EARLY_ROOT_POST_ROOT_COMPLETE  16844   (+513)
EARLY_ROOT_SELINUX_ENFORCING   16845   bootanim_exit=0
EARLY_ROOT_CHAIN_SOFT_REBOOT   16847   bootanim_exit=0
```

Chain: **1 188 ms**. No `_KP`, no `rollback_staged_install`, no
`bootchecker_timeout`. The framework restarted under the same `boot_id`,
`LOCKED_BOOT` at 27 555 ms, `BOOT_COMPLETED` at 45 693 ms, collected at 111 s of
uptime.

### Loop mode, measured

```
HL on=1
WC n=1648_h=1   WC h_us=98623     ->  60 us per round trip
native_ms=394
wait_ms=481  waited_on=stale_boot_id@0
TRIG ok i=0  t_ms=60
```

| | best before | now |
|---|---|---|
| helper, 1 648 writes | 827 ms | **99 ms** |
| us per write | 502 | **60** |
| `native_ms` | 736 | **394** |
| chain | 2 465 ms | **1 188 ms** |

8.4x against the best cool exec figure, 21x against the hot one. What remains:
post-root 513 ms (43%), dispatch-to-native 278 ms (23%), gates ~235 ms, helper
99 ms, trigger 60 ms.

### What this run does NOT establish

- **It does not explain the non-dispatch of the preceding attempt.** This boot
  armed and fired; it reproduces the success, not the failure. AGENTS.md 3.6.2
  already states the rule this is an instance of: clean runs cannot see a
  non-deterministic defect.
- **Part of the margin is the boot, not the code.** Dispatch landed at 15 659 ms
  against 18 463 and 18 724 in the two preceding boots, with
  `boot_progress_ams_ready` at 14 521 ms. The 1 188 ms chain would also have fit
  a slower boot, but "it fits" needs a slow one and a hot one before it replaces
  "it fitted".

### The job fires twice, and the gate refuses correctly

```
EARLY_ROOT_JOB_ENTERED  24392
EARLY_ROOT_REFUSED      EARLY_ROOT_ARM_ALREADY_CLAIMED
```

JobScheduler called the job back 7.5 s after the soft reboot, in the same
`boot_id`. One arming authorises one run; `attempts=1`, `phase=COMPLETE`.

## 2026-12-23 — the non-dispatch that had no record

A boot came up with `EARLY_ROOT_UNCLAIMED_THIS_BOOT`, no journal, the standing
record `PERSISTENT=ON`, the device cold at SKIN 37.7 °C with
`Thermal Status: 0`, and the dispatching job **absent from
`dumpsys jobscheduler` entirely** - which rules out the thermal restriction
behind the three earlier total failures (`1d9d35be`, `51d8fff2`, `ba3e1c68`),
since a restricted job appears in the dump with its reason.

Two readings fitted that state exactly, and they have opposite fixes:

- `arm()` refused the attempt at shutdown - `REARM_BUILD_CHANGED` being the
  live candidate, since the build changed several times that day - and
  therefore scheduled nothing;
- the attempt never happened, or happened and the job did not reach
  JobScheduler's persisted store before the device went down.

**Nothing on disk could separate them.** `REARM_RESULT` went to `Log.i` alone,
and this firmware's buffer is gone hours before a collection runs. The only
durable field was `armed_boot_id`, which cannot say whether it was written at
the last shutdown or an earlier one.

Ruled out by reading the code rather than by guessing: **Auto Root is not an
input to any of it.** `evaluateRearm()` weighs the persistent record,
`versionCode`/`versionName`, the ksud digest, the fingerprint and the incident
record, and nothing else; and the only caller of `DfrEarlyRoot.disarm()` - the
one thing that cancels the job - is the owner disabling the standing record or
the rollback after a refused reboot. Neither is an Auto Root path.

The fix is the record, at `/data/system/dfreroot-early-root-rearm`: PENDING
written before `arm()` is called and refusing the re-arm if it cannot be
written, then ARMED, REFUSED (with the arm line as `detail`) or THREW after,
plus which delivery reached the receiver. Surfaced on the status page as
`EARLY_ROOT_LAST_REARM`. The next unarmed boot says which of the two it was.

## Gate cost, decomposed — boot `617c3718` (ci.103, 2026-12-23)

The first boot on the build that reports it. The measurement refuted the
hypothesis it was built to test, which is the whole reason it exists.

| stage | `gt_us` | `pr_us` | `gh_us` (SHA-256) | `gp_us` (AVB) | `gm_us` |
|---|---|---|---|---|---|
| `GK` `patch_ko` | 39 683 | 19 | 37 633 | 1 044 | 17 |
| `GL` `patch_libc` | 29 630 | 15 | 29 054 | 0 | 33 |
| `GX` `patch_cxx` | 15 881 | 15 | 15 477 | 0 | 27 |

**The gates cost 85 ms, not the 356 ms attributed to them.** 82 of the 85 are
the three artefact hashes, which are the pristine-identity evidence AGENTS.md
3.3/3.4 require, so the removable part of the gate cost is approximately nothing.
The property reads are 15–19 µs and the module policy 17–33 µs: both were
candidates and neither is a cost.

### What the residual actually is

```
native=997 ms | patching=210 | trigger=420 | gates=85 | UNACCOUNTED=282
```

Two components nobody had measured:

- **The trigger took 420 ms over three attempts** (`TRIG_ok_i=2`) against 60 ms
  over one in every previous boot. 360 ms of variance in a step previously
  recorded as being at its floor.
- **282 ms inside the native chain that no span covers.** The mark timestamps
  put ~124 ms of it between `HF fd=0` (mark 80) and `HL on=1` (mark 204), with
  `helper_loop_start` itself costing 1.9 ms — i.e. in `helper_open_target()`,
  the descriptor-handoff attempt that this firmware refuses on every boot.

### A measurement defect found by the same reading

`cost.helper_ns` was seeded with `helper_open_target()`'s one-time cost and then
added to per write. That was deliberate and correct while both quantities scaled
with the write count ("the one exec is still helper time, so WC h_us stays
comparable with the boots that paid it 1 648 times"). Loop mode broke it: the
open stayed constant while the per-write cost fell by an order of magnitude.

**So every microseconds-per-round-trip figure in this repository's records was
inflated by a fixed charge**, including 60 µs for `d0c8fe93`, 111 µs for
`e237cff1` and 85/94 µs for `46d970cc`/`af3419ab`. The split into `WC o_us` and
`WC h_us` is what makes the next boot's figure mean what it says. The earlier
numbers are not recomputed here, because the split that would separate them did
not exist when they were taken — they are superseded, not corrected.

### Chain and exposure

`JOB_ENTERED` 16 409, `BEFORE_NATIVE` 17 086, `NATIVE_RETURNED` 18 085,
`POST_ROOT_COMPLETE` 19 459 (`wait_ms=1334`, a new maximum),
`CHAIN_SOFT_REBOOT` 19 475. `wm_boot_animation_done` 18 083.

Chain 3 066 ms, **exposure 1 392 ms** — the worst of the loop-mode boots, with
the trigger and the post-root wait each at their recorded maximum in the same
run.

## The post-root wait, traced to ksud — boot `617c3718` (2026-12-23)

The 1 028–1 334 ms this chain spends waiting for `/data/system/dfreroot-post-root`
had been called "ksud, closed" in this record. That was wrong twice: the record
protocol is this project's own (HANDOFF.md Phase 4), and nothing had been read.

### What the wait is, from the ksud source

`dfr_complete_post_root()` in `apply-v330-staged-daemon-hotfix.py` is:

```rust
let before = dfr_verify_ksu_control()?;      // ioctl
dfr_restore_selinux_enforcing()?;
let after = dfr_verify_ksu_control()?;       // read-back
dfr_publish_post_root_complete(boot_id, after)?;
```

and its call site is inserted immediately before
`// Publish readiness only after all blocking mount stages completed`. So the
record is published after **all blocking mount stages** and after the enforcing
restoration. The DEFEX / Zygisk Next / LSPosed validation (Phase 3) is **not**
in this sequence — an earlier reading of this record proposed deferring it and
was wrong about where the time is.

The patch already refuses the obvious shortcut, for the right reason:

> Shortcutting to `dfr_complete_post_root()` on it would publish
> POST_ROOT_COMPLETE for a boot whose mounts and module lifecycle never
> happened, and the closeout cannot see that: it checks the control channel and
> SELinux, neither of which `finish_install` touches.

### AGENTS.md §3.11's open question, ANSWERED for the stage

§3.11 recorded that making `DfrSoftRebootReceiver` `directBootAware` "says
nothing about ksud re-running `on_post_data_fs` while credential-encrypted
storage is locked". It does re-run. From this boot's logcat, pid 6379:

```text
46.411  ksud::init_event: emulating soft_reboot!
46.430  exec /data/adb/modules/zygisksu/emulated-soft-reboot.sh
46.454  exec /data/adb/modules/zygisk_lsposed/emulated-soft-reboot.sh
46.796  ksud::init_event: stop
46.993  ksud::init_event: post-fs-data
47.075  load policy: /data/adb/modules/zygisksu/sepolicy.rule
47.160  apply sepolicy batch partially succeeded: 20/22
47.244  exec /data/adb/modules/zygisksu/post-fs-data.sh
47.421  ksud::init_event: start
47.498  exec /data/adb/modules/zygisksu/service.sh
47.517  waiting for boot complete
```

**1 106 ms** for the whole lifecycle, against 1 334 ms for the pre-reboot wait.

**The limit of that reading, which is not a formality.** No `ksud::mount` line
appears in either run — `post-mount.d not exists, skip` is the user-script
directory, not the mount stage. So the STAGE re-runs, proven; whether the
overlayfs/bind mounts themselves are redone is **not observed**, and ksud does
not log at that level.

### The chain's own ksud run emits nothing observable

The decisive obstacle, and it was found by looking for the opposite. This
boot's main logcat buffer begins at 13:24:32.609 against a boot at ~13:24:26.8,
so it covers the chain's ksud work at uptime 17–19.5 s in full — 7 091 lines sit
in the three seconds around it. In that window:

| string | occurrences |
|---|---|
| `late-load` | 0 |
| `POST_ROOT` | 0 |
| `late-load command triggered!` | 0 |

And `late_load::run()` **did** run: the record it writes carries this boot's
`boot_id`, and `dfr_complete_post_root` is called from nowhere else.

So the function runs and logs nothing visible. The patch's own comment about
keeping the bootstrap "in the private DEFEX trampoline namespace until the
KernelSU module has been loaded", where "this pre-KSU execution context can be
killed by Samsung policy with SIGSYS", is a candidate and **not an established
cause**.

**Consequence: an `info!` added to that path would be equally invisible.** The
measurement must land in a file, and the record is the file ksud already writes
atomically.

### The timing contract, and why its rollout order is forced

`PostRootStatus.parse` refuses an unknown key:

```java
if (!KEYS.contains(key) && !OPTIONAL_KEYS.contains(key)) {
    return fail("unknown status key: " + key);
}
```

A ksud that writes timing fields before the app tolerates them makes
`evaluate()` fail, the post-root verdict fail, and **every dispatch refuse** —
with the app that would fix it being the one refusing. So:

1. **this build** — the app accepts `pre_closeout_ms`, `enforce_ms` and
   `total_ms` as optional keys, changes no verdict on them, and is guarded
   against ever reading one into a comparison;
2. **then** ksud writes them.

The reverse direction is already safe, which is why `transport_fix` could be
introduced the other way round. The three keys answer the one question that
decides whether anything further is worth doing: of the pre-reboot wait, how
much is the mount stages (`pre_closeout_ms`) and how much is the enforcing
restoration (`enforce_ms`).

### Two observations that are not about timing

- `apply sepolicy batch partially succeeded: 20/22` — two sepolicy rules failed
  in the post-reboot re-run. Whether that is expected is unknown.
- `zygisk_lsposed` has no `post-fs-data.sh` executed in the re-run while
  `zygisksu` does. Possibly it ships none; not checked.

---

## The post-root wait, MEASURED — boot `b347f619` (ci.107, 2026-12-23)

The timing instrumentation built for this question reached the device and
answered it. `/data/system/dfreroot-postroot` carries, for
`boot_id=b347f619-f5e9-4102-8461-8aafb20f34e1`:

```
pre_closeout_ms=874
enforce_ms=0
total_ms=874
```

`transport_fix=kdp-cred-1`, `selinux=1`, `ksu_version=32601`,
`runtime_mode=late-load` all intact.

### The hypothesis this refutes

The SELinux enforcing restore with its read-back was named here as one of two
candidates for a meaningful share of the 1 028–1 334 ms wait. It costs **0 ms**,
and the ksud log says exactly why: `SELINUX_RESTORE_ATTEMPT=ALREADY_ENFORCING`.
The whole closeout — `dfr_verify_ksu_control()` before, the restore, the verify
after, composing and publishing the record — runs in 2 ms. Every millisecond of
the wait is before it.

### The 874 ms, decomposed

First boot in which the chain's own ksud run appears in the main logcat buffer
(collected at 48.65 s uptime). Anchored to the trace by `PHASE=STAGE_KSUD`
16:09:52.554 ↔ elapsed 14 125, cross-checked by `WAIT_POST_ROOT` 53.075 ↔
14 646; boot t0 = 16:09:38.429.

| from → to | ms | what |
|---|---|---|
| 53.078 → 53.119 | 41 | KMI detection, `DFR_PERSISTENT_*=SKIPPED` (transient) |
| 53.119 → 53.564 | **445** | `insmod kernelsu.ko` |
| 53.564 → 53.600 | 36 | `DFR_KO_LOADED` record, init mount-namespace switch |
| 53.600 → 53.698 | 98 | `zygisksu` sepolicy batch (`20/22`) |
| 53.704 → 53.800 | 96 | `zygisk_lsposed` sepolicy, feature init |
| 53.800 → 53.831 | 31 | `late-load.d`, `post-mount.d`, `service.d` scripts |
| 53.831 → 53.952 | **121** | no log line in this span |
| 53.952 → 53.954 | 2 | the whole closeout |

Sum ≈ 876 ms, which is `pre_closeout_ms=874` plus rounding.

**Half of it is the module load**, and that is the kernel's own work on a 3.6 MB
module — nothing in userspace reduces it. **194 ms is third-party module
sepolicy** (`zygisksu` + `zygisk_lsposed`), which this repository does not own.
The app-side `wait_ms=899` exceeds ksud's own 874 by 25 ms, so the polling
granularity is not a cost worth attacking either.

### The block that was never measured, and is ours

`EARLY_ROOT_CHAIN_SOFT_REBOOT` at elapsed 15 594 is the **dispatch**, not the
exec. Reading it as the end of the chain understated this run by ~800 ms. The
actual `ksud::init_event: emulating soft_reboot!` is at 54.828 → elapsed 16 399.

Between ksud publishing the record (53.954) and ksud being invoked for the soft
reboot (54.818) there are **864 ms**, all of it this app's:

| from → to | ms | what |
|---|---|---|
| 53.954 → 54.142 | 188 | the record observed, receiver entered |
| 54.170 → 54.296 | 126 | `RootTransport.prepare` (re-stage + local hash of 5.8 MB) |
| 54.296 → 54.395 | 99 | `dfr-fork-grant` #1 — `runAsRoot("id")` |
| 54.395 → 54.519 | 124 | `dfr-fork-grant` #2 — `sha256AsRoot(/data/adb/ksud)` |
| 54.519 → 54.620 | 101 | `dfr-fork-grant` #3 — `sha256AsRoot(dfreroot-ksud)` |
| 54.644 → 54.818 | 174 | `PRE_EXEC`/`BEFORE_EXEC` to the daemon running |

The rows sum to 853 of the 864; the remainder is two sub-25 ms gaps between the
logged boundaries, not an unaccounted step.

**The attribution matters and the first one written here was wrong.** This was
initially read as "461 ms of `su` plus SHA-256 over 5.8 MB". It is four shell
round trips at ~110 ms each, and the hashing is the minor part: the cost is the
fork, the supercall and the grant, paid once per invocation.

So the reduction is not "hash less", it is "hash in one grant" —
`RootTransport.probeAndHashAsRoot`, the same move already made for the native
helper's loop mode. The digests still come from the proven root shell (uid 1000
cannot traverse `/data/adb` at all), `SoftRebootPolicy` still compares each
against the pinned value, and `execPinnedDaemon` still binds the claim to the
descriptor it `exec`s. Expected recovery ≈ 2 × 110 ms; **UNMEASURED** until a
physical run says so.

### Exposure, and what the keyguard markers say

First capture in which the collection was early enough to hold them.

```
AMS ready                12 367
KeyguardVisible: surfaceCreated / NotificationShade HAS_DRAWN   14 571
first bootanimation reads service.bootanim.exit = 1             14 766
SAMSUNG ANIMATION ENDED  14 823
firmware bootcomplete    15 033
soft reboot exec         16 399
```

The keyguard surface is created and drawn **before** the animation ends. It does
not follow that the owner saw it, and the first version of this entry said it
did: it reported "exposure ≈ 1 576 ms" by treating `SAMSUNG ANIMATION ENDED` as
the visibility deadline.

**That is wrong, and this file's own collector says so in the same breath it
prints the marker:** `wm_boot_animation_done` is WindowManager's marker, not the
instant the lock screen is seen, and on this firmware a further Android/Google
sequence of about 3–4 s follows it (visual observation, 2026-12-22). So the
deadline that matters is `SAMSUNG ANIMATION ENDED + 3–4 s`, which here is
17 823–18 823.

The soft reboot executed at 16 399, **1 424–2 424 ms before the lock screen could
appear**. The owner reported no lock screen for this boot, which is what that
arithmetic predicts. Corrected verdict: **no exposure**.

The animation window here (`SAMSUNG ANIMATION ENDED` − AMS ready) was
**2 456 ms** against the 4 433 / 4 474 / 4 474 ms reference: this boot had ~2 s
*less* cover than usual, not more — and still cleared the real deadline.

The claim this correction retires is the one that followed from it: that closing
the goal needed ~712 ms beyond the whole 864 ms receiver block. That deficit was
computed against the animation marker. Against the deadline the owner actually
perceives, this boot had already closed it.

### The soft reboot restarts the boot animation, and it ends on its own

Relevant to the owner's report of a run sticking on an animation when the
teardown fired *during* one. In this boot, where it fired *after*
`service.bootanim.exit=1`:

- a second `bootanimation` (pid 6708) starts at elapsed 17 855 and loads
  `/system/media/bootsamsung.qmg` + `bootsamsungloop.qmg` — the Samsung
  animation, and the only two resources this log names;
- it reads `service.bootanim.exit = 0` thirteen times at ~840 ms intervals;
- it reads `1` at elapsed 28 690 and exits, 10.8 s after starting.

**This refutes the one-shot hypothesis.** `SurfaceFlinger::bootFinished()` is
guarded by `mBootFinished` and SurfaceFlinger is not restarted by a soft reboot,
so it looked as though nothing could ever set `service.bootanim.exit=1` a second
time. It was set a second time, in this boot, with no SurfaceFlinger restart —
something else writes it, most likely an init rule keyed on
`sys.boot_completed=1`, which ksud resets (`reset boot complete prop to 0`).

**What this does NOT establish:** the owner's observation is of teardowns fired
*during* the animation, and no capture exists for one. The mechanism that hangs
those runs is unestablished, and a hang is not a refusal, so §3.6.1 governs
reaching that window.

### Everything else in this boot

`phase=COMPLETE attempts=1 native_started=1`, no incident record, `native_ms=385`
(lowest measured), gates `GK 13.0 / GL 12.6 / GX 9.8 ms`, loop helper `HL on=1`
with `WC_o_us=802` one-time open, `TRIG_ok_i=0` in 60 ms, readiness
`waited_ms=129 sweeps=1`. Boot health `POST_EXEC=PASS` with `process=REPLACED`,
`platform_seen=1 dev_bootcomplete_seen=1 crash_seen=0`, verdict
`BOOT_HEALTH_PENDING` throughout — diagnostic since the 2026-12-19 decision, not
a gate.

`sys.rescue_boot_count=2` / `crashrecovery.rescue_boot_count=2` with
`sys.prev.rescue_boot_count=0` is **not attributable to this boot** from this
evidence: the logcat holds no RescueParty activity, only `com.android.crashrecovery`
APEX housekeeping and `PackageWatchdog: ... PASSED`. Recorded as a pre-existing
counter, not as a finding.

---

## The batch works and cost more than it saved — boot `6e59c831` (ci.108, 2026-12-23)

First physical run of `RootTransport.probeAndHashAsRoot`. Anchored by the
`LOCKED_BOOT_COMPLETED` broadcast at 22:48:01.932 (pid 2669, this boot's
system_server) against trace elapsed 20 031, so boot t0 = 22:47:41.90.

### Functionally: exactly as designed

Exactly **one** `dfr-fork-grant` between `PINNED_TRANSPORT_READY=PASS` and
`SOFT_REBOOT_PRECHECK=PASS` where there were three. `PRECHECK=PASS using
/data/system/dfreroot-ksud`, no `unquotable candidate path`, no `batched root
readings failed`, `phase=COMPLETE attempts=1 native_started=1`, no incident. The
second grant at 04.337 is `execPinnedDaemon` running the daemon, as expected.

### And slower, on a boot that cannot answer the question

| | `b347f619` (ci.107) | `6e59c831` (ci.108) |
|---|---|---|
| dispatch → exec | 805 ms | 3 394 ms |
| dispatch → `PINNED_TRANSPORT_READY` | 267 ms | **2 103 ms** |
| `READY` → grant returns | 99 ms | 1 063 ms |
| grants inside the precheck | 3 | **1** |
| `native_ms` | 385 | 685 |
| helper `WC_h_us` | 106 817 | 207 714 |
| `GX_gt_us` | 9 754 | 21 676 |
| thermal status | 0 | **1** (SKIN 40.2–41.7 °C) |

The largest blow-up is `dispatch → PINNED_TRANSPORT_READY`, 7.9×, and it is
`RootTransport.prepare` — writing 5.8 MB of asset and hashing it locally, a path
the batching change does not touch. Every other untouched path moved with it.
So this boot's I/O was roughly 8× slower and a cross-boot comparison of the
batch against its predecessor is not evidence about the batch.

### But there is a within-boot signal, and it convicts the design

`execPinnedDaemon` hashes the staged daemon **and** `execveat`s it in 216 ms, in
this same boot. The batch hashes 5.8 MB more and takes 1 063 ms. The difference
is which file: the staged copy is hot in the page cache because `prepare` just
wrote it, while `/data/adb/ksud` is cold.

**And in this profile it is a cold read that cannot match.** The preference order
puts `/data/adb/ksud` first because "that is where the chain's own staging
contract puts the daemon" — but this run logs
`DFR_PERSISTENT_INSTALL=SKIPPED transient late-load`. The transient daemon is
never installed there, so the first candidate, hashed cold on every dispatch, is
a binary that cannot be the answer, and the second one is.

Three separate invocations at least left short-circuiting possible. Batching
removed it by construction: one shell hashes every path it is given. So the
change traded ~220 ms of grant overhead for a cold read worth up to ~1 s on a
degraded boot. That is a design error, not the weather.

### Exposure: the method used for the previous two entries was wrong

The owner reports **under one second of lock screen, "literally a blink"**, for
this boot.

```
AMS ready                14 808
SAMSUNG ANIMATION ENDED  18 374   (window 3 566 ms)
firmware bootcomplete    18 742
soft reboot exec         22 422
```

Measured against `SAMSUNG ANIMATION ENDED` that reads as 4 048 ms, which
contradicts the observation. Measured against the deadline this file's own
collector states — that marker **plus** the further Android/Google sequence of
about 3–4 s — the band is 21 374–22 374, and the exec at 22 422 lands
**48 ms to 1 048 ms** past it. That is the blink.

**The durable rule: `SAMSUNG ANIMATION ENDED` is not the visibility deadline, and
nothing may be reported as exposure measured from it.** The collector prints the
warning directly beneath the marker; two consecutive entries here quoted that
warning and then used the marker anyway. The deadline is the marker plus the
3–4 s sequence, and until that sequence is timed from keyguard lines rather than
observed by eye, an exposure figure is a band, not a number.

The restarted animation started at 05.751 and read
`service.bootanim.exit = 1` at 18.518, ending on its own after 12.8 s —
consistent with the 10.8 s of the previous boot.

## The phase split's own evidence — boot `f8ccd848` (2026-12-23 23:57)

An early dispatch that succeeded end to end, and the first capture that answers
the question the backoff was built to ask.

| | |
|---|---|
| trigger | `job`, `bound_elapsed_ms=16655`, `claim_elapsed_ms=16948` |
| readiness | `NETWORKSTACK_READY` at 16 718, ready at 16 944, `waited_ms=226`, 1 sweep |
| dispatch → transaction 5 | 16 953 → 17 381 = **428 ms** |
| native | `native_ms=775`, `TRIG ok i=1`, `TRIG ok t_ms=180` |
| post-root | `pre_closeout_ms=858 enforce_ms=0 total_ms=858`, `transport_fix=kdp-cred-1`, `selinux=1` |
| soft reboot | dispatched 18 966; `EXEC_RETURNED rc=0` at **19 727** = **761 ms** |
| after restart | `POST_EXEC=PASS … process=REPLACED`, then `SETTLE … post=BOOT_HEALTH_CONVERGED` |
| incident | none; `phase=COMPLETE attempts=1 native_started=1` |
| thermal at collection | `Thermal Status: 2`, SKIN 42.0 (`mStatus=2`), AP 49.7/55.4 |

### What it establishes about the trigger loop

The marker samples were `df=1 helper=0` after attempt 0 and `df=1 helper=1 …`
after attempt 1. So attempt 0 claimed `/dev/df` and stage 2 was already in
flight; attempt 1 fired a second orphan that `O_EXCL` could not let run stage 1,
and the only thing it contributed was its 60 ms of settle, during which the
stage 2 from attempt 0 finished.

That is the distinction the backoff comment says the measurement exists for -
"the kernel needed more TIME" versus "it needed a SECOND TRIGGER" - and the
pre-split loop could not make it, because it fired on every iteration and
therefore counted a wait as an attempt. Under the phase split the same run reads
`TRIG ok i=0` with `TRIG ok polls=1`: time, not a second trigger. The outcome is
unchanged; what changed is that the log now says which of the two it was.

### What it does not establish, and a correction to the first reading of it

The three ci.109 short-circuit signatures are **not answerable, from either
collector**. The first version of this entry said the timeline archive lacked
`/data/system/dfreroot-softreboot-trace` and that `earlyroot_collect_pass.sh`
always fetched it, implying the pass archive would answer. The pass archive
arrived and it does not: that record holds **one phase at a time**, overwritten
before each privileged step, so what survives is the last one -

```text
boot_id=f8ccd848-bf64-4ec2-abe2-121cef97e747
phase=EXEC_RETURNED rc=0
elapsed_ms=19727
```

- and the precheck phases that name the chosen daemon are gone. A single-slot
record satisfies "written before each step" (3.6.1) and cannot answer "which
step, how long": those are different jobs and only one of them is done. The
logcat cannot stand in either - the timeline archive's main buffer demonstrably
covers 23:57:48 onward and contains no `[DFR][SOFT_REBOOT]` line at all, which
stays unexplained rather than attributed.

**And the timing claim was wrong.** The first reading of this boot put
dispatch-to-exec at "≈ 400 ms, about half of `b347f619`'s", taken from the
firmware's own HQM reset-reason broadcast at 23:58:01.416. That broadcast is the
firmware registering a reboot, not the chain's exec. The authoritative DFR record
is `EXEC_RETURNED` at 19 727, so dispatch to exec-returned is **761 ms**, against
805 ms on `b347f619` - **44 ms, not a halving**.

The two instants are about 360 ms apart in this boot, and only one of them was
ever captured for `b347f619` (its `emulating soft_reboot!` line, which is the
daemon announcing the reboot, closer to the HQM instant than to `EXEC_RETURNED`).
So the honest band for the short circuit's effect is **somewhere between ~44 ms
and ~400 ms**, and this data cannot narrow it. Quoting the flattering end of that
band as the result is the error this paragraph exists to prevent from recurring.

### The §3.6.2 read that was owed, paid

`AGENTS.md` 3.6.2 records that both boot-health measurements were LATE dispatches
into a settled boot, with both `bootchecker` services already `stopped`, and that
"the direct read of the two `init.svc.*` properties early in a boot is owed, not
retired". This boot pays it. The pre-teardown read, at 19 184 ms:

```text
pre_dev_bootcomplete=1
pre_dev_platform_bootcomplete=ABSENT
pre_init_svc_zygote=running
pre_init_svc_bootchecker=running
pre_init_svc_bootchecker_bootc=ABSENT
pre_crashrecovery_attempting_reboot=ABSENT
```

So an early dispatch tore userspace down while `bootchecker` was **running** and
`dev.platform_bootcomplete` was **ABSENT** - which is the state the hypothesised
rollback chain needs, in the one regime that had never been measured. Nothing
bad followed: `post_dev_platform_bootcomplete=1`,
`post_init_svc_bootchecker=stopped`, `post_verdict=BOOT_HEALTH_CONVERGED`,
`post_converged_seen=1`, `post_settled=1`, `post_crash_recovery_seen=0`, and
599 s of uptime at collection with no rollback.

Panic evidence, read in the order 3.6.1 prescribes: `extra_info` and `extrc_info`
both returned **exit 0 with no content** - a successful read of nothing, which is
the no-panic reading, not a failed one. `/proc/reset_summary` and
`/proc/reset_history` were ENOENT, the second sample of that absence. Every
DropBox `SYSTEM_LAST_KMSG` entry carries the `_RP` suffix; not one `_KP`.

**This is one clean run and 3.6.2's caution applies unchanged**: a
non-deterministic failure is free to take the hypothesised branch only on the
runs where it fails, so a run that converged cannot refute it. What this adds is
that the early window is no longer unmeasured, and that the measurement found
the hypothesised precondition present and the outcome clean.

### Cross-boot timing, and why it is not a gradient

`GK gh_us` was 15 981 here against a 10 550 cool-boot baseline (1.5x), while
`WC h_us` was 204 414 - the **highest** of any boot on record, against 106 817 at
baseline. Gate hashing and the helper write path did not move together, so
"degradation" is not one quantity and a single multiplier must not be quoted for
a boot. `Thermal Status: 2` here with the fastest dispatch yet is the same
caution from the other direction.

## The phase split in production, and the gap to the animation — boot `1cbfb001` (ci.111, 2026-12-24 00:19)

First physical run of `6e44454`. `TRIG ok polls=` exists only in that commit, so
the line below is also what identifies the build.

```text
*_trying_to_trigger_(0)
[DFR][MARKER]_df=1_helper=1_...
TRIG ok i=0   TRIG ok t_ms=60   TRIG ok polls=0
```

The first firing round took everything at 60 ms of cumulative settle and the poll
phase was never entered. That is the property the split was required to preserve
and had not been shown to preserve: **the cool path is untouched**. It says
nothing yet about the poll phase, which by construction only runs on a device
that needs it.

### Reproducibility against `f8ccd848`

Two consecutive early dispatches, independently armed, land within tens of
milliseconds of each other at every boundary:

| step (elapsed ms) | `f8ccd848` | `1cbfb001` |
|---|---|---|
| job entered | 16 655 | 16 781 |
| readiness pass | 16 947 | 16 985 |
| dispatched | 16 953 | 16 996 |
| transaction 5 issued | 17 381 | 17 361 |
| native returned | 18 157 | 18 047 |
| post-root complete | 18 951 | 19 003 |
| soft reboot dispatched | 18 966 | 19 020 |
| `post_root total_ms` | 858 | 859 |
| `native_ms` | 775 | 683 |

`readiness waited_ms` 226 against 122; `Thermal Status` 2 against 1 (SKIN 42.0
against 39.5). Both converged: `POST_EXEC=PASS … process=REPLACED` then
`post=BOOT_HEALTH_CONVERGED`, no incident, `phase=COMPLETE attempts=1`.

Note `WC h_us` 204 414 then 220 100 - the two highest on record - beside
near-baseline gate hashing. The two still do not move together, so the caution
recorded for `f8ccd848` stands: "degradation" is not one quantity.

### How far the chain is from running entirely inside the animation

`service.bootanim.exit` flips 0 -> 1 between 18 047 and 18 998 in **both** boots,
so the animation's exit flag is set at roughly 18.5 s while the soft reboot is
dispatched at 19 020 and, at `f8ccd848`'s measured 761 ms, the exec returns near
19.8 s. That leaves roughly **1.3 s** in which the lock screen is drawable.

**The owner saw it flash in this boot**, and that is the firm observation of the
pair. The first draft of this paragraph said "about 2.5-3.5 s before a lock
screen could be seen" by applying the collector's 3-4 s warning - which is about
the distance between `SAMSUNG ANIMATION ENDED` and the visibility instant - to
`service.bootanim.exit`. They are different markers and that transfer was
unjustified; it is the same conflation that produced the retracted exposure
figure for `b347f619`, made once more against a different pair of markers.

The `f8ccd848` reading of "no exposure" is therefore withdrawn as evidence. The
owner's report for that boot was explicitly uncertain ("I was not paying
attention"), so it was never an observation, and the measurement that appeared to
corroborate it rested on the transfer above. Both boots are consistent with a
brief flash; one of them was watched and had one.

So the stated end goal - the whole chain inside the animation - is not met, and
is about 500 ms short of the exit flag rather than comfortably inside it.

The remaining 500 ms, decomposed on `1cbfb001`:

| block | ms |
|---|---|
| job entered -> dispatched (readiness 122 of it) | 215 |
| dispatched -> transaction 5 | 365 |
| native | 686 |
| native returned -> post-root complete | **956** |
| post-root -> soft reboot dispatched | 17 |

The largest block is the post-root wait, of which 859 ms is ksud's own
`late_load::run()` - already decomposed for boot `b347f619` as 445 ms of
`insmod kernelsu.ko`, ~194 ms of per-module sepolicy and the rest handover, none
of it this repository's to cut.

And the runway is short at the other end: the job enters at 16 781 and
`NETWORKSTACK_READY` is first observed at 16 849, so the chain **cannot** start
earlier than the hop's own prerequisites, leaving about 1.7 s between first
possible start and the animation's exit flag. Closing the gap by starting
earlier is therefore bounded by networkstack, not by policy.

## The early window is a race between two variable quantities — boot `2f419930` (2026-12-24 16:35)

The owner reported "every boot is disarming Early Root; it cannot be a degraded
boot any more". Correct on both counts, and the arming is not what failed.

```text
EARLY_ROOT_LAST_REARM=ARMED  action=ACTION_SHUTDOWN  via=registered
state=EARLY_ROOT_ARMED  armed_boot_id=69b64fad  minimum_latency_ms=10000
EARLY_ROOT_TRIGGER_ENTERED  16730  sys_boot_completed=1  bootanim_exit=1
EARLY_ROOT_REFUSED          16750  detail=EARLY_ROOT_BOOT_ALREADY_COMPLETED
```

The shutdown re-arm worked, `via=registered` (so the runtime registration added
for the `ACTION_SHUTDOWN` restriction is delivering). What failed is the
**dispatch**, and correctly: the boot had already completed.

| boot | job entered (ms) | `/proc/boot_stat` bootcomplete | margin | result |
|---|---|---|---|---|
| `69b64fad` | **14 470** | - | - | PASS; whole chain done at 16 456, `bootanim_exit=0` throughout |
| `f8ccd848` | 16 655 | - | - | PASS |
| `1cbfb001` | 16 781 | 19 045 | **+2 264** | PASS |
| `2f419930` | 16 730 | **16 348** | **-382** | REFUSED |

Two variable quantities, and their ranges overlap: the persisted callback arrives
anywhere in 14 470-16 781 ms, and this firmware completes its boot anywhere in
16 348-19 045 ms. Nothing in the chain is degraded; the callback simply lost by
382 ms. Calling this a slow or degraded boot is the opposite of what happened -
**the boot was 2 697 ms faster** than the one before it.

`69b64fad` is worth naming separately: the callback arrived 2.3 s early, and the
entire chain - dispatch, hop, native, post-root, soft-reboot dispatch - completed
at 16 456 ms with `bootanim_exit=0` at every single step. The stated end goal has
therefore been met once, by the callback happening to arrive early, not by
anything the chain does.

### The refusal told the owner a fallback had the boot, and it did not

Both `PAST_WINDOW` and `BOOT_ALREADY_COMPLETED` ended "Auto Root's own trigger
covers this boot". `EarlyRootPolicy`'s Inputs carry `autoRootJournalRecord` -
what Auto Root DID - and **nothing about its opt-in**, so coverage was a claim the
code could not support. The same logcat carried:

```text
[DFR][AUTOROOT] no automatic attempt: OPTED_OUT
```

The owner had turned Auto Root off *because* Early Root was on, which that very
sentence encourages. So the boot got no root at all while the refusal reassured
him. Both claims are removed rather than fixed by threading the opt-in in: a
refusal states what it observed, and a consolation nobody verified is
absence-as-permission wearing a reassuring face. `tools/profile_binding_audit.py`
fails on the phrase in any shipped Java or Kotlin source.

### The two triggers together do not double-run

Worth stating because the removed sentence made the opposite arrangement look
sensible. `AutoRootPolicy` reads the Early Root journal and refuses when it names
the current boot and reached a phase:

```java
if (!PHASE_PREFLIGHT.equals(phase) || "1".equals(nativeStarted)) {
    return refuse("Early Integrated Root already reached phase " + phase
            + " in this boot; a hard reboot is the recovery boundary");
}
```

Boot `2f419930` wrote **no journal** (`cycle state=EARLY_ROOT_CYCLE_BOUND`,
`claim_elapsed_ms=-1`), because the dispatch refused before claiming an attempt.
Auto Root was therefore permitted in that boot and was opted out. Both triggers
enabled is the arrangement that survives a lost race; it is not a double run,
and the per-boot journal is what makes that true (AGENTS.md 3.11).

## Boot `81578ec8` (2026-12-24 17:46): a PASS that still showed ~3 s of lock screen

The chain ran and completed - `cycle CLAIMED`, `journal phase=COMPLETE`,
`attempts=1`, `native_started=1`, `ROOT_RESULT=SUCCESS`, SELinux Enforcing - and
the owner reported "boot ruim, quase 3 segundos de lockscreen". Both are true:
nothing refused, and the chain finished well past the animation.

| boundary | ms | note |
|---|---|---|
| `JOB_ENTERED` | 17 127 | **latest arrival on record** |
| `READINESS_PASS` | 17 257 | 130 ms |
| `BEFORE_NATIVE` | 17 624 | |
| `NATIVE_RETURNED` | 18 403 | native 779 ms; `TRIG ok i=1 t_ms=180 polls=0` |
| `/proc/boot_stat` bootcomplete | **19 004** | the window closes here |
| `LOCKED_BOOT_OBSERVED` | 19 404 | `bootanim_exit` already 1 |
| `POST_ROOT_COMPLETE` | 20 089 | |
| `CHAIN_SOFT_REBOOT` | 20 130 | **1 126 ms after boot completion** |

`GK gh_us=19570`, `WC h_us=197367`.

The loss decomposes into two independent parts, and the post-root half is the
larger: the callback arrived 346 ms later than `1cbfb001`'s, and the post-root
phase cost 730 ms more (1 686 ms against 956). `bootcomplete` itself was
unchanged (19 004 against 19 045), so the window did not move - the chain
arrived late into it.

### Where the post-root 1 546 ms went

Measured from ksud's own log, 17:46:54.951 (`command: LateLoad`) to 17:46:56.497
(`POST_ROOT_COMPLETE=PASS`). The app read `pending: stale boot_id` at .027 and
saw the record at .517, so it blocked for 1 490 ms of it.

| window | ms | step |
|---|---|---|
| .952 → 55.016 | 64 | KMI detection |
| 55.016 → .147 | 131 | ksuinit opens `/dev/kmsg` |
| **55.147 → .586** | **439** | **`init_module` alone** - see the correction below |
| 55.586 → .717 | 131 | to `DFR_KO_LOADED` |
| 55.717 → .736 | 19 | init mount-namespace switch |
| **55.736 → 56.070** | **334** | **`zygisksu` sepolicy** (`batch partially succeeded: 20/22`) |
| **56.070 → .266** | **196** | **`zygisk_lsposed` sepolicy** |
| 56.269 → .326+ | 57+ | `service.d`: `.zn_cleanup.sh`, `zygisksu`, `zygisk_lsposed` |
| → 56.497 | ~170 | tail to the published record |

So **~760 ms of the 1 546 is KernelSU module-lifecycle work**, 530 ms of it
sepolicy for two modules the owner installed.

#### The 439 ms is the kernel's, not the relocation's - a correction

This table first attributed the 439 ms to "insmod - kallsyms relocation +
`init_module`", and named the pinned 64-symbol offset table as its lever. **That
was wrong, and reading `ksuinit` is what corrected it.** In upstream
`userspace/ksuinit/src/lib.rs`, `load_module()` runs in this order:

1. read the `.ko`, parse the ELF, collect undefined symbols;
2. `for_each_kernel_symbols(...)` - the whole `/proc/kallsyms` pass, with an
   early exit once every symbol is resolved;
3. `open_kmsg_at_end()`, **which is where `log::info!("Reading kernel log from
   {path}")` is emitted**;
4. `init_module(&buffer, params)`.

The kmsg line therefore falls *after* the relocation and immediately *before*
the syscall. So the two windows read:

| window | ms | what it actually contains |
|---|---|---|
| "Loading kernelsu.ko for KMI" → "Reading kernel log" | **131** | `.ko` read, ELF parse, symbol collection **and the entire kallsyms pass** |
| "Reading kernel log" → "loaded successfully!" | **439** | **`init_module` on its own** |

None of `apply-v330-dfr-marker-binds-module.py`,
`apply-v330-secure-late-load.py` or `apply-v330-staged-daemon-hotfix.py`
references `open_kmsg_at_end`, `for_each_kernel_symbols` or that log line, so the
built binary keeps upstream's ordering and the reading holds for the shipped
ksud.

The consequence is the opposite of what was planned: **the 439 ms is the kernel's
own module loader, which no userspace change shortens**, and the pinned offset
table could address at most part of the 131 ms - from which the file read and the
ELF parse must still be subtracted. Attacking "the insmod" is not available. The
instrumentation keys were added before this was read; they now serve to confirm
the split on the device rather than to find it, which is still worth having (a
vendored ksuinit could differ from the upstream read above) but is no longer a
search for an optimisation.

The equivalent breakdown for `1cbfb001` is **not recoverable**: four `KernelSU`
lines survived in that archive's logcat, the buffer having rotated before
collection. Its 859 ms is the trace aggregate and nothing more, so which
sub-step inflated here is **unmeasured**. Do not read the table above as a
regression against a baseline; it is one sample, decomposed.

### Publishing the record earlier is refused by design, not by convenience

The obvious move - publish `POST_ROOT_COMPLETE` once the module is loaded and
the control channel verified, and let the module lifecycle finish afterwards -
is already answered in `apply-v330-staged-daemon-hotfix.py`:

> that marker is published only after EVERY stage - install, modules, mounts,
> boot-completed - has run. [...] Shortcutting to `dfr_complete_post_root()` on
> it would publish POST_ROOT_COMPLETE for a boot whose mounts and module
> lifecycle never happened, and the closeout cannot see that: it checks the
> control channel and SELinux, neither of which `finish_install` touches.

The record asserts "every stage ran", and the closeout cannot detect a module
stage that did not. Moving it earlier makes it assert what it cannot verify.

### What the arrival spread now costs, and the one lever taken

Five recorded arrivals: 14 470, 16 655, 16 730, 16 781, 17 127 ms - a 2 657 ms
spread. Boot completion: 16 348-19 045 ms. The ranges overlap, which is the
whole defect; `2f419930` lost by 382 ms and this boot won by 601 and still
finished 1 126 ms late.

`DfrEarlyRoot.arm()` now asks for `JobInfo.PRIORITY_HIGH`, guarded by
`SDK_INT >= 33` because minSdk is 32. 628 persisted jobs were registered at boot
on this device, which is the most likely home of the spread. **No boot has been
recorded with it**, so it is a hypothesis with a mechanism, not evidence:
promote nothing on it.

`setExpedited` is refused twice over and is not an option -
`JobInfo.enforceValidity()` throws "An expedited job cannot have a time delay"
on the minimum latency and "An expedited job cannot have a deadline" on the
override deadline, and both bounds are load-bearing. `DfrEarlyBootProbe`
deliberately keeps the default priority: it is an instrument whose series is
only comparable to itself, and it was never priority-matched to the dispatching
job anyway, carrying no deadline. Five audit guards hold all of this.

### The module lifecycle runs twice, and the first run is the slow one — MEASURED

`PostRootStatus`'s contract comment has long said the soft reboot "re-runs the
module lifecycle, observed" and posed the question whether deferring work past it
is worth anything. Boot `81578ec8` answers both, from the device:

| run | `zygisksu` sepolicy | `zygisk_lsposed` sepolicy | total |
|---|---|---|---|
| **1 - inside `late_load`, on the critical path** | 55.736→56.070 = **334 ms** | 56.070→56.266 = **196 ms** | **530 ms** |
| **2 - after the soft reboot, at `post-fs-data`** | 58.397→58.484 = **87 ms** | 58.484→58.574 = **90 ms** | **177 ms** |

Same two rule files, same device, same boot, 3x apart. And the second run is the
**more complete** one: it executes `zygisksu/post-fs-data.sh`, which run 1 does
not - run 1 reaches only `service.d` and the two `service.sh` scripts.

Why run 2 is faster is **unexplained**. Page cache is the obvious candidate and
is not evidence; do not record it as the cause.

#### What this does and does not license

It does not license uninstalling the modules. That was proposed here and the
owner refuted it in one line: the soft reboot exists to restart zygote and
*apply* those modules, so removing them removes the reason for the operation
whose cost we are trying to reduce. The 530 ms is the price of the thing the
soft reboot is for.

What it does raise is the opposite move - **defer the module stages in the
late-load run, since the soft reboot performs them anyway**. On this sample that
is ~530 ms of sepolicy plus ~57 ms of `service.d` off a critical path that
overshot boot completion by 1 126 ms, with Zygisk still applied by run 2, which
is the run that matters because zygote restarts there.

Three things stand between that reading and a change, and none of them is
settled here:

- **`POST_ROOT_COMPLETE` asserts that every stage ran.**
  `apply-v330-staged-daemon-hotfix.py` is explicit that the closeout checks the
  control channel and SELinux and therefore cannot see a module stage that did
  not happen. Deferring stages changes what the record asserts, so the record
  has to say the smaller thing honestly - not keep the old claim over a shorter
  run.
- **Nothing has established that the interval between late-load and the soft
  reboot needs no module sepolicy.** It plausibly does not; plausibly is not a
  measurement, and the failure shape would be a soft reboot that runs without a
  policy it needed.
- **One boot, one sample.** 530 ms and 177 ms are each a single observation.

So this is recorded as a measured answer to a question the code already asked,
and as the strongest remaining candidate for the post-root half - not as an
approved change. It belongs to RMGLabs-Payloads, not to this repository.

## Boot `e8146b67` (2026-12-24 18:37): first boot on `PRIORITY_HIGH`, ~3 s of lock screen

Build `2.0.46-dzif-ci.117` (CI run 117, head `ac38b39`, which contains
`17293fd`, so the dispatching job asked for `PRIORITY_HIGH`). Chain complete:
`cycle CLAIMED`, `journal phase=COMPLETE`, `attempts=1`, `native_started=1`,
`POST_ROOT_COMPLETE`, `transport_fix=kdp-cred-1`, SELinux Enforcing. The owner
reported ~3 s of lock screen.

Clock mapping: the restarted framework logged `LOCKED_BOOT_COMPLETED`
`elapsed_ms=37714` at wall 18:38:18.028, so ktime 0 = 18:37:40.314. Wall-clock
rows below are converted with that one anchor (a few ms of error).

| boundary | ktime ms | source |
|---|---|---|
| AMS ready | 15 272 | `enhanced_boot_stat` |
| `JOB_ENTERED` | **17 139** | trace — later than every prior arrival (14 470 – 17 127) |
| `NATIVE_RETURNED` | 18 330 | trace; native 615 ms, `TRIG ok i=0 t_ms=60` |
| `wm_boot_animation_done` | 18 635 | `enhanced_boot_stat` |
| firmware bootcomplete | 19 102 | `enhanced_boot_stat` |
| `POST_ROOT_COMPLETE` | 19 690 | trace; `pre_closeout_ms=1287`, app waited 1 315 |
| `CHAIN_SOFT_REBOOT` | 19 728 | trace |
| first receiver log line (`DFR_SU_STEP=OK`) | ~20 273 | logcat 18:38:00.587 |
| ksud `command: SoftReboot` | ~20 607 | logcat 18:38:00.921 |
| `EXEC_OUTCOME=RETURNED` | ~20 642 | logcat 18:38:00.956 |
| `zygisk_lsposed/emulated-soft-reboot.sh` exec | ~20 658 | logcat 18:38:00.972 |
| ksud `init_event: stop` (framework teardown) | ~21 123 | logcat 18:38:01.437 |

Readings, measured:

- **Arrival.** `PRIORITY_HIGH` did not produce an early callback in this boot.
  Relative to AMS ready the entry was 1 867 ms, against 2 042 and 1 968 in the
  earlier reference boots, so the absolute lateness here is mostly a late AMS
  ready. One boot; the prior spread already covers it. Nothing is promoted.
- **Post-root, 1 287 ms**, against 1 546 in `81578ec8`. Its run-1 module
  sepolicy timings are **not recoverable**: the main logcat buffer in this
  capture begins at 18:38:00.567, after the late-load run.
- **Run 2 module sepolicy, second sample:** `zygisksu` 01.724→01.811 = 87 ms,
  `zygisk_lsposed` 01.812→01.895 = 83 ms, **170 ms** total, against 177 ms in
  `81578ec8`. Two samples now agree for run 2. Run 1 still has one (530 ms), so
  the 3x gap is still not a property.
- **Dispatch to teardown, ~1 395 ms — not decomposed in any earlier record.**
  From `CHAIN_SOFT_REBOOT` to ksud's `stop`:
  - ~545 ms from the dispatch to the receiver's first log line (the broadcast
    hand-off and the first root transport). The main-buffer lines that would
    split it fell before 18:38:00.567 and are gone, and the soft-reboot trace
    is single-slot. **Unattributed.**
  - ~334 ms from that line to ksud's `SoftReboot` command: precheck/digest,
    the pre-exec boot-health record, the second transport.
  - ~516 ms inside ksud before `stop`, of which ≤ 465 ms lies between the exec
    of `zygisk_lsposed/emulated-soft-reboot.sh` and `stop`. Whether that script
    is the cost or only the last line before it has **not been read**.

What this changes about the plan, stated as a hypothesis: the deferral
candidate above attacks ≤ 530 ms of post-root; this interval is ~1.4 s and sits
on the same visible path, after the chain has finished. It has one sample and
its largest part is unattributed. The next step is to make it attributable — a
durable multi-phase timing record across the receiver, or a capture that keeps
those main-buffer lines — not to change it.

## Boot `93e2e678` (2026-12-24 19:59), and the dispatch that is now the critical path

Build `2.0.46-dzif-ci.122`, standing enablement, armed at shutdown of
`4b1124fe`. First archive from the filtered collector: 97 KB, 3 178 of 244 886
logcat lines kept. Complete chain, SELinux Enforcing, boot health converged after
the restart, no rollback. Auto Root is opted in: both of its triggers refused
with `Early Integrated Root already reached phase COMPLETE`, not `OPTED_OUT`.

| boundary | `93e2e678` | `e8146b67` |
|---|---|---|
| AMS ready | 14 825 | 15 272 |
| `JOB_ENTERED` | 16 945 | 17 139 |
| `BEFORE_NATIVE` | 17 545 | 17 714 |
| `wm_boot_animation_done` | 18 398 | 18 629 |
| firmware bootcomplete | 18 992 | 19 102 |
| `NATIVE_RETURNED` | 19 081 (native 1 535) | 18 330 (native 615) |
| `POST_ROOT_COMPLETE` | 19 208 (app waited 81) | 19 690 (app waited 1 315) |
| `CHAIN_SOFT_REBOOT` | 19 246 | 19 728 |
| restarted framework `boot_progress_start` | 21 894 | 22 421 |

Readings:

- **Native 1 535 ms is a poll quantum, and it did not delay the dispatch.**
  `TRIG ok i=0 t_ms=1060 polls=1`: the first fire claimed `/dev/df` but the
  helper marker was not yet present at 60 ms, so the loop entered its poll
  phase, which sleeps `kPollUs` twice (1 000 ms) per round (`exp.c`). Post-root
  reports `total_ms=1047` and completed at 19 208, which places ksud's start near
  18 161, about 616 ms after `BEFORE_NATIVE` - the same position as in boots
  whose native returned at ~600 ms. That placement is inferred from
  `total_ms`, not from a ksud log line (the main buffer begins at 20:00:12.7,
  after the restart). If it holds, the native return was not on the critical
  path: BEFORE_NATIVE to POST_ROOT_COMPLETE was 1 663 ms here against 1 976 and
  1 733 (`4b1124fe`).
- **Arrival on `PRIORITY_HIGH`, three samples: 17 139, 18 873 (`4b1124fe`),
  16 945.** All three sit at or above the top of the earlier range
  (14 470 - 17 127). No sign of an improvement. Not conclusive either way.
- **A collection-independent exposure bound.** The two `boot_progress_start` and
  `wm_boot_animation_done` events survive in the events buffer when the main
  buffer has rotated. Restarted-framework start minus first animation end:
  **3 496 ms** here, **3 792 ms** in `e8146b67`. Dispatch to restarted
  `boot_progress_start`: 2 648 and 2 693 ms - stable across the two boots, and
  larger than everything before it in either.
- **The early boot-health read §3.6.2 called owed.** Pre-exec read at
  19 391 ms: `init.svc.bootchecker=running`, `init.svc.bootchecker-bootc` absent,
  `dev.platform_bootcomplete` absent. Post: both stopped, both flags seen,
  converged. One clean early dispatch with the watchdog live; it says nothing
  about a run that rolls back.
- **The dispatch interval is still not decomposed.** Collected at 116 s, the
  main buffer had again rotated past it. A collector cannot recover it reliably;
  only a durable per-phase record written by the receiver can.

## Boot `a982437d` (2026-12-24 20:12, cold device): the early job never ran

Shutdown re-arm of `93e2e678` wrote `EARLY_ROOT_ARMED` with
`schedule_result=1` at wall 01:12:31.6Z; this boot started about 01:12:45Z. The
boot was the fastest on record (cold: AMS ready 12 212, animation end 15 634,
firmware bootcomplete 15 846). No `EARLY_ROOT_JOB_ENTERED` was ever written. The
locked-boot trigger arrived at 16 643, found `sys.boot_completed=1`, and refused
`EARLY_ROOT_BOOT_ALREADY_COMPLETED` (cycle `BOUND`, `claim_elapsed_ms=-1`). Auto
Root then rooted the boot: post-root `total_ms=582`, against 1 047 – 1 546 in
the warm boots. At collection (35.9 s) the scheduler held **no** registered job
block for this package.

What is not known: whether the job was never restored or was restored and
removed. The filtered capture kept no scheduler lines. Read from AOSP: `JobStore`
persists asynchronously, `JOB_PERSIST_DELAY = 2000L` after the schedule call,
and `JobSchedulerService` has no shutdown flush. A re-arm whose `system_server`
dies within 2 s of `schedule()` would therefore never reach disk. That fits this
boot and is **a candidate, not a finding**: the Samsung build was not read, and
the earlier shutdown re-arms that did run are not timed against it. The
collector now archives the on-disk job store, `PersistStats` and the scheduler's
lines for this package, so the next such boot can tell the two apart.

Even on time, the structure would not have fitted. AMS ready to dispatch measured
4 421 ms (`93e2e678`) and 4 456 ms (`e8146b67`), against an AMS-to-animation-end
window of 3 422 ms here.

### 2026-12-25: the shutdown re-arm now waits for the job store (owner decision)

The owner approved one change for the a982437d candidate: after an ARMED
shutdown re-arm, `DfrBootReceiver.awaitJobPersisted` holds the shutdown
broadcast, at most `EarlyRootPolicy.PERSIST_WAIT_BUDGET_MS` = 3 000 ms, until the
arming's 128-bit generation appears in a `/data/system/job/jobs*.xml` file.
The re-arm stays at shutdown (§3.11). No gate changed.

Grounds, read from AOSP source:

- `JobStore.JOB_PERSIST_DELAY = 2000L`: `schedule()` only posts the write, on
  `IoThread`, 2 s later. `JobSchedulerService` has no shutdown flush.
- `ShutdownThread` sends `ACTION_SHUTDOWN` with a completion callback and waits
  `MAX_BROADCAST_TIME` = 10 000 ms for it before `am.shutdown()`. A receiver that
  returns at once lets the shutdown continue inside the 2 s window.

Not established. The Samsung build is unread, and the mechanism is a candidate
for a982437d, not a finding. The re-arm record now carries
`persist=CONFIRMED|UNCONFIRMED|UNCHECKABLE` and `persist_wait_ms`, so every
shutdown measures it:

| reading after the next boot | meaning |
|---|---|
| `CONFIRMED`, `persist_wait_ms` ≈ 2 000, early run happened | the delay is real and the wait covered it |
| `CONFIRMED` and still no early run | the job reached disk; the loss is elsewhere (restore or removal at boot) |
| `UNCONFIRMED`, early run happened | the detector is wrong (store format does not carry extras as plain bytes); the record is not evidence |
| `UNCONFIRMED`, no early run | consistent with a write that never landed within 3 s |

Cost: up to 3 s of shutdown, on system_server's main looper, only when the
re-arm armed. The job store writes on `IoThread`, so this wait cannot block the
write it waits for.

### Boot 36e94b66 (2026-12-24): first boot after the persistence wait

- Shutdown re-arm of boot 08293447: `outcome=ARMED persist=CONFIRMED
  persist_wait_ms=1643`. The job store write landed 1.6 s after the arm.
- The early job ran: entered 46 398, native 47 006 -> 47 549, post-root 48 535,
  soft reboot dispatched 48 547, SELinux Enforcing, journal COMPLETE.
- The whole boot was ~27 s late: `mount_all /vendor/etc/fstab.qcom --late`
  (the /data mount) took 27 823 ms against 701-937 ms in the three earlier
  captures. Cause not recorded: the collector dropped vold's fsck lines. Fixed
  in the collector (fsck/libfs_mgr lines, boot reason properties, DropBox
  SYSTEM_FSCK/LAST_KMSG listing in 31_boot_reason.txt).

Chain position against the boot animation, three early runs:

| boot | ams_ready | job entered | sf_stop_bootanim | dispatch | dispatch - anim end |
|---|---|---|---|---|---|
| e8146b67 | 15 265 | 17 139 | 18 627 | 19 728 | +1 101 |
| 93e2e678 | 14 819 | 16 945 | 18 391 | 19 246 | +855 |
| 36e94b66 | 44 592 | 46 398 | 47 982 | 48 547 | +565 |

The job arrives 1.8-2.1 s after AMS ready and 1.4-1.6 s before the animation
ends in all three, including the 27 s late boot. Job to dispatch is 2.1-2.6 s
and dispatch to framework teardown about 1.4 s, so the lock screen is visible
for roughly 2-2.5 s. In all three boots the native step had already returned
(root available) BEFORE the animation ended.

### 2026-12-25: holding the boot animation across the teardown (owner decision)

The owner authorised holding the boot animation, on the stated premise that it
"will not cause a block", and then required that premise be checked against
Samsung's bootchecker rather than assumed - the third question an earlier draft
of this change had not asked.

**What was read, in AOSP source, before the code was written:**

`WindowManagerService.performEnableScreen()` runs, in this order: set
`service.bootanim.exit=1` if `!mBootAnimationStopped`; return early while
`checkBootAnimationCompleteLocked()` sees `init.svc.bootanim == running`
(re-posting every 50 ms); then `mActivityManager.bootAnimationComplete()`.
`ActivityManagerService.bootAnimationComplete()` reaches `finishBooting()`,
which sets `sys.boot_completed=1` AND `dev.bootcomplete=1`.

So a running boot animation **does** hold back `dev.bootcomplete`, which is the
property §3.6.2 records Samsung's `dev.platform_bootcomplete` restore as being
keyed on - the region of the two unexplained
`reboot,rollback_staged_install(bootchecker_timeout)` reboots. The premise was
not free.

**Why the hold does not sit on it:** the restarted framework's `system_server`
is a new process with `mBootAnimationStopped == false`, so its first
`performEnableScreen` sets the exit property itself *before* it checks. The hold
is therefore cleared by the restarted framework, not waited out, and what
remains between that write and `finishBooting()` is the service's own exit
latency - one 50 ms poll in `BootAnimation.cpp`'s `checkExit()` plus teardown -
which every ordinary boot on this device already pays.

**Not established:** that Samsung's WMS matches AOSP here, and that a restarted
framework which never reaches `performEnableScreen` is survivable. The second is
not, hold or no hold: a framework that never declares boot complete is the
rollback condition itself. What the hold adds in that case is that the failure
is hidden behind an animation for 45 s instead of behind a lock screen, and the
trace says which happened.

The 45 s watchdog is armed in the same shell **before** the hold and detached
with `setsid`, so the teardown cannot take it. Its real case is the teardown
that never happens: the old framework has `mDisplayEnabled == true`, so
`performEnableScreen` returns at its first line and nothing would clear the flag
again. That boot also never restarted zygote, so bootchecker has nothing
pending.

No verdict refuses anything, and `releaseBootAnimation` takes the hold down at
once on a policy refusal or an exec that returns.

### The soft-reboot phase record, reinstated

Withdrawn on the strength of the three-boot table above and reinstated the same
day, correctly: the trace is single-slot, so only `phase=EXEC_RETURNED` survives
a dispatch, and dispatch-to-restart - the exact interval the hold changes - had
nothing decomposing it. `/data/system/dfreroot-softreboot-timing` carries
`sent_ms`, `received_ms`, `thread_ms`, `transport_ready_ms`,
`probe_returned_ms`, `bootanim_hold_start_ms`, `bootanim_hold_done_ms`,
`claimed_ms`, `exec_start_ms`, `exec_returned_ms`.

It is telemetry and must stay telemetry: it refuses nothing, its write failure
is logged and dropped, and `tools/profile_binding_audit.py` fails if any policy
file reads it. The trace keeps the power to refuse; a measurement does not get
it.

### Reading note on boot 36e94b66

That boot's `/data` mount took 27.8 s, so every absolute timestamp in it is
shifted. It is evidence that the job fired after a CONFIRMED persistence and
evidence about the chain's own internal intervals. It is **not** a sample for
the boot-animation question, whose quantity is the gap between the scheduler's
hand-off and `sf_stop_bootanim`, and whose other two samples come from ordinary
boots.

### Boot 92038a97 (2026-12-24): the hold works, and its release defeated it

First physical run of the boot-animation hold and of the phase record.

**The hold itself: PASS.** `BOOTANIM_HOLD=HELD rc=0`. SELinux Enforcing did not
refuse `setprop service.bootanim.exit 0` or `setprop ctl.start bootanim` from
the chain's own root shell, which was the open question.

**The defect, measured rather than reasoned.** The release ran 252 ms later:

```
22:14:32.841 BOOTANIM_HOLD=HELD rc=0
22:14:33.093 BOOTANIM_RELEASE=DONE (exec returned rc=0)
```

ksud daemonises, returns 0 and tears userspace down **afterwards**, so rc=0 is
the successful dispatch, not evidence that the teardown did not happen. The
first draft released on every exec return, on the premise that a surviving
process means no teardown. The animation was therefore taken down immediately
before the teardown it existed to cover: net effect zero. Fixed to release only
on `rc != 0`, with an audit guard naming this boot.

**What the hold would have covered**, from this boot's own clocks:

| event | elapsed ms |
|---|---|
| job entered | 15 465 |
| native returned | 16 913 |
| `sf_stop_bootanim` (first boot) | 16 939 |
| post-root complete | 18 206 |
| hold taken | 19 247 |
| exec | 19 260 |
| restarted `boot_progress_start` | 20 964 |
| restarted `boot_progress_enable_screen` | 33 341 |
| restarted `sf_stop_bootanim` | 36 572 |

19 247 -> 36 572 is 17.3 s with nothing of ours on screen. That is the interval
the hold covers once it is not released, and it is far longer than the 2-2.5 s
the three earlier boots suggested: this boot's restart took 15.6 s from
`boot_progress_start` to the restarted animation being dismissed.

The 45 s watchdog therefore has 2.6x the observed need, not the 20x the earlier
table implied. One sample.

**Also in this capture, and unexplained:** `sys.rescue_boot_count=2` and
`crashrecovery.rescue_boot_count=2`. The collector first read these in this
boot, so there is no baseline and nothing here says when they were incremented.
No RescueParty or rollback line appears in this boot's log,
`post_crash_recovery_seen=0`, and `dumpsys dropbox` lists only `_RP` (ordinary
reboot) entries with one `SYSTEM_FSCK` at 20:54:30 - which is the 27.8 s mount
of boot 36e94b66, now attributed. Watch the counters across the next boots
before reading anything into them.

### Boot a0c89bba (2026-12-25): the hold survives the teardown — PASS

Second physical run, with the release restricted to a failed exec.

```
10:03:01.806  BOOTANIM_HOLD=HELD rc=0
```

and no `BOOTANIM_RELEASE` anywhere in the log; the trace's last phase is
`EXEC_RETURNED rc=0`. The hold outlived the teardown, which is what boot
92038a97 proved it had to do.

| event | elapsed ms |
|---|---|
| job entered | 14 615 |
| native returned | 15 857 |
| `sf_stop_bootanim` (first boot) | 15 886 |
| post-root complete | 17 204 |
| chain dispatched | 17 220 |
| probe returned / hold issued | 17 658 |
| hold verified | 18 254 |
| exec | 18 260 |
| restarted `boot_progress_start` | 20 028 |
| restarted `boot_progress_ams_ready` | 28 892 |
| restarted `boot_progress_enable_screen` | 32 134 |
| restarted `sf_stop_bootanim` | 34 541 |

**What changed, measured:** the uncovered window went from 15 886 -> 34 541
(18.7 s, boot 92038a97's shape) to 15 886 -> ~17 700 (about 1.8 s). The
`setprop` pair runs at the start of the hold command; the 596 ms between
`bootanim_hold_start_ms` and `bootanim_hold_done_ms` is mostly the deliberate
`sleep 0.4` before reading `init.svc.bootanim` back, which is verification, not
hold latency.

**The residual 1.8 s is structural.** The first animation ends at 15 886 and
root does not exist until `NATIVE_RETURNED` at 15 857 / `POST_ROOT_COMPLETE` at
17 204, so nothing can hold the animation before it ends. Moving the hold into
the early service would buy ~0.5 s at the price of a second grant.

**The bootchecker region, as read after the fact:** `post_dev_bootcomplete=1`,
`post_dev_platform_bootcomplete=1`, `post_crash_recovery_seen=0`, no
RescueParty or rollback line, and `enable_screen -> sf_stop_bootanim` in the
restarted boot is 2 407 ms against 3 231 ms in boot 92038a97, which had no hold
to clear. The hold did not measurably delay the restarted framework's
boot-complete handshake, which is what the AOSP reading predicted. Two samples,
one each side.

`sys.rescue_boot_count` and `crashrecovery.rescue_boot_count` both still read 2,
unchanged from boot 92038a97, so neither of these runs incremented them.

### 2026-12-25, same day: the hold is REMOVED. The premise was wrong.

The owner described what the screen actually did - full Samsung animation, lock
screen, back to the Samsung animation from the start, lock screen again,
animation again - and the `BootAnimation` lines in the two captures say why.
They were in the archive the whole time and the earlier entries in this file
reasoned from `sf_stop_bootanim` timestamps without reading them. That tag is
written by `SurfaceFlinger::bootFinished()` whether or not an animation was
running, so it never said what was on screen.

Boot a0c89bba, three `bootanimation` processes:

| pid | from | to | what it is |
|---|---|---|---|
| 2556 | boot | 10:02:59.393 | the boot's own animation; WMS set exit=1 |
| 6186 | 10:03:01.506 | 10:03:02.468 | OUR hold. Killed by `SurfaceFlinger died, exiting...` |
| 6784 | 10:03:03.352 | 10:03:18.045 | the RESTARTED framework's own animation |

Three findings, each fatal to the approach on its own:

1. **The teardown kills SurfaceFlinger.** `D BootAnimation: SurfaceFlinger
   died, exiting...` - so no boot animation can span the restart. Continuity
   across the teardown is impossible through this mechanism, whatever is held
   and whenever.
2. **The restart already has its own animation.** pid 6784 covers
   10:03:03.352 -> 10:03:18.045 unaided, and pid 6801 did the same in boot
   92038a97 before any of this existed. There was never a 17 s lock screen
   during the restart; that number came from reading `sf_stop_bootanim` as if it
   proved an animation.
3. **There is no root while the animations that matter are playing.** The
   owner's own point, and the measurement agrees: the first animation exits at
   15 886 ms and `NATIVE_RETURNED` is 15 857 ms - 29 ms earlier, with no root
   shell for another 1.8 s. Nothing can hold an animation that has already
   exited, and winning the race against WMS's `exit=1` would need a root shell
   before the animation's next poll.

**What the hold actually did:** replaced ~1 s of the gap with a third animation
cycle restarted from frame 0 and then killed, which is the flicker the owner
saw. The animation cannot be resumed; `ctl.start bootanim` always begins at
`bootsamsung.qmg` (MAIN) and there is no way to select a later part - the
service plays MAIN then `bootsamsungloop.qmg` (LOOP) on its own.

**The real window, now correctly measured.** Boot 92038a97, with no effective
hold: the first animation ends at 16 939 and the restart's animation starts at
~20 752. That is **3.8 s**, and it is the whole of what the owner sees. Its
composition: post-root 1.35 s (ksud's own `total_ms`), dispatch to exec 1.04 s
(transport prepare 0.44 s, batched grant, claim), then SurfaceFlinger's death
and the restart reaching its animation ~0.9 s later. Removing the hold also
removes its 0.6 s.

So the lever is the chain's own latency between `NATIVE_RETURNED` and the
teardown, not the animation. `BootAnimationHold` is deleted and
`tools/profile_binding_audit.py` fails if a shipped source writes
`service.bootanim.exit` or starts the service again - reading the animation's
state stays allowed, because that is a pre-existing gate at the point of no
return. The phase record stays: it is what measures the 3.8 s.

### 2026-12-25: the hold, rebuilt from the owner's observation

The removal above was right about the first attempt and wrong about what to do
next. Three things arrived after it, two from the owner and one from reading
the primary sources, and together they name a different mechanism.

**1. The review of the removal.** `D BootAnimation: SurfaceFlinger died,
exiting...` is BootAnimation reporting a LOST CONNECTION; it does not prove
SurfaceFlinger died. The conclusion survives for another reason, read in
`system/core/toolbox/start.cpp`:

```c
static void ControlDefaultServices(bool start) {
    std::vector<std::string> services = {
        "netd", "surfaceflinger", "audioserver", "zygote",
    };
```

A bare `stop` stops those four BY NAME, plus `zygote_secondary` unless
`ro.zygote` is single-arch. `surfaceflinger.rc` is `class core animation`, not
`main`, so a class-based reading would have concluded the opposite. The shipped
daemon uses the bare form: strings in
`ksud-pa3q-S938BXXUCDZIF-OWO-managerless-review-v3.3.0`
(sha256 95b2cc36...81d8a5) are `emulating soft_reboot!emulated-soft-reboot`,
`stop failed`, `post-fs-data`, `start failed`, `930s`, `timeout`.

**2. The owner's report, which is the mechanism.** On the rare boots where
post-root finished BEFORE the boot's own animation exited, the screen froze on
the frame it was showing, stayed frozen through the teardown, and the lock
screen then appeared exactly once. Nothing held it. When SurfaceFlinger stops
composing, the panel keeps scanning out the last frame it was given - which is
also why a crashed SurfaceFlinger shows a frozen screen rather than a black one.

So the frozen frame is whatever was last composed, and the single variable that
separates "one lock screen" from the cycle the owner saw is whether the teardown
begins before the running animation exits. In boot a0c89bba that deadline was
15 886 ms. `NATIVE_RETURNED` was 15 857 ms - 29 ms inside it - and the teardown
began at 18 260 ms, 2.4 s outside.

**3. Where "Powered by Android" comes from does not have to be found for
this.** Three captures load only `/system/media/bootsamsung.qmg` (MAIN) and
`bootsamsungloop.qmg` (LOOP), with a hole at animation type (1); a hole in an
enum is not evidence of a resource. Whatever draws that screen draws it before
the teardown, and the frozen frame is whatever was last composed, so the lever
is the same either way. `tools/earlyroot_collect_timeline.sh` now archives
`32_bootanim_assets.txt` (the `.qmg` listing and the bootanim properties) so the
question is answered from the device rather than argued.

**The correction, and why it is not the removed hold under another name.** AOSP
policy, `system/sepolicy/private`:

```
service.bootanim.exit   u:object_r:bootanim_system_prop:s0 exact int
ctl.bootanim            u:object_r:ctl_bootanim_prop:s0
system_server.te:   set_prop(system_server, bootanim_system_prop)
surfaceflinger.te:  set_prop(surfaceflinger, ctl_bootanim_prop)
```

This app declares `android:process="system"`, so it may write
`service.bootanim.exit` itself - no root, no shell, no `ctl.start`. It may NOT
write `ctl.bootanim`: starting the service is SurfaceFlinger's. The removed
version did exactly the half policy does not grant, which is why it needed a
root shell and why it replayed the intro from frame 0.

`BootAnimationFreezeController` therefore keeps the animation that is ALREADY
running alive, from `DfrEarlyRootService` at dispatch - before the readiness
sweep and before the policy, because the hold has to precede the thing it holds.
The write repeats every 300 ms: WindowManagerService's own write of 1 lands
AFTER the hold begins (15.9 s against a 14.8 s dispatch), and Samsung's
BootAnimation re-reads the property about every 840 ms, so a single write would
be overwritten.

**What it costs, stated here rather than discovered later.** WMS will not call
`bootAnimationComplete()` while `init.svc.bootanim` is running, and that call is
what reaches `finishBooting()`, which sets `sys.boot_completed` AND
`dev.bootcomplete`. While the hold is up this boot has not completed as far as
the firmware is concerned - the region 3.6.2 describes, where this device has
two unexplained `rollback_staged_install(bootchecker_timeout)` reboots. Three
properties bound it, and none of them is an argument that it is safe:

1. 40 s ceiling in the holding process;
2. every path that does not dispatch the teardown releases it, in a `finally`,
   with the same root-free write - so unlike the removed version's release it
   cannot fail for want of a root shell;
3. the holder IS `system_server`, so its death restarts the framework and the
   new WMS writes 1 itself. No state leaves the animation up forever.

It also means Auto Root cannot fire while a hold is up, since `AutoRootPolicy`
requires `sys.boot_completed`. That is correct rather than incidental: the hold
only exists on a boot where the early path is running, and if the early path
refuses, the release restores the ordinary boot and Auto Root's own trigger with
it.

**The precedent, and its exact weight.** The owner's rare good boots already
tore userspace down before this boot completed, and none of them rolled back.
That is precedent on this device for the state the hold creates. It is not
proof: those runs held nothing and were short, and the two rollbacks have no
established cause. The hold is cosmetic by construction -
`tools/profile_binding_audit.py` fails if any policy consumes it - so a run is
never permitted or refused by it.

**What the next boot should show if this is right:** one lock screen;
`BOOTANIM_HOLD HELD` in the soft-reboot trace followed by no `BOOTANIM_RELEASE`;
a single `Bootanim service is started` before the teardown and one after it from
the restarted framework; and `post_dev_bootcomplete=1` once the restart settles.
A `BOOTANIM_HOLD NOT_HELD` means Samsung's policy is narrower than AOSP's for
this property, and the boot proceeds exactly as it did before the change.

### Boot 301262fe (2026-12-25, 11:19): the hold never ran, and 13 ms is why

Build `2.0.46-dzif-ci.132` = commit 3ed9a37, the build that introduced the hold.
The owner reported "não rodou". The early path did run; it refused, twice, and
the hold never executed at all.

```
11:20:02.268  BootAnimation: service.bootanim.exit = 0
11:20:02.299  BootAnimation: service.bootanim.exit = 1      <- WMS enabled the screen
11:20:02.331  DFReroot: REFUSED EARLY_ROOT_BOOTANIM_ALREADY_EXITED ... at 14s
11:20:02.344  sf_stop_bootanim: 14873
11:20:03.449  DFReroot: REFUSED EARLY_ROOT_BOOT_ALREADY_COMPLETED ... at 15s
```

No `[DFR][BOOTANIM]` line anywhere in the capture, and the filter matches the
`DFReroot` tag, so it was not a filtering artefact.

**Two defects, and the first is mine.** The hold was the first thing
`DfrEarlyRootService.drive()` did - but `DfrEarlyRootDispatch` evaluates
`EarlyRootPolicy.evaluateBeforeReadiness` and returns on a refusal BEFORE the
service is started. So on any boot where the animation had already exited, the
one thing that would have kept it alive was downstream of the gate that refuses
because it exited. The hold is now the first statement of `gateAndDispatch`,
ahead of every gate, with the release handed over at `startService`:
the dispatch releases when it refuses, the service when the chain does not reach
the teardown, the restarted framework's WMS when it does.
`tools/profile_binding_audit.py` fails if the hold moves back behind any gate.

**And it may only ever keep an animation, never claim one.**
`EarlyRootEnv.bootanimState()` read `service.bootanim.exit` alone - the property
`BootAnimationFreezeController` now writes. After a hold, that reading would
have answered RUNNING from this app's own output. This boot shows the exact
shape it would have misread: `service.bootanim.exit=1` with
`init.svc.bootanim=stopped`, because a write of 0 does not bring back a process
that has exited. `bootanimState()` now reads `init.svc.bootanim` too, and either
reading can only REMOVE the running verdict. The hold is taken only when that
composite still says RUNNING.

**The timing, which no code change fixes.** The callback arrived at 14 860 ms
and the animation was gone at 14 873 ms. Thirteen milliseconds. Against boot
a0c89bba, where the dispatch was at 14 765 ms and the animation exited at
15 886 ms, the comparison is:

| boot | callback | animation exits | margin |
|---|---|---|---|
| a0c89bba | 14 765 ms | 15 886 ms | 1 121 ms |
| 301262fe | 14 860 ms | 14 873 ms | **13 ms** |

The callback is pinned at about 14.8 s - that is when JobSchedulerService first
runs any job, not a latency this repository chose; the stored minimum latency is
already consumed by the time off. What varies is when WindowManagerService
enables the screen, and that moved by a full second between two boots of the
same build. So the hold as it stands wins on a slow boot and loses on a fast
one, which is not determinism.

Closing that needs a hook earlier than JobScheduler, and the only candidate in
this process is a `directBootAware` ContentProvider declared
`android:process="system"`: `ActivityManagerService.installSystemProviders()`
instantiates those inside `system_server` well before jobs run. That is a
permanent component and it would hold `dev.bootcomplete` back for several
seconds longer than the current 3 - deeper into the bootchecker region 3.6.2
describes, where this device's two unexplained rollbacks live. It is the
owner's decision, not an agent's, and it is not in this change.

**Unrelated readings from the same capture**, recorded because they are cheap
and this file is where they belong: `/system/media` holds exactly
`bootsamsung.qmg`, `bootsamsungloop.qmg` and `shutdown.qmg` - no third boot
resource, so the screen the owner calls "Powered by Android" is drawn by the
same animation; `ro.product.bootanim.file`, `ro.bootanim.quiescent.enabled` and
`persist.sys.bootanim.type` are all unset. `sys.rescue_boot_count` reads 1 with
`sys.prev.rescue_boot_count=0`, where boots 92038a97 and a0c89bba both read 2 -
so the counter moved DOWN between captures and whatever it tracks is not a
monotonic incident count. `dev.boot_count=0`. No rollback and no panic record in
this boot.

### Boot 782db5bc (2026-12-25, 11:39): the hold works, and loses by 299 ms

Build `ci.133` = commit 16e5e12, the hold moved into the dispatch. The owner:
"Rodou mas a lock screen apareceu por meio segundo."

The chain ran, and it was the fastest recorded: `EARLY_ROOT_DISPATCHED` 14 744,
`NATIVE_RETURNED` 15 264, `POST_ROOT_COMPLETE` 16 189 (`wait_ms=888`),
`exec_start` 16 360, `exec_returned` 16 473. Dispatch to teardown: **1.6 s**.

Three facts about the hold, and each one is a defect it exposed.

**1. Samsung's policy allows the write.** `[DFR][BOOTANIM] HOLD=HELD` at
11:39:09.271, read back as 0 from `u:r:system_server:s0` with no root. That
question is settled: this app can hold the animation.

**2. The 300 ms rewrite loses the race, by almost exactly its own period.**

```
11:39:09.271  DFReroot: [DFR][BOOTANIM] HOLD=HELD
11:39:09.570  BootAnimation: service.bootanim.exit = 1      <- 299 ms later
11:39:09.612  sf_stop_bootanim: 15026
```

WindowManagerService writes 1 once, from this same process, and AOSP's
BootAnimation re-reads at up to `MAX_CHECK_EXIT_INTERVAL_US` = 50 ms. A rewrite
period above that loses by construction; the ~840 ms figure the first version was
sized against is Samsung's LOGGING cadence, not its check interval. The race is
now won by `SystemProperties.addChangeCallback`, which fires on the write itself
and clears it within about a millisecond, with the periodic rewrite dropped to
25 ms as a backstop for a callback that never registers.

**3. A refusing dispatch ended an animation the boot still wanted, and ended
another dispatch's hold.** Two separate defects in one line each:

```
11:39:10.668  [DFR][BOOTANIM] not holding: bootanim_state=BOOTANIM_EXITED
11:39:10.671  [DFR][BOOTANIM] RELEASE (the dispatch refused) elapsed_ms=1402 writes=6
```

The second dispatch declined to hold - correctly - and then released the FIRST
one's hold, reporting its 1 402 ms and 6 writes as its own. [hold] now returns a
token and [release] ignores a caller that does not hold it.

And in the restarted boot:

```
11:39:20.646  [DFR][BOOTANIM] HOLD=HELD
11:39:20.654  [DFR][BOOTANIM] RELEASE (the dispatch refused) elapsed_ms=8 writes=2
11:39:20.659  BootAnimation: service.bootanim.exit = 1
11:39:21.676  sf_stop_bootanim: 27089
```

A third dispatch held for 8 ms, refused, and its release wrote 1 - and the
animation read that 1 and exited 5 ms later. The hold's own read-back had been
0, so WMS had not asked for the exit at all: the release ENDED it. The restarted
boot's animation ran 8.7 s against the ~15 s it ran in boot a0c89bba, and
`sf_stop_bootanim` followed immediately, so this write is what completed that
boot rather than WMS deciding it was ready.

So a release now restores rather than decides: it writes 1 only if a write of 1
was observed and cleared while the hold was up - which is exactly "the boot asked
for the exit" - and otherwise leaves the property at 0, where the boot had it.
`BootAnimationFreeze.releaseValue` is that one line, with its negative case
tested.

**What the owner saw.** The animation left at 15 026 ms and SurfaceFlinger went
down with the teardown at about 16 400 ms, so the lock screen was live for
roughly 1.4 s and then frozen until the restarted boot's animation at 17 400 ms.
With the callback in place that window is the one thing left between the hold
and the teardown, and in this boot the hold was taken 284 ms before WMS's write:
the margin now needed is the callback's latency, not 300 ms.

### 2026-12-25: the hold's risk claim is RETRACTED, and the captures say worse

The PR #108 session reviewed the three entries above. One of its objections
lands on a claim this file made in its own words, so the retraction goes here
rather than in a reply.

**What was claimed:** "The owner's rare good boots already tore userspace down
before this boot completed, and none of them rolled back. That is precedent on
this device for the state the hold creates."

**Why it is wrong, by this repository's own rule.** AGENTS.md 3.6.2 rejects that
shape of argument nominally: *"A non-deterministic failure is free to take the
hypothesised branch only on the runs where it fails, and two clean runs cannot
see that."* Neither of this device's two
`rollback_staged_install(bootchecker_timeout)` reboots has a post-restart
property record, so no sample says what happened during a boot that went on to
roll back. N clean runs of a non-deterministic failure are not evidence of
safety, and the entry even cited 3.6.2 while making the move 3.6.2 forbids.

**And the good boots are not a sample at all.** They were described by the owner
from memory; no capture exists for any of them. A recollection is not a record,
and calling it precedent put weight on the one kind of evidence this repository
refuses.

**The captures make it worse, not better, and this is the part neither side had
stated.** Every boot that has reached the teardown did so with the boot
ALREADY COMPLETE:

| boot | `sys_boot_completed` at post-root | exec |
|---|---|---|
| 92038a97 | 1 at 18 206 ms | ~18 400 ms |
| a0c89bba | 1 at 17 204 ms | 18 260 ms |
| 782db5bc | 1 at 15 264 ms | 16 360 ms |

A working hold inverts exactly that. It prevents `performEnableScreen` from
reaching `finishBooting`, so `sys.boot_completed` stays 0, `dev.bootcomplete`
never becomes 1 even once in that boot, and Samsung's rule that restores
`dev.platform_bootcomplete` - keyed on `dev.bootcomplete=1` - never fires. So the
hold does not extend a state this device has been measured in. **It creates one
with zero samples**, and it is in the region of the two unexplained rollbacks.

That also corrects the review's one soft point, in the direction that is worse
for the hold: it judged the ~1.6 s version a small marginal change because "the
chain already does this today". The chain does not. Today the boot completes
first, in every captured boot.

**What this does and does not change.** The hold stays in the tree, bounded and
released on every path, because it is the only mechanism found that can put the
animation rather than the lock screen on the panel when SurfaceFlinger goes
down, and because disabling a mechanism is not the same decision as not having
shipped it. What changes is the claim attached to it: there is no precedent for
the state it creates, the exposure is the whole interval from the hold to the
teardown, and whether that is acceptable is the owner's decision made in the
open - not something this file may call bounded-therefore-fine. A dispatch taken
earlier than the current ~14.8 s, which would multiply that interval, is
explicitly out until the reading AGENTS.md 3.6.2 records as owed - the two
`init.svc.*` properties read directly, early in a boot - has actually been paid.

**Three further corrections from the same review, each verified here:**

1. **The frozen frame is an effect, not an established mechanism.** "The panel
   retains the last composed frame" and "everything stopped drawing and nobody
   reprogrammed the display" produce the same observation and differ exactly
   where this mechanism operates: under the second, *which* frame freezes may
   not be a variable anyone controls. The confounder is concrete - the compositor
   was BootAnimation itself, and its own log says `SurfaceFlinger died, exiting`,
   so its surface goes away too. The reading that separates them is a DRM
   modeset or blank in the kernel log around the teardown, and
   `tools/earlyroot_collect_timeline.sh` now archives `33_display_kernel.txt`
   for it. Until that is read, nothing may be sized on *which* frame freezes.
2. **13 ms was a midpoint, not a floor.** Boot `2f419930` is already recorded in
   this file at **-382 ms**: the callback arrived at 16 730 ms with
   `bootanim_exit=1` and boot completion at 16 348 ms. Across five recorded
   arrivals (14 470, 16 655, 16 730, 16 781, 17 127 ms) and boot completions of
   16 348-19 045 ms the two ranges OVERLAP, so a hold that must precede the
   animation's exit fails on a real share of boots by construction. The three
   post-change arrivals (14 470, 14 744, 14 860) sit at the low end, which is a
   first signal and not proof.
3. **The variance was understated.** This file said "a full second" from two
   samples of when the animation exits; `/proc/boot_stat` bootcomplete spans
   2 697 ms across the recorded boots. Anything sized for 1 s of variance is
   sized short.
4. **1 729 ms dispatch-to-teardown is not a new floor.** Post-root has measured
   859 ms (`1cbfb001`) and 1 546 ms (`81578ec8`) against this boot's 888 ms, so
   this was the good end of a known range, not an improvement.

**One point of the review's that is right and was underweighted.** The hold is a
PROPERTY: `service.bootanim.exit=0` survives the death of whatever wrote it. So
the holder dying - which the teardown guarantees, since `system_server` is in
the zygote's tree - does not end the hold, and the 1 arrives only when the
restarted framework's WindowManagerService writes it. That is already what this
design relies on; it had not been stated as the reason it works.

### 2026-12-25: "zero samples" is wrong too. The residual is DWELL TIME, not novelty

The entry above corrected an overclaim of safety with an overclaim of novelty,
and the evidence against it was in this same file the whole time. Both errors
were mine and both were avoidable by reading the record rather than the last
three captures.

**Boot `69b64fad`, recorded above at line ~1920:** callback at 14 470 ms, the
whole chain - dispatch, hop, native, post-root, soft-reboot dispatch - completed
at 16 456 ms with **`bootanim_exit=0` at every single step**. That is a teardown
dispatched with the animation still on screen and the boot not complete. It is
exactly the state the previous entry called unsampled. Boot `1cbfb001` is a
second, weaker instance: the chain dispatched the teardown at 19 020 ms and
`/proc/boot_stat` bootcomplete reads 19 045 ms, so `finishBooting` had not run
either - by 25 ms.

So the state has **two captured samples, neither of which rolled back**, and the
claim that the hold creates a state with no samples is retracted.

**And the rule cuts both ways.** Two clean runs do not see a non-deterministic
branch, which is as true of these two as it was of the two cited for safety. Two
samples are not evidence of safety. What they establish is that the state is
reachable without a rollback, not that it is safe.

**The honest residual is quantitative, and it is stronger than the categorical
one it replaces.** In `69b64fad` nothing was BLOCKING `finishBooting`; the boot
simply had not reached it yet, and the gap between `POST_ROOT_COMPLETE` (16 453)
and the teardown dispatch (16 456) was **3 ms**. A hold does not put the device
in a new state - it extends residence in that state from milliseconds to the
whole dispatch-to-teardown interval, which measured 1 729 ms in boot 782db5bc.
Same state, roughly 500x the dwell, and with `dev.bootcomplete` deliberately
held at 0 rather than merely not yet written. That is what has no sample, and
saying so needs no claim that the state itself is unprecedented.

**A second correction, same source, same file.** The previous entry read the
three post-change arrivals (14 470, 14 744, 14 860 ms) as evidence of a floor
near 14.8 s. `69b64fad`'s 14 470 ms is PRE-`PRIORITY_HIGH` and 274-390 ms
EARLIER than either post-change boot, and JobScheduler restores a persisted
latency as `nowElapsed + max(storedRtc - nowWallclock, 0)`, so a long time off
gives zero added latency and therefore the earliest possible arrival. If a floor
exists it is at or below 14 470 ms, and the two post-change boots are not
sitting on it. That weakens BOTH explanations - structural floor and
`PRIORITY_HIGH` tightening - rather than choosing between them, and leaves the
short-shutdown test (arm, reboot immediately, so the 10 s latency is not
consumed) as the thing that separates them.

### 2026-12-25: the hold now records itself, unconditionally

Closing the one item both sessions agreed was owed. Nobody can produce the
reading that is missing - what `dev.platform_bootcomplete` does during a boot
that goes on to roll back - because a rollback is non-deterministic and the two
that exist have no post-restart record. There is no experiment to run, only a
capture to guarantee in advance.

The method is AGENTS.md 3.6.2's own and did not need inventing: a pre-operation
record written by whoever asks for the operation, and a post record written by a
DIFFERENT pid in the same boot, with the absence of the second half as the
observation. `AutoRootStore` already does this for the soft reboot.

**What it could not do is speak for the hold.** `completePostExec` refuses
without a pre-exec half, and the pre-exec half is written only when a teardown
is dispatched. That scoping is right for the teardown's question and blind to
the hold's: a hold pins `dev.bootcomplete` at 0, so it can cause a
`bootchecker_timeout` in a boot where nothing was ever dispatched - and that
boot, the one that went wrong, would leave no reading at all. Which is exactly
how this device's two rollbacks came to have none: nothing was recording.

So `/data/system/dfreroot-bootanim-hold` is written **whenever a hold is taken**,
teardown or not, and a failure to write it ENDS the hold rather than being
logged and dropped - the hazard is holding the boot incomplete with nothing able
to attribute it afterwards, so no record means no hold. On that path nothing is
written back to the property either: the animation was running, so it was 0 or
unset, and writing 1 would be boot 782db5bc's fourth defect again.

The post half is appended at **both** boot broadcasts, each naming which one it
came from. `LOCKED_BOOT_COMPLETED` arrives before `sys.boot_completed` is 1 so
its reading cannot show a converged handshake - but a hold can stop
`BOOT_COMPLETED` from ever arriving in the boot the record is about, and taking
only the late reading would leave precisely the failing boot with nothing.
`tools/profile_binding_audit.py` fails if the record disappears, if the hold
stops refusing without it, or if either half grows a condition. The collector
archives it as `42_bootanim-hold.txt`.

### Boot `169b76dd`: the hold works, and the race it runs is a coin flip

Build ci.135 (02af98f). First boot in which the hold survived long enough to be
measured, and it answers the mechanism question in the worst useful way.

| event | elapsed (ms) |
|---|---|
| `EARLY_ROOT_JOB_ENTERED` | 14 649 |
| `[DFR][BOOTANIM] HOLD=HELD` | ~14 65x (12:17:49.378) |
| `EARLY_ROOT_BEFORE_NATIVE` | 15 132 |
| `EARLY_ROOT_NATIVE_RETURNED` | 16 769 |
| BootAnimation reads `service.bootanim.exit = 1` | ~16 984 (12:17:52.171) |
| `sf_stop_bootanim` | 17 041 |
| `EARLY_ROOT_POST_ROOT_COMPLETE` | 17 159 |
| `EARLY_ROOT_CHAIN_SOFT_REBOOT` | 17 168, **`bootanim_exit=0`** |
| `exec_start_ms` | 17 444 |

**The hold held for about 2.3 s and then lost a sub-50 ms race.** The proof that
it was a race and not a failure is the trace's own `bootanim_exit=0` at 17 168:
by then the property was back at 0, restored by the change callback. WMS wrote
1, the animation's watcher thread read it, and the restore landed afterwards.
Both sides wake from the same property-serial change, so this is a coin flip on
a single transition and no rewrite interval can make it deterministic. The 25 ms
backstop was never the limiting factor.

**And the boot was 460 ms short.** The animation exited at ~16 984 and the
teardown exec'd at 17 444. The lock screen rendered in between, for the second
the owner reported.

What the hold actually buys is time against `finishBooting`, not against the
animation: WMS writes the exit property once, then polls `init.svc.bootanim`
until the process is gone, and only then completes the boot. So the animation
exiting is a trigger, and the lever that would be deterministic is whatever
keeps `init.svc.bootanim` at `running` - which root could do from 16 769, 215 ms
before this boot's loss. **That is not implemented**, because its failure mode
is a process left stopped across the teardown, holding `init.svc.bootanim` at
`running` for the RESTARTED framework's WMS, and what that firmware's WMS does
when its poll never clears has not been read. Under 3.6.1 that is an operation,
not a probe, so it waits for the reading rather than for a convenient run.

**Two collector files are absent from this archive.** The owner ran a copy
predating 02af98f, so `42_bootanim-hold.txt` and `33_display_kernel.txt` were
never written. The hold record itself was written on the device - the log shows
both post halves, by pid 6918, the restarted framework, against a pre half from
pid 2589 - and reads
`sys.boot_completed=1 dev.bootcomplete=1 dev.platform_bootcomplete=1
init.svc.zygote=running init.svc.bootchecker=running
init.svc.bootchecker-bootc=stopped` with every crash-recovery key `ABSENT`.
No rollback followed. That is the first boot-health reading taken in a boot
where a hold was held, and it is one sample.

### 2026-12-25: SIGSTOP is a bootloop, and the 460 ms was the trigger ramp

Two answers, both read rather than reasoned.

**The deterministic lever is ruled out, with source.** AOSP's
`WindowManagerService.checkBootAnimationCompleteLocked()`:

```java
private boolean checkBootAnimationCompleteLocked() {
    if (SystemService.isRunning(BOOT_ANIMATION_SERVICE)) {
        mH.removeMessages(H.CHECK_IF_BOOT_ANIMATION_FINISHED);
        mH.sendEmptyMessageDelayed(H.CHECK_IF_BOOT_ANIMATION_FINISHED,
                BOOT_ANIMATION_POLL_INTERVAL);     // 50 ms
        return false;
    }
    return true;
}
```

There is **no timeout and no attempt counter**. It reposts every 50 ms for as
long as `init.svc.bootanim` reads `running`, and only a `true` from it reaches
`SurfaceControl.bootFinished()`, `bootAnimationComplete()` and therefore
`finishBooting()`. A `bootanimation` left SIGSTOPped is alive, so init keeps the
service `running` for ever, so the RESTARTED framework's WMS would poll for ever
and that boot could never complete. Not a one-boot risk - a permanent one.
Boot 169b76dd also shows the restarted framework starting a FRESH
`bootanimation` (pid 6587), which it could only do because the old one had
exited; a stopped one would have made `start bootanim` a no-op and left the new
SurfaceFlinger with no animation at all. **So the SIGSTOP route is closed**, and
with it any plan that keeps `init.svc.bootanim` running across the teardown.

**And the 460 ms has a name.** Boot 169b76dd's native profile reports
`TRIG ok i=3` and `TRIG ok t_ms=920`, with every gate and all six patches done
at 612 ms of a 1 630 ms call. 920 ms is exactly the old ramp's cumulative settle
through its fourth attempt - `2 * (30 + 60 + 120 + 250)` ms, since each
iteration sleeps `settle_us` before firing and again after. So **more than half
of that native call was the ramp's own waiting**, and the comparison boot
`782db5bc` took 374 ms for the same call because its trigger landed at `i=0`.
The 4x variance in the native transaction is this ramp, not the exploit.

`kSettleUs` is therefore flattened at the head and lengthened by two attempts,
with the four-entry 500 ms tail untouched:

|  | attempt ends at (ms) |
|---|---|
| qualified | 60 · 180 · 420 · 920 · 1920 · 2920 · 3920 · 4920 |
| now | 60 · 120 · 240 · 360 · 600 · 1100 · 2100 · 3100 · 4100 · 5100 |

The property that makes this safe to change is **dominance**: at every point in
wall-clock time the new ramp has fired at least as often as the one that was
physically qualified, so no device in trouble loses an attempt it has today. The
degraded device this ramp was last tuned for succeeded at `i=4` after 1 920 ms;
by that same 1 920 ms the new table is at `i=6`. Worst case grows 180 ms.
`tools/profile_binding_audit.py` now checks the dominance arithmetic rather than
a fixed table, so the head may be tuned again and may not be made slower.

On a boot like 169b76dd this takes 560 ms off the native call, which is more
than the 460 ms that boot was short by.

**The owed early reading, finally taken.** The hold record from boot 169b76dd
survived into the next boot and carries it: at `held_at_ms=14664`,
`sys.boot_completed=ABSENT dev.bootcomplete=ABSENT
dev.platform_bootcomplete=ABSENT init.svc.zygote=running
init.svc.bootchecker=running init.svc.bootchecker-bootc=ABSENT`. So in the early
window **none of the three boot-health flags are set yet** and `bootchecker` is
`running`, while `bootchecker-bootc` - the service the `dev.bootcomplete=1` rule
starts - does not exist. That is the direct read of the two `init.svc.*`
properties that 3.6.2 has recorded as owed since 2026-10-15. It answers what a
teardown in that window MEETS; it still says nothing about what
`dev.platform_bootcomplete` does in a boot that goes on to roll back.

`33_display_kernel.txt` answered nothing: collected at 607 s of uptime, the
kernel ring had rotated to two unrelated DSI clock lines. The mechanism behind
the frozen frame is still unestablished, and that reading has to be taken soon
after the boot it is about.

## 2026-12-25 — the device's init .rc files, and what they settled

Collected by the owner in Termux as the shell user, no root, no modification:
`/system/etc/init/hw/init.zygote{32,64}.rc`, and every file under
`/system/etc/init`, `/system_ext/etc/init`, `/vendor/etc/init` and
`/product/etc/init` naming zygote, netd, bootchecker or surfaceflinger. The
five that answered something are committed with digests and provenance at
`RMGLabs-Payloads/kernelsu/evidence/restricted-teardown/device-rc/`.

Three device properties were read in the same session:

| property | value |
|---|---|
| `ro.zygote` | `zygote64` |
| `zygote.critical_window.minute` | *(empty)* |
| `persist.zygote.zygote_next.start_on_boot` | *(empty)* |

### What they corrected

**The restricted teardown's service list was derived from AOSP and was wrong.**
This firmware's `init.zygote64.rc` names **seven** `onrestart restart` lines,
not six — `perfmond` is a Samsung addition AOSP does not carry — plus three
commands that are not restarts at all:

```
onrestart exec_background - system system -- /system/bin/vdc volume abort_fuse
onrestart write /sys/power/state on
onrestart write /sys/power/wake_lock zygote_kwl
```

The wakelock is load-bearing: the rc's own comment says its name is duplicated
in `SystemSuspend.cpp`, so init holds it across a zygote restart to keep the
device from suspending mid-restart. Both daemons built before the correction —
`f3e76055…` and the promoted `1f506729…` — cycle six of seven and take no
wakelock. Neither is in
`SoftRebootTeardown.KEEP_SF_CAPABLE_DAEMONS`, and `profile_binding_audit.py`
fails by name if either is added.

**`netd.rc` names why `ctl.restart` must never be substituted there.** `service
netd` carries `onrestart restart zygote` and `onrestart restart
zygote_secondary`, and zygote's own block restarts netd — so a restart pair
would have the two restarting each other. A stop/start pair cannot reach it,
because `Service::Stop()` sets `SVC_DISABLED` and `Reap()` returns before
`onrestart_.ExecuteAllCommands()`. The patch already refused `ctl.restart`, on
the weaker ground of SELinux reachability; this is the load-bearing reason.

**`surfaceflinger.rc` confirms the cause of the visual failure.** `onrestart
restart --only-if-running zygote`: taking SurfaceFlinger down restarts the
zygote, which is the black screen and the frame-0 replay the conventional
teardown produces, and the reason the restricted teardown leaves it alone.

**`bootchecker.rc` refuted AGENTS.md §3.6.2's proposed mechanism at its first
link.** It does react to `init.svc.zygote=restarting`, but that property value
is written by `NotifyStateChange("restarting")`, the last statement of
`Service::Reap()`, after the `SVC_DISABLED | SVC_RESET` early return that an
explicit `ctl.stop` takes. Neither teardown puts the zygote into `restarting`,
so neither zeroes `dev.platform_bootcomplete` by that rule. **The two
`rollback_staged_install(bootchecker_timeout)` reboots remain without an
established cause.** A hypothesis was removed; nothing was explained.

**`zygote_next` is Samsung's, not Zygisk Next.** `/system/bin/zygote_next
--species android-native-app`, `disabled`, started only by a property that
reads empty here. Zygisk Next is the KernelSU module `zygisksu`, whose daemon
is `zygiskd`; a KernelSU module cannot place a file in `/system/etc/init`,
which init parses before any module mounts. The names share a fragment and
nothing else.

### Not evidence of anything physical

No boot was taken with the corrected daemon. Nothing here says the restricted
teardown meets the visual goal, and SurfaceFlinger surviving remains a
necessary condition, not a sufficient one.
