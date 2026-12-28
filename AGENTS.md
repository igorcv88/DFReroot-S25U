# AGENTS.md — standing directives for this repository

Read this before changing anything. It holds only what stays true across
versions: what this repository is, the rules that must not be broken, and how to
verify work without a device.

It deliberately contains **no gate states, no version numbers and no "current
status"**. Those live in:

- `docs/S25U_ZZIC_COMPATIBILITY.md` — the authoritative gate matrix and evidence
  record. When this file and that one disagree about what is *proven*, that one
  wins.
- `docs/HANDOFF.md` — where to pick up: current state, the remaining blockers,
  and the exact command that closes each.

`CLAUDE.md` is a symlink to this file. Edit `AGENTS.md`; never replace the
symlink with a copy, or the two will drift.

---

## 1. What this repository is

A fork of `polygraphene/DFReroot`, which is a **second-stage root** tool: you
obtain temporary root once with some other exploit, use it to persist a
system-UID app, and thereafter re-root from that app via the Dirty Frag
page-cache write primitive. It is offensive security tooling for hardware its
owner controls.

Two Android apps, one signing key:

| Module | Package | Role |
|---|---|---|
| `installer/` | `com.polygraphene.df.installer` | Normal app. As root via `app_process`, writes our signing certificate into the `android.uid.system` shared-user `pastSigs` in `/data/system/packages.xml`. |
| `app/` | `com.polygraphene.df.reroot` | `sharedUserId="android.uid.system"`. After a soft reboot it installs as system UID, hops `system_server → com.android.networkstack.process`, and runs the native Dirty Frag chain from there. |

**Both APKs must be signed with the same key.** DFInstaller injects DFReroot's
certificate, so a mismatch makes the injected key useless. The release workflow
compares the two certificate digests and fails if they differ.

What this fork adds on top of upstream: a **fail-closed target profile** for one
exact Samsung firmware, runtime gates that enforce it, boundary-tagged
`[DFR][*]` diagnostics, and offline audit tools under `tools/`.

An **unrelated** device — one that asserts neither the pinned model nor the
pinned codename — takes the unchanged upstream path. A device that asserts
either of them and deviates in any pinned field is `MISMATCH` and refuses
everything; it does **not** fall through to the generic path. See §3.1.

### The chain, end to end

```
temp root -> DFInstaller edits packages.xml -> soft reboot (PMS re-reads it)
  -> DFReroot installs as android.uid.system -> runs inside system_server
    -> AMS -> ProcessRecord -> IApplicationThread -> scheduleReceiver
      -> StageReceiver inside network_stack (can dlopen, holds CAP_NET_ADMIN)
        -> libexp.so -> Dirty Frag page-cache writes
           (crash_dump64, the vendor ELF, libc.so, libc++.so)
          -> LKM sets SELinux permissive -> ksud
```

---

## 2. The governing principle: fail-closed

This is the whole point of the fork. Every gate answers "may this proceed?" and
the answer is **no** unless positive evidence says otherwise.

- **Missing evidence is a refusal, never a pass.** "We never captured the hash"
  is not evidence of a match. "No `avc: denied` appeared" is not evidence of
  permission — the policy may `dontaudit`.
- **A verdict with no evidence behind it is a refusal.** A NULL profile, a NULL
  observation, an unrecognised enum value: all refuse.
- **An unreadable artefact changes which proof is required, never whether one
  is required.** See rule 3.3.
- **Nothing is validated after a write.** All identity checks, module selection
  and policy decisions run before the first page-cache write, so a refusal never
  leaves a corrupted file behind.

If you find yourself writing code that turns an absence, an error or an
uncertainty into permission to proceed, stop. That is the one thing this
repository exists to prevent.

---

## 3. Hard rules

### 3.1 Identity comparison is exact and case-sensitive

`ro.product.manufacturer` is lowercase `samsung` on Samsung firmware. Pinning
`Samsung` makes the real device classify `MISMATCH` and refuse everything. Host
tests assert both directions; `tools/profile_binding_audit.py` re-checks it.

A device that asserts the pinned model or codename but deviates in any field is
`MISMATCH` (a hard refusal), **not** a fall-through to the generic path.

### 3.2 A gate is only as strong as its weakest entry point

`patch_ko()`, `patch_libc()` and `patch_cxx()` are each independently reachable
(JNI natives, plus `StageReceiver` transactions 1–3). Both the identity gate
(`gate_target`) and the module policy (`gate_module_policy`) run in **all
three**. Enforcing either in one stage is the same as not enforcing it.
`tools/profile_binding_audit.py` fails CI if a stage drops the policy call.

### 3.3 Proof may change form; it may not be skipped

`/vendor/lib64/libstagefrighthw.so` cannot be `open`ed from
`u:r:system_server:s0` or `u:r:network_stack:s0` on this firmware (`EACCES`) —
which is exactly why `patch_ko()` writes it through the `crash_dump64` helper
(`use_helper = 1`) instead of opening it. A gate that demands a direct read of
it is unsatisfiable by construction.

So its identity is established through `dfr_vendor_provenance_eval()`: the AVB
chain the pinned digest was captured under (vbmeta digest, `avb_version`,
`hash_alg`, `verifiedbootstate`, `device_state`, `flash.locked`, `veritymode`,
`/vendor` filesystem type and read-only flag). Every element is compared, and
any divergence refuses.

**Do not "simplify" this back into a direct `gate_hash()` of the vendor ELF.**
`tools/profile_binding_audit.py` fails CI if that call shape reappears.

Corollaries that hold for any future artefact in this position:

- A file that **is** readable and hashes wrong is always a hard refusal. No
  provenance excuses it.
- Unreadable for an errno other than the one documented for the policy denial is
  a fault, not a policy — refuse.
- Anchors that may or may not be observable (`stat` size, SELinux label when
  `getattr` may also be denied) are compared **when available** and recorded
  `SKIP` when not. Absence is never counted as agreement.

### 3.4 Artefact hashes are scoped to the stage that writes them

The chain rewrites the vendor file, `libc` and `libc++` in the page cache. A
stage that re-hashes an artefact an earlier stage already patched would compare
against the pristine pinned digest and abort the chain **on its own writes**.

`patch_ko()` owns `DFR_ART_CRASHDUMP | DFR_ART_VENDOR` (it writes both),
`patch_libc()` owns `DFR_ART_LIBC`, `patch_cxx()` owns `DFR_ART_LIBCXX`.
Artefacts a stage does not own log `SKIP`.

**Never widen a stage's mask to "check everything."** That is self-blocking.
Each artefact is still validated exactly once, while pristine, immediately
before it is written.

### 3.5 A boolean is not evidence — bind claims to bytes

`ko_verified == 1` IMPLIES `ko_sha256` is pinned AND `ko_filename` names a
bundled module AND `SHA-256(the bytes actually selected) == ko_sha256`.

All three fields move together or none do. Enforced at run time in `patch_ko()`
and offline in `tools/profile_binding_audit.py`, which also rejects a stale
digest left pinned while the flag is 0.

The field was called `ko_zzic_verified`. It is `ko_verified` because the claim
it carries is "the module bundled for *this* profile was validated against
*this* profile's kernel", and a second profile would have made the old name
assert ZZIC's answer about a different firmware's module. Renaming it is safe
to do piecemeal for one specific reason: the audit looks the field up by name
in the parsed C profile, so a site left behind reads back as absent and the
audit refuses — `ko_zzic_verified is None; expected 0 or 1`. A half-finished
rename fails loudly instead of quietly disabling the gate, which is the only
reason this was not deferred to the change that needs it.

`MODULE_VS_ZZIC_KERNEL = COMPATIBLE` from `tools/ko_audit.py`, against the exact
kernel's `Module.symvers`, is the **only** result that justifies setting them.
Matching the GKI base version and the page size is **not sufficient** when the
kernel has `CONFIG_MODVERSIONS=y`, and must never be treated as if it were.

Nor is agreement among the `__versions` entries that happen to exist. This file
used to justify that with "the kernel refuses a load when the table exists but
names no version for the symbol it is resolving". **That is wrong**, and it was
corrected by reading `kernel/module/version.c` of the target's own kernel source
rather than trusting the claim. `check_version()` has three outcomes:

| what the table says about a symbol being resolved | what the kernel does |
|---|---|
| no `__versions` section at all | `try_to_force_load()` — refused, since `CONFIG_MODULE_FORCE_LOAD` is not set |
| an entry whose CRC disagrees | refused: `disagrees about version of symbol` |
| **no entry for that symbol** | `pr_warn_once("no symbol version for %s")` and **the load proceeds** |

The third row is why coverage is still required, and it is the *worse* of the two
failure shapes for this repository. A hole does not stop the module; it stops the
**checking**. The module loads with nothing verified about that symbol, which is
exactly the silent-ABI-mismatch-then-oops that this gate exists to keep off the
device. So a hole is refused because nothing proved it right — not because the
kernel would have caught it. It would not have.

`ko_audit.py` therefore requires
`imports_requiring_modversion - __versions entries == {}`, reports a hole as a
hole (never as a CRC mismatch), reports an import absent from `Module.symvers`
separately again, and exempts a weak undefined symbol only when the supplied `Module.symvers`
does not export it. That exemption is narrower than `STB_WEAK`, and its
conclusion survives the correction above unchanged: a weak symbol the kernel
**does** export is resolved, so a missing entry leaves a real exported symbol
version-unchecked — unverified, therefore refused — while one the kernel does not
export at all stays unresolved at zero and has no version to check. In
`simplify_symbols()` the `!ksym && STB_WEAK` escape hatch is reached only when
the lookup found nothing, so it never covers an exported symbol.
With no `Module.symvers` the question is undecidable, so it is
reported `UNDECIDED` and refused under `--require-modversion-coverage` - never
assumed exempt. The acceptance run for a newly built module must pass
`--require-modversion-coverage`.

### `module_layout` is required, and it is not an import

The CRC the loader checks **first** belongs to a symbol the module never
references. `check_modstruct_version()` looks `module_layout` up in vmlinux and
version-checks it before any symbol is resolved; its CRC summarises `struct
module`, `struct modversion_info`, `struct kernel_param`, `struct kernel_symbol`
and `struct tracepoint` — the layouts the loader itself walks. It appears in the
module only as a *name inside* `__versions`, never as an undefined symbol, so a
coverage rule driven by imports cannot see it.

This is a live trap, not a theoretical one. The DDK that builds this module ships
its **own** `module_layout` CRC, different from the target's, and modpost fills
the entry from whatever `Module.symvers` it was given. Derive the four symbols the
helper calls, leave the fifth to the DDK, and the result is a module that passes
every offline check and is refused by the target kernel at `insmod` — the
disagreeing row above, in the kernel, on the device.

So `module_layout` is in `DEFAULT_REQUIRED` of `tools/derive_zzic_symvers.py`
(its CRC comes out of witness bytes like every other), in the derived table, and
in `ko_audit.py`'s required set via `KERNEL_CHECKED_WITHOUT_IMPORT`. It is
deliberately **not** reported as an unexported import when a table cannot speak
for it: the module does not link against it, so that case is missing evidence
(`UNVERIFIED`), not an `Unknown symbol` failure. Adding a future symbol to that
set is the same exercise: the loader checks it, nobody imports it, so nothing but
an explicit rule will require it.

### The toolchain may have been taught to skip this

`ghcr.io/ylarod/ddk-min` ships a `modpost` with two lines commented out:
`s->module = exp->module;` in `check_exports()`, and the `check_exports(mod)`
call itself. The effect is that **no** import is ever matched to an export, so
`add_versions()` emits an empty `____versions[]` — and, because the call that
would have complained is the one removed, it does so with no warning, no
diagnostic and a successful exit. A module built that way loads (`versindex`
is non-zero, the table is merely empty, so every check takes the warn-once path)
while proving nothing at all.

That is convenient for a DDK whose modules must load on many kernels, and it is
the exact opposite of what this repository needs. The build workflow restores both
lines, rebuilds `modpost` from the restored source, and fails if the restore did
not change the binary. **Do not treat an empty `__versions` as a flag problem.**
It was a patched toolchain, found by reading the generated `dirtyfrag.mod.c` and
the modpost source — not by trying compiler options.

### What may supply the target's CRCs

`Module.symvers` is a kernel *build* artefact. It does not exist on a running
Android filesystem, so "search the device for it" is not a valid plan. For a
while that read as "Gate G needs the Samsung build tree", and this file said so
while `docs/HANDOFF.md` already allowed "another verifiable source of that
kernel's symbol CRCs". Those two cannot both stand. The rule is now stated once,
here:

**Either** the `Module.symvers` from the exact kernel build, **or** a table
derived from the `__versions` sections of stock modules of the exact firmware —
and the derived route only counts when all of this holds:

- every CRC is **read out of module bytes**; a typed-in number is not evidence,
  which is why `tools/derive_zzic_symvers.py` is the only way to produce one;
- every witness module's `vermagic` release is **exactly** the pinned
  `kernel_release`; a module from another kernel is a different kernel's answer,
  not a witness;
- every strong import of the LKM has at least one witness;
- witnesses that disagree about a symbol are a **hard failure**, never a majority
  vote: one kernel's CRCs are self-consistent, so a conflict means an input is
  not from that kernel;
- each witness is bound to `path` + `SHA-256` + `vermagic` in a provenance
  record, and the derived table carries the generator's marker so `ko_audit.py`
  **requires** that record and refuses without it;
- the final LKM has a `__versions` entry for 100% of its required imports and
  every CRC agrees with the derived table;
- `ko_audit.py --require-modversion-coverage` passes.

The derived table is **not** named `Module.symvers`, because it is not the
Samsung artefact and must not be mistaken for it. It lives in
`evidence/zzic/gate-g/` with its provenance beside it.

A witness that the kernel **actually loads** is stronger than a witness count.
Under `CONFIG_MODVERSIONS` a disagreeing CRC fails the load, so a stock driver
running on the target has had its whole table ratified by the kernel itself.
Record that fact (`lsmod`) where it is available; it is better evidence than
"many modules agreed".

**And it names no kernel.** A `Module.symvers` contains no release string, so
nothing in the file says which kernel produced it. That is a live trap, not a
theoretical one: build a module against a GKI DDK tree with `kernel.release`
forced to the target's string and `KBUILD_MODPOST_WARN=1` downgrading modpost's
complaints, and you get a populated `__versions` table full of **DDK** CRCs.
Audit that against the same DDK symvers and it reads `COMPATIBLE` — a true
statement about the wrong kernel. `ko_audit.py` therefore records the symvers'
path, digest and symbol count alongside every verdict, so the verdict names the
evidence it rests on. Only the **exact target kernel's** `Module.symvers` may
promote Gate G; a DDK tree is a toolchain, not an authority.

### 3.5.1 A digest on a mutable path binds a name, not bytes

Corollary of the rule above, learned the hard way twice in one change.

**First: check that the reader can read.** The soft-reboot action hashed
`/data/adb/ksud` and `/data/system/dfreroot-ksud` from the app to choose which to
invoke, and refused every time with `unreadable` — the chain *consumes* the staged
copy (`stage_daemon_from`), and what it installs sits under `/data/adb`, which is
`drwx------ root root`. A gate whose evidence its own reader cannot obtain is the 3.3
failure in a new costume. The digest now comes through the proven root shell.

**Second: hash and use the same bytes.** Hashing a path and later executing that path
is two lookups of a mutable name. `/data/adb/ksud` has held the root manager's build
and the pinned daemon at different times on this device, so the window is real. The
comparison is therefore repeated inside the shell that `exec`s, and a mismatch exits
with a status the app recognises instead of running anything.

The staged helper now closes that window with a packaged, root-owned launcher. It
opens the helper once, hashes that file descriptor, rewinds it and calls
`execveat(fd, "", ..., AT_EMPTY_PATH)` on the same descriptor. A replacement of
the pathname after `open(2)` therefore cannot change the launched bytes. The host
test also proves that this form retains `dfreroot-ksud` as the task `comm`, so the
paired module's defense-in-depth name check remains intact.

**Third: a wrapper's success is not evidence about its target.** The same change
reasoned for weeks from "`su` works in Termux" that a root binary sat at some path a
`PATH` lookup could reach. What Termux resolves is its own shim in
`/data/data/com.termux`, which *searches* for a real `su` and prints its own message
when it finds none — so the shim running proved only that the shim exists. The binary
it finds, `/system/bin/su`, is created by this chain at the moment root is obtained and
is absent in any boot where the chain did not run.

Two rules follow, and they generalise past `su`:

- **Locate the artefact before reasoning about why it cannot be reached.** "It works
  over there" is an observation about the tool that worked, not about a path. Read the
  path (`command -v`, `readlink -f`, a `stat`) and put it in the record; an inference
  from a wrapper is an inference from nothing.
- **Never make a candidate out of a path another app owns.** A third-party app's
  private directory is unreachable from this uid and disappears when that app does, so
  depending on one is the same defect as depending on a root manager, which §3.6
  forbids. The fix for an unreachable artefact is a path this chain controls, never a
  borrowed one.

### 3.6 No execution override, under any name

The marker that once let the owner accept the kernel-crash risk was removed, not
kept. `tools/profile_binding_audit.py` rejects its reintroduction by
**mechanism**, not just by spelling: no source that ships inside DFReroot may
reference a world-writable `/data/local/tmp` path at all, because a marker read
from one is the only shape such an override can take.

The consequence is deliberate and worth stating plainly: while the module is
unverified, the chain cannot be exercised end to end on this firmware — not even
on purpose. Restoring an at-own-risk opt-in is a policy decision for the
repository owner, made in the open. **It is not a patch an agent applies because
a run is inconvenient.**

Equally out of bounds as "fixes": setting SELinux permissive to get past a gate,
editing the device's SELinux policy, making the chain depend on KernelSU,
requiring the user to disable a root manager's namespace features, or removing a
validation because it fails.

### 3.6.1 A probe may not be able to break the device

Distinct from 3.6, and learned the expensive way: that rule forbids an override
that lets a run proceed unproven. This one forbids a *diagnostic* whose failure
mode is worse than the thing it is diagnosing.

**Read the history of this rule before trusting any causal claim in it.** The
soft-reboot transport rebooted the device on its first physical run, and this
section twice named a cause it could not evidence — first "no supercall handler
exists", then "the magic reboot reaches the real `sys_reboot`". Samsung's
`/sys/class/sec/sec_hw_param/extra_info` then produced the panic record, and it
refuted both:

```text
"RR":"KP" "TASK":"dfreroot-ksud" "PANIC":"synchronous external abort"
"PC":"allowed_for_su+0x12c/0x248 [kernelsu]"
[61.884299] KernelSU: ksu fd installed: 96 for pid 16452
[61.884451] Internal error: synchronous external abort: 0000000096000010 [#1]
```

The supercall **worked**: the driver fd was installed for our forked child, task
name and all. 152 µs later the kernel died inside `allowed_for_su()` — the
paired module's DFR predicate — while handling the grant. `panic_on_oops=1` and
`panic=-1` turned that oops into an immediate reboot with no log, which is why
three rounds of reasoning had nothing to stand on.

So the reboot syscall is not what broke the device. Asking a **broken module**
for the grant is. The owner's decision, made in the open, is therefore not a
ban but a condition:

> The KernelSU transport/grant path may be reached **only** when a complete record for the
> **current boot** says the loaded module carries the fix
> (`transport_fix=kdp-cred-1`, published by the paired module's ksud and
> checked by `PostRootStatus.transportFixAllowed()`). Absent, stale, unknown or
> unreadable marker is a refusal. There is no unconditional form of this call,
> and "the fd was missing" is not a second condition that can stand in for the
> first — that was the reasoning that panicked the device.

Two properties keep that honest, and both are load-bearing:

- **The marker is required to act, never to parse.** The previous pair writes
  no `transport_fix` line and still roots this device correctly, so
  `PostRootStatus.evaluate()` must keep accepting a record without it. Making
  it a required key would refuse a good post-root state and break the chain on
  every device that has not rebuilt. `tools/tests/PostRootStatusTest.java`
  asserts both halves.
- **The evidence comes from a layer that can see it.** `dfr_su_core.c` takes
  `transport_fix_allowed` as a parameter and never decides it: the record lives
  where the native transport cannot read it, and a default has to be the
  refusing one.

The call is now in the tree, and `tools/profile_binding_audit.py` therefore
proves the gate rather than the absence. Four properties, because the call is
one edit away from being unguarded if any one of them lapses:

1. exactly one shipped source — `app/src/main/jni/dfr_su_core.c` — may name
   `__NR_reboot`, `SYS_reboot` or either magic. A gate enforced in one file is
   a gate a second file defeats (3.2, in its native habitat);
2. `child_main()` checks `transport_fix_allowed` before driver-fd acquisition,
   so even an inherited `[ksu_driver]` descriptor cannot bypass the marker;
3. the same gate dominates `grant_root()`, and the native layer never derives
   or promotes the flag from fd availability;
4. `DfrSoftRebootReceiver` derives it from `PostRootStatus.transportFixAllowed()`
   *before* building the transport, and passes it in.

`DFR_SU_STEP_TRANSPORT_FIX_GATED` is a step of its own for 3.7's reason: "the
paired transport/grant predicate was not authorised" and "no driver fd was
obtained after an authorised request" send the next physical run to different
places. Whoever removes the call again replaces this guard with one that
proves its absence — the exchange runs in both directions, and never to
nothing.

**What survives, and is the actual rule:** a probe is only a probe if its worst
outcome is a refusal. When the worst outcome is a reboot, a corrupted file or a
lost root session, it is an *operation*, and it needs an operation's evidence —
not the casual reach of a diagnostic. This transport's first privileged step
took the device down, and nothing in the app could say why.

**And what made it knowable in the end was evidence, not reasoning.** Two things
paid off, and both belong in the next investigation:

- `/data/system/dfreroot-softreboot-lock`, written as `phase=CLAIMED` before the
  daemon is ever invoked, proves only that the one attempt was spent — never
  that ksud ran. Its absence in the old run proved no durable claim was taken. Reasoning from an
  absence works once, which is why `AutoRootStore.traceSoftReboot()` now writes
  the positive record, fsync'd, before each privileged step — and a record that
  cannot be written is a refusal, not a logged inconvenience.
- **`/sys/class/sec/sec_hw_param/extra_info` survives a panic on this firmware
  even at `ro.debug_level=0x4f4c` (LOW), and names `PC`, `LR`, the faulting task
  and the panic string.** `/proc/reset_summary`, `/proc/reset_history` and
  `extrc_info` carry the surrounding kernel log. Read them FIRST after any
  unexplained reboot; `pstore` and `logcat -L` are empty here and prove nothing.

  **But the `/proc` pair is not always there, and its absence is a reading
  rather than a missing tool.** On 2026-10-12, after the panic,
  `/proc/reset_summary` answered `UPLOAD CAUSE = 0xc8000000 = KERNEL PANIC`. On
  2026-10-13, in a boot with no panic, both it and `/proc/reset_history`
  answered **ENOENT as uid 0** — absence, not a denial. Two samples, one with a
  record and one without, which is consistent with the firmware creating these
  nodes only when it has a reset record to report; that mechanism is **not
  confirmed**, so do not read an absent node as proof of a clean boot.

  What has now been observed in **both** states, and is therefore what a
  procedure may rely on: the DropBox `SYSTEM_LAST_KMSG_*` entries and
  `extra_info` — which reads **empty** when there is no panic record, which is
  a successful read of nothing and must not be confused with a failed one. So:
  read the DropBox listing and `extra_info` first and always, then the `/proc`
  pair, and record which of them existed.
- **A reboot record is not a panic record, and this firmware labels which is
  which.** The DropBox entries it writes are suffixed: `SYSTEM_LAST_KMSG_*_KP`
  for a kernel panic, `SYSTEM_LAST_KMSG_*_RP` for an ordinary reboot, each
  carrying `Last boot reason:`. Read the suffix before attributing a cause.
  `dumpsys rollback` holds CrashRecovery's own timeline, and a
  `Reason: NATIVE_CRASH` there is PackageWatchdog's classification of a
  boot-health failure, **not** a tombstone - checking for the tombstone is how
  you tell them apart. Reading `ro.boot.bootreason` in the next boot answers
  about the *last* reboot, which may be the manual one taken afterwards; the
  DropBox entry is timestamped and does not have that problem.

### 3.6.2 A userspace teardown's postcondition is the firmware's, not the UI's

Learned on this device, for the second time in one family of bugs. "Apply
Modules" restarted the framework correctly, the UI came back, and minutes later
the firmware rebooted the device with
`reboot,rollback_staged_install(bootchecker_timeout)`.

Samsung's `/system/etc/init/bootchecker.rc` reacts to
`init.svc.zygote=restarting` by zeroing `dev.platform_bootcomplete` and
restarting its own boot watchdog, and the rule that restores that flag is keyed
on `dev.bootcomplete=1`. So a restart the framework survives can still leave the
firmware believing the boot never completed.

**That mechanism is REFUTED at its first link, and the refutation explains
nothing.** On 2026-12-25 the device's own rc files were collected and read
(`RMGLabs-Payloads/kernelsu/evidence/restricted-teardown/device-rc/`, with
digests and provenance). `bootchecker.rc` does carry that rule, verbatim. But
`init.svc.zygote=restarting` is written by `NotifyStateChange("restarting")`,
which is the **last** statement of `Service::Reap()` in
`system/core/init/service.cpp` — reached only after

```cpp
    if (flags_ & (SVC_DISABLED | SVC_RESET))  {
        NotifyStateChange("stopped");
        return;
    }
```

has not fired. `Service::Stop()` sets `SVC_DISABLED`, and every teardown here
goes through `ctl.stop`: the conventional one through the bare `stop` that
`ControlDefaultServices()` expands, the restricted one through explicit
per-service stops. **So the zygote never enters `restarting` on either path,
`dev.platform_bootcomplete` is never zeroed by that rule, and `bootchecker` is
never restarted by it.**

Read what that does and does not do. It removes the one mechanism this
repository had written down for the two `rollback_staged_install
(bootchecker_timeout)` reboots. It does not explain them, and it is not a
clearance: **those two reboots remain without an established cause**, and the
paragraphs below — the non-reproduction, the unread service state at ~27 s —
stand exactly as they did.

One adjacent path was found in the same read and is **not** reachable from
either teardown, recorded so the next investigation does not have to find it
again. The crash block of `Reap()` is guarded by `|| !boot_completed`, so
before `sys.boot_completed` is set, any *unclean* exit of a `critical` or
`updatable` service counts at once with no window; `netd` is `updatable`, and
passing four sets `sys.init.updatable_crashing=1`, which is what notifies
`update_verifier` and `apexd` — the rollback machinery itself. That block sits
**after** the `SVC_DISABLED` early return, so an explicit stop does not reach
it either. It is the closest thing to a named mechanism for those reboots that
anyone has found, and the path to it is not one this chain takes.

Two further readings from the same collection, both of which close questions
rather than open them. `zygote.critical_window.minute` reads EMPTY, so zygote's
`critical window=${zygote.critical_window.minute:-off}` resolves to `off` and
the crash-counter reboot cannot fire on this firmware at all. And
`surfaceflinger.rc` carries `onrestart restart --only-if-running zygote`, which
is why taking SurfaceFlinger down restarts the zygote — the mechanism behind
the black screen and the frame-0 animation replay, and the reason the
restricted teardown leaves SurfaceFlinger alone.

**MEASURED on 2026-10-15: the flags DO come back, which is evidence against the
proposed mechanism and not a refutation of it.** This section
used to carry the question "does anything set `dev.bootcomplete=1` again after a
soft reboot, and does `dev.platform_bootcomplete` come back?" — stated as a
question because an earlier draft had answered it from init's dispatch semantics
without reading them, the fourth causal claim here stated ahead of its evidence.

It has now been read, twice, in two different boots. **Both flags come back.**
`post_platform_bootcomplete_seen=1` and `post_dev_bootcomplete_seen=1`,
`BOOT_HEALTH_CONVERGED`, settled across two post-restart observations, with the
post half written by a different pid than the pre half — the restarted
framework, as the second durable rule below requires. No reboot followed, in
either boot. `docs/S25U_ZZIC_COMPATIBILITY.md` holds the capture.

**And be exact about what that does to the hypothesis, because an earlier
version of this paragraph was not.** It said the proposed chain —
`dev.bootcomplete` stays 1, the restoring rule never re-fires,
`dev.platform_bootcomplete` stays 0, `bootchecker` times out — was "broken at
its third link and is not the mechanism". It is not. **Both samples are runs
that did not fail.** Neither the 2026-10-01 nor the 2026-10-12 rollback has a
post-restart property record, so nothing here says what
`dev.platform_bootcomplete` did during a boot that went on to roll back. A
non-deterministic failure is free to take the hypothesised branch only on the
runs where it fails, and two clean runs cannot see that.

So this is **evidence against the hypothesis and a non-reproduction**, which is
what `docs/HANDOFF.md`'s own reading guide for this record already said to call
it. What would actually refute it is one thing and only one thing: the flags
captured during a run that then rolls back.

Either way it is not a clearance. An unexplained, non-deterministic firmware
reboot is a worse thing to automate than an understood one, so this measurement
did not make the operation routine. §3.6.1 still governs: worst outcome is a
full reboot with a staged rollback, so the historical caution remains documented. On 2026-12-19 the owner
explicitly removed convergence as a dispatch precondition; UNKNOWN is recorded
as a diagnostic and no longer refuses by itself.

**And what is measured is the LATE dispatch only.** Both samples were dispatched
into a fully settled boot (uptime 147 s and 81 s at the pre-read) with both
`bootchecker` services already `stopped`. Nothing here speaks for a dispatch
early in the boot.

A log reading adds one fact and settles nothing beyond it: a process of the
`bootchecker` binary (pid 2585) logged at ktime ~20946 and again at ~67331 in one
boot, the same pid across the 27 s mark, cycling on a 60 s sleep. **Which init
service owns that pid is unidentified**, and the rc action names `bootchecker`
while the `dev.bootcomplete=1` rule starts `bootchecker-bootc`, so what a
`restart bootchecker` at ~27 s would meet is still unread. A draft of this
paragraph said it would meet a live watchdog; that was an inference from an
unmapped pid, and worse, live-versus-stopped was never shown to be the variable
that separates the one failing dispatch from the clean ones — all three were
**late** dispatches. A draft of this retraction then said "with the services
settled", which is the same error again: only the two clean runs read those
properties, and the 2026-10-01 record contains no reading of either, so the
failed run's service state is unmeasured. The direct read of the two
`init.svc.*` properties early in a boot is owed, not retired.

**And the early dispatch is no longer hypothetical, which is why that owed read
matters more than it did.** The owner decided on 2026-10-15 that the chain
should hand off to the soft reboot as soon as post-root finishes, at whatever
moment that falls, and `DfrEarlyRootService` now does so when the arming dialog's
soft-reboot box was ticked for that boot. Three things about it are the point:

**Follow-up on 2026-10-17 (historical):** An early run reached verified root
at 26.1 s and the receiver refused `BOOT_HEALTH_PENDING`. The subsequent owner
decision added a 120 s wait. **Decision on 2026-12-19:** the owner removed that
wait and both boot-health refusals. The OEM verdict is still captured before
exec and observed after restart. Root verification, the pinned daemon and
persistent pre-operation records remain dispatch requirements.

- **It removes no gate.** The handoff is the same intent the notification action
  sends, to the same receiver, which re-derives the post-root record, the
  per-boot lock, the ksud digest, the `transport_fix` marker. Boot health is recorded, not a gate. "No checking" was about the MOMENT, never about permission.
- **The early-root service reads no boot phase**, and
  `tools/profile_binding_audit.py` fails if one is added. A later "just check
  `boot_completed` first" there would create a second decision path. The
  receiver owns the diagnostic OEM health reading.
- **It is authorised per arming and spent with it** - an optional key in the arm
  record, never a standing switch (3.11).

This change does not establish physical stability in that window, and the paragraphs above
are the reason: two unexplained rollbacks, no established cause, and the
service state at ~27 s unread. `DfrSoftRebootReceiver` also had to be made
`directBootAware` for the handoff to be delivered at all, since the chain runs
pre-unlock - which makes it REACHABLE and says nothing about ksud re-running
`on_post_data_fs` while credential-encrypted storage is locked, a condition the
manual path has never exercised. Whoever reads this before arming that box
should know it is the first thing to put the teardown in that window.

The durable rules:

- **An operation that re-creates userspace is not finished when the UI returns.**
  Its postcondition includes whatever boot-health handshake the firmware runs,
  and on an OEM build that is not the same thing as `sys.boot_completed`.
  Anything that gates on "the framework came back" is gating on the wrong fact.
- **The observer has to be a process the teardown did not kill.** The one that
  asked for it is killed by definition, so a pre-operation record it writes and a
  post-operation record written by the *restarted* framework in the same boot are
  two different writers, and the absence of the second half is itself the
  observation. One of them cannot do this job.

### 3.7 Signals are never collapsed

Separate facts get separate values:

| These are different facts |
|---|
| `NETWORKSTACK_PROCESS_FOUND` (a process with that uid was observed) vs `REMOTE_COMPONENT_REACHED` (our code executed inside it) |
| `NATIVE_LIBRARY_DISCOVERABLE` (the `.so` exists on disk) vs `LIBEXP_LOADED` (`dlopen` succeeded in that domain) |
| a primary lookup being unavailable vs the lookup as a whole failing |

A boundary that falls back successfully must end on an explicit `PASS`, not on a
bare `UNKNOWN` from the step that was skipped. A reader of the log must never
have to guess whether an `UNKNOWN` was fatal.

No single `/dev/df*` marker means end-to-end compatibility.

### 3.8 Evidence is per-boot

`boot_id` is logged at every boundary. States captured across different boots
must never be combined into one apparently successful chain.

### 3.9 The DFInstaller write path

`/data/system/packages.xml` is the file whose corruption bricks the device's
package database. Rules:

- **The source of truth for metadata is the ORIGINAL file, `stat`'d before any
  write.** Never the backup (a file created by a root `app_process` is
  `root:root 0644`), never a hardcoded mode. Capture uid, gid, mode, SELinux
  label and a digest up front; re-verify after the write; roll back and refuse
  on any divergence.
- **Backups are transactional**: stage under a temporary name, read back and
  compare size **and** SHA-256, apply the original's metadata, `fsync`, then
  atomic `rename(2)`.
- **An existing backup is never overwritten** — it is the pristine
  pre-injection image, and a second run must not replace it with an injected
  one. But it *is* validated, and one that is empty, truncated or unparsable is
  a **hard failure**, not a reassuring log line. A backup that restores nothing
  is worse than no backup: it looks like a safety net.
- The logic lives in `installer/.../SafeWrite.java`, deliberately free of
  Android imports, behind a `FileOps` interface. **Keep it there.** Inlining it
  back into `PackagesXml.kt` is how the metadata source of truth drifts onto the
  backup file again, and it makes the EPERM-then-`rename` branch — the one that
  actually runs on the device — untestable.

### 3.10 The C profile and the JSON profile must agree

`app/src/main/jni/target_profile.c` (runtime) and `tools/zzic_profile.json`
(offline tools) are two copies of one definition of "the target". Any pinned
value goes in **both**. Inside the JSON, an artefact hash appears twice — as a
top-level field and under `targets[<path>]` — and those two must agree as well.
`tools/profile_binding_audit.py` fails on any of these drifts.

### 3.11 Two triggers, one chain — and a probe is not a trigger

There are now three ways the chain can be asked to run: the button, Auto Root
after a full boot, and Early Integrated Root from a persisted JobScheduler
callback inside the boot animation. They share exactly one thing, and it is the
only thing they may share: `DfrRootCoordinator`. Two copies of that sequence
would be two places a gate can be forgotten, which is 3.2 at a different scale.

What must stay separate:

- **The observation-only probe stays observation-only.** `DfrEarlyBootJobService`
  exists to time itself against `LOCKED_BOOT_COMPLETED`, so a root chain on that
  looper would move the quantity it measures and the measurement that found the
  early window would stop being repeatable. The dispatching path is a *second*
  persisted job with its own id, namespace and service, so that a callback able
  to reach `transact(5)` is not reachable by arming a probe. One job with a mode
  loses both properties in a single edit. `tools/profile_binding_audit.py`
  fails if the probe references the dispatching path or if the job ids collide.
- **Each trigger's policy is its own.** `AutoRootPolicy` requires
  `sys.boot_completed`; that is not a condition to relax for the early window,
  it is what makes Auto Root *be* "after a full boot". The early policy replaces
  it with the fact the proxy stood for - `NETWORKSTACK_READY`, all four hop
  prerequisites resolved - which is strictly stronger evidence about the hop and
  refuses `PARTIAL`, because in that window an unresolvable component is
  indistinguishable from "too early".
- **One answer per boot to "has the chain already run here".** The `/dev/df*`
  marker probe cannot give it: once root is established on this firmware those
  lookups answer EACCES rather than ENOENT, so a successful run leaves the other
  trigger at `MARKER_UNKNOWN` - a refusal that cannot say why. Each trigger
  therefore reads the other's per-boot journal, **in both directions**, and that
  record can only ever REMOVE permission. One direction is not half the rule, it
  is none of it: Auto Root fires from `LOCKED_BOOT_COMPLETED` while a persisted
  job can be restored anywhere inside the early window, so either one can be the
  one that reached `transact(5)` first - and a native failure before `stage1`
  creates `/dev/df` leaves the marker probe answering a clean ENOENT.
- **A pre-transaction failure does not spend the boot.** `native_started == 0`
  means transaction 5 was never issued, so provably nothing was written. This is
  the R1 correction and it holds across triggers: an early dispatch that lost a
  race at 15 seconds must not cost the whole boot on a device whose owner is not
  watching, so Auto Root's own trigger may still run later in that boot. Every
  other shape refuses.
- **Arming the early path was one-shot, and the persistent form is the owner's
  decision — taken on 2026-12-19, after the evidence arrived.** This rule used to
  end "making it a standing switch because arming each boot is tedious is the
  same move as restoring an at-own-risk override", and the reason was that the
  writes land while the firmware's boot watchdog is still deciding whether this
  boot completed and nothing had been observed. Boot `099b44dd` observed it: one
  native attempt, post-root at 23.289 s with `user_unlocked=0`, SELinux
  Enforcing, the chained soft reboot dispatched 2 ms later, the framework
  restarted under the same `boot_id`, boot health converged, no panic and no new
  rollback through 860 s of uptime. The owner then decided what 3.6.1 reserved
  for them: the device re-arms itself until told to stop.

  **What the decision moved is WHO arms, and nothing else.** A re-arm is
  `DfrEarlyRoot.arm()` — the same function the button calls, with every refusal
  it already had. There is no second arming path, because a second one is a
  second place each gate has to be remembered (3.2). One run per boot is still
  the cycle record's job; the standing record means only "an arm record may be
  written again", never "run again".

  Three things suspend it, they are the owner's, and §2 governs what is absent
  from that list: a changed `versionCode`/`versionName`, a changed pinned
  daemon/module digest, a changed firmware fingerprint, plus the
  unresolved-incident latch that already existed. Each is **terminal** — the
  standing record is removed, not merely declined, because a standing
  authorisation for a triple nobody authorised must not sit on disk waiting for
  the artefact to change back. A boot-health verdict that did not converge
  deliberately does **not** suspend it: the owner removed boot health as a
  dispatch precondition in the same decision, and reintroducing it here would be
  that refusal returning under another name.

  **The re-arm happens at shutdown, and that is a measured constraint rather
  than a preference.** JobScheduler persists a minimum latency as an RTC bound
  and restores it as `nowElapsed + max(storedRtc - nowWallclock, 0)`, so the time
  between arming and reboot is consumed from it — which is what the manual flow's
  "reboot within 10 s" instruction was approximating. An arming refreshed at
  `BOOT_COMPLETED` would have its latency spent by however long the device then
  stays up, and the next boot's callback would land outside the early window:
  the 2026-10-13 failure, reproduced on purpose.
  `tools/profile_binding_audit.py` fails if the re-arm moves to a boot action.

  **And a shutdown that does not run leaves the next boot UNARMED.** A panic, or any
  other power loss that runs no orderly shutdown, ends the boot without a re-arm
  — a DISCHARGE is **not** one of those, see below. The
  next boot then finds an arm record whose cycle that boot already claimed and
  every trigger refuses with `EARLY_ROOT_ARM_ALREADY_CLAIMED`. The degradation is
  "no early run", never "an early run nobody authorised", and it is stated
  because it is the one property of this mechanism a reader is likely to assume
  the other way round.

  **A manifest filter alone would have made that the usual case, not the rare
  one.** The `Intent` reference states that **as of `Build.VERSION_CODES.P`
  `ACTION_SHUTDOWN` is sent only to receivers registered through
  `Context.registerReceiver`**; this firmware is API 36, so the manifest entry
  for it does not fire. `DfrBootReceiver.ensureShutdownReceiverRegistered`
  therefore registers the same class at run time from the boot path — one
  handler, one once-per-shutdown guard, both deliveries. The manifest entry stays
  for `ACTION_REBOOT`, which carries no such restriction, and the handler logs
  `via=registered` or `via=manifest` so the next physical shutdown measures which
  arrives. `tools/profile_binding_audit.py` fails if the registration, its call
  site, its filter actions, its identity as an instance of that same class, or
  the guard disappears.

  **Why that registration is not the permanent component §3.11 excludes.** It was
  raised by an automated review of PR #108 and declined once on the premise that
  a runtime registration needs a process kept alive at shutdown. The premise is
  false here and nobody had read it: the manifest declares
  `android:process="system"`, so this code runs inside `system_server`, which the
  platform keeps for the whole boot. What is added is one `BroadcastReceiver`
  object and one `IntentFilter` — no service, no thread, no polling.

  **And the case it was declined over is the owner's only unattended shutdown.**
  A discharge to the battery cutoff is not a power loss here: the platform runs
  its ordinary shutdown sequence, so the broadcast is sent and the registered
  receiver gets it. On a device whose owner does not reboot, that is the only
  shutdown there is, so without this the feature would have worked exactly and
  only in the reboots taken to test it. What remains uncovered is a power loss
  with **no** orderly shutdown — a panic, or a cutoff the discharge did not get
  ahead of — and that residual is irreducible from userspace.
- **And that evidence came back negative, so the window is suspended by an
  ALLOWLIST, not a denylist.** The first physical early load panicked the kernel
  inside `kernelsu.ko`'s manager discovery, so
  `EarlyRootPolicy.EARLY_LOAD_AUTHORIZED_ARTEFACTS` holds the (fingerprint, ksud
  digest) pairs whose EARLY load the owner has authorized. On 2026-10-13 the
  owner authorized the repaired DZIF pair for its first early attempt.
  A denylist of the pair that panicked would let the next untested pair through
  by default, which is §2's absence-as-permission in a new costume. The ksud
  digest names the module because the exact-port workflow embeds `kernelsu.ko`
  into ksud, so a corrected module is a new digest that the list will not match
  either. The list is immutable at run time, the gate is the last check of
  `evaluate()` so that every other gate stays falsifiable, and
  `docs/EARLY_ROOT.md` §11 says what an entry costs. **A manual late-load PASS
  is not that evidence** — the manual path works on the pair that panicked,
  which is exactly what makes it the control rather than the proof.
  The list gates **permission to attempt**, not proven safety: requiring the
  three-boot criterion to add an entry is circular, because the dispatch refuses
  until the pair is listed, so three boots are what promote the dossier rows
  afterwards. The code gates identity; the dossier records what that identity
  has proven, as every other gate here is split. And it is **not** an
  at-own-risk marker: 3.6 forbids a second, more permissive "trial" tier beside
  it, however an automated review phrases the suggestion. One list, every entry
  a deliberate owner decision naming one exact pair; an agent may not add
  another pair without that decision.
- **The trace precedes the step it announces, and a trace that cannot be written
  refuses the step.** Same rule, same reason, as `traceSoftReboot` in 3.6.1.
  Reasoning from an absence works once.
- **Every boundary that can refuse gets its own step, including transaction 6.**
  The remote non-destructive preflight runs between `CONTROLLER_READY` and the
  caller's point-of-no-return record and can refuse there, so
  `EARLY_ROOT_REMOTE_PREFLIGHT_PASS` exists to keep "the remote domain refused
  and nothing was written" apart from "the process died before transaction 5" -
  two readings with different next steps for the owner (3.7). It looks
  redundant next to `CONTROLLER_RECEIVED` and is not;
  `tools/profile_binding_audit.py` fails if the phase or the step disappears.

### 3.12 Available root, acquired root and owned installation are three facts

The chain had one shape — "the app must acquire root, and the DFR daemon ends
up owning `/data/adb/ksud`" — and on a device that already carries a working
foreign KernelSU pair that single shape asks three questions at once:

| Question | Answer on the owner's OWO device, 2026-11-12 |
|---|---|
| Is root available? | Yes; the RMGLabs pair had it |
| Did DFR acquire it? | No, and it must never report otherwise |
| May DFR take the persistent daemon over? | A separate, destructive question |

Collapsing them produced a refusal that named an errno. The app asked the third
question from `u:r:system_server:s0` with an `lstat("/data/adb/ksud")`, received
EACCES and refused the whole chain — correct in direction (3.3) and asked in the
wrong place, by a reader that could not obtain the evidence it demanded. That is
3.5.1's "check that the reader can read", one layer up.

The durable rules:

- **Route selection comes before anything that writes, and it lives in one pure
  place.** `RootEnvironment` takes observations and returns which route may be
  *attempted*; `RootEnvironmentProbe` only reads. Two derivations - one for the
  button, one for the run - would be two places the route can be decided
  differently, which is 3.11's defect at a different scale.
- **A reading that cannot identify a provider may remove permission, never
  grant it.** `/proc/modules` names a module; both pairs load as `kernelsu`, so
  a hit refuses the acquisition route and still does not grant the reuse route.
  An empty read is `UNKNOWN`, because a module that hides itself from that file
  reads exactly the same. Granting reuse needs a positive attestation from an
  authorized provider - the companion, which holds the grant this uid cannot
  hold, since the RMG managerless contract refuses shared-UID peers and
  requires an appId in 10000..19999. `RMG_ACTIVE_VERIFIED` is reachable through
  that provider and through nothing else; `NO_ACTIVE_KSU` remains **modelled,
  negative-tested and unreachable**, and that is the correct cost of missing
  evidence. Inferring the provider from a name is still §2's defect, which is
  why `tools/profile_binding_audit.py` scopes the probe's own two readings and
  fails if either produces an attested value.
- **An attestation is believed only after it is re-derived.** The provider
  reports a level beside the component signals it derived it from, and
  `CompanionProtocol` recomputes the level and refuses when the two disagree. A
  summary whose own evidence contradicts it is the thing not to trust, and the
  evidence is in the same message. Separately: the provider's identity is
  checked before the bind - `setPackage` pins a name, not a signer - and the
  call refuses the main thread, because this app is `system_server` and the
  round trip waits on a bind and then on a root shell.
- **Functional evidence about the loaded module is not a cryptographic
  attestation of its bytes.** A successful `APP_GRANTS_CONTRACT` round-trip
  proves the loaded module *implements* the managerless contract - revision 1,
  784-byte profile ABI, an ioctl upstream does not have. It does not hash the
  module's text, and no userspace reading can: another module implementing the
  same contract would answer identically. Every consumer inherits that
  boundary, and it is stated rather than implied.
- **SELinux Enforcing is a separate element of the reuse route, not part of the
  attestation.** A permissive kernel answers the contract ioctl identically, so
  folding it in would be 3.7's collapse; and invariant 11 means a route must
  not be offered while the device sits in a state nobody has explained. Both
  the provider's reading (as root, at the instant of its call) and this
  process's own live read must say Enforcing, and neither may stand in for the
  other.
- **`ROOT_RESULT=SUCCESS` stays a claim about DFR's own acquisition.** Another
  provider's root is reported as `ROOT_PROVIDER` + `ROOT_AVAILABLE` with
  `DFR_ACQUISITION=NOT_ATTEMPTED`. Three signals, never one (3.7), and no
  foreign session may satisfy the DFR post-root contract or qualify Auto Root.
- **Taking the persistent daemon over is a migration, not a parameter.**
  `Classification.persistentMigrationAllowed()` is a constant `false` derived
  from no observation, so no data can flip it; a boolean input would be the
  shape 3.6 forbids. The migration needs an explicit owner request, a verified
  recovery copy, a restore path independent of the new KernelSU and a proven
  rollback. `tools/profile_binding_audit.py` fails if it becomes an input.
- **A new route gate is scoped to the profile that needs it.** ZZIC and
  DZIF/OXM were qualified physically on a device with no foreign KernelSU
  installed; applying a refusal to them invalidates evidence the change did not
  re-earn. `KsudStage.requiresRootEnvironmentGate()` is that scoping.

---

## 4. Where authority lives

| Question | Authoritative source |
|---|---|
| What is the target, and what is pinned about it? | `app/src/main/jni/target_profile.{h,c}` |
| Same, for the offline Python tools | `tools/zzic_profile.json` |
| Which gates are actually proven, and by what evidence? | `docs/S25U_ZZIC_COMPATIBILITY.md` |
| Same, for the One UI 9 OWO profile | `docs/S25U_DZIF_OWO_COMPATIBILITY.md` |
| What is left to do and what closes it? | `docs/HANDOFF.md` |
| How the early-boot dispatch is accepted physically | `docs/EARLY_ROOT.md` |
| What the OWO physical phase must satisfy, before it starts | `docs/S25U_DZIF_OWO_PHYSICAL_QUALIFICATION.md` |
| Do the profile's internal invariants hold? | `tools/profile_binding_audit.py` |
| What does the release advertise? | generated by `tools/release_notes.py` — never hand-written prose |

**If the device disagrees with the profile, the profile is wrong.** Correct it
from observed values, never the reverse — and never "adjust" a comparison to
make a real device pass.

---

## 5. Verification — all of it runs with no device and no SDK

Run these before proposing any change. They are fast and they are the gate.

```sh
git diff --check
sh    tools/tests/run_tests.sh            # target profile + gates, a host syntax
                                          # pass over exp.c, and the Gate-G
                                          # modversion rules
sh    tools/tests/run_installer_tests.sh  # SafeWrite against an in-memory fs
sh    tools/tests/test_resolve_release_tag.sh
python3 tools/profile_binding_audit.py    # profile invariants + drift + no override
python3 tools/elf_audit.py                # Gate F
python3 tools/verify_zzic_avb.py          # /vendor AVB provenance, offline
python3 tools/verify_dzif_owo_avb.py      # same, for the OWO chain
python3 tools/dzif_owo_profile_binding_audit.py  # OWO profile + AVB + Gate G
python3 tools/ko_audit.py app/src/main/jni/dirtyfrag-android15-6.6.ko   # Gate G
python3 tools/release_notes.py            # the notes still generate
python3 -m compileall -q tools
```

With an SDK and NDK, additionally:

```sh
./build.sh
./tools/ci_build_audit.sh                 # Gate E + bundled-asset byte identity
./tools/repro_report.sh
```

Every audit tool exits non-zero on a failed gate. `UNVERIFIED` and `N/A` are
successful on purpose — evidence absent, or not a candidate; neither is a
defect. **Never ignore a non-zero exit from a release audit.**

### Testing rules

- Logic that decides anything belongs in a **pure, host-testable** unit —
  `target_profile.c` for the native side, `SafeWrite.java` for the installer —
  with the platform behind a thin interface. That is what makes the paths that
  only occur on hardware (a denied `open`, an `EPERM` overwrite) reachable from
  a test.
- Every new gate needs its **negative** cases, one per element. A gate that
  cannot fail is not a gate.
- Kotlin that needs an Android runtime cannot be unit-tested here. Guard it with
  a static check in `tools/profile_binding_audit.py` asserting the signal or the
  invoked shape is still present.

---

## 6. Build, release and GitHub conventions

Toolchain known to work: JDK 21, Gradle wrapper, AGP 8.7.3, Kotlin 2.0.21, SDK
platform 36, build-tools 36.0.0, NDK 27.0.12077973, CMake 3.22.1.

```sh
ANDROID_HOME=<sdk> ANDROID_NDK_HOME=<ndk> ./build.sh
# signing from the environment when set; create-keystore.sh defaults otherwise
KEYSTORE_FILE=... KEYSTORE_PASSWORD=... KEY_ALIAS=... KEY_PASSWORD=... ./build.sh
```

**Both APKs must be signed with the same key.** DFInstaller injects DFReroot's
certificate, so a mismatch makes the injected key useless. The release workflow
compares the two certificate digests and fails if they differ.

### The version is derived, and lives in no file

`app/build.gradle.kts` and `installer/build.gradle.kts` must **never** contain a
`versionCode`/`versionName` literal again. Both read one pair injected through
`DFR_VERSION_NAME` / `DFR_VERSION_CODE` (root `build.gradle.kts`), which
`tools/resolve_release_version.sh` derives per release run: an empty tag box
bumps the greatest existing tag's patch, an explicit tag or a tag push names the
version, anything undecidable refuses. `versionCode` is
`major*10000 + minor*100 + patch`.

The three properties that make this fail-closed, each guarded by
`tools/profile_binding_audit.py`:

- **an absent pair refuses**; it never defaults to something publishable. A
  default would compile one version into an APK published under another, and
  `AutoRootPolicy` binds a qualification to `versionCode` *and* `versionName`;
- `release.yml` **reads the version back out of both built APKs** and refuses on
  a mismatch, because an injection nobody checks is not an invariant;
- nothing reads a version *out of the tree* — that is what made the tag and the
  APKs able to disagree in the first place.

Reintroducing a literal "so a local build has a version" is not the fix:
`./build.sh` sets `0.0.0-dev` (code 1) explicitly, which is honest about not
being a release.

The release must contain both APKs, `SHA256SUMS.txt` and `build-provenance.txt`,
and the `assets/df_reroot.apk` bundled inside the installer must be
**byte-identical** to the published `df_reroot.apk` — `tools/ci_build_audit.sh`
proves this.

### 6.1 GitHub Actions: signed CI previews and manual releases

- `.github/workflows/ci.yml` runs on pull requests and can also be dispatched manually.
  Offline Gate A/H/F/G tests and security audits must pass before Gate E builds
  and audits the native package. **Owner decision 2026-12-19:** every successful
  CI build uses the existing signing key for both APKs and uploads an installable
  preview artifact with one-day retention. It includes the APKs, SHA-256 sums
  and build provenance. Missing signing credentials must fail the build rather
  than substitute an incompatible certificate. This replaces the previous
  restriction that only releases could use the signing key.
- `.github/workflows/release.yml` remains the separate path that publishes a
  version tag and stable GitHub Release. CI artifacts are temporary review
  outputs; they do not create tags or GitHub Releases. The CI workflow keeps
  read-only repository permissions.
- The CI preview versionCode is derived from the next release tag and its
  versionName carries a CI suffix. Both APKs must have matching certificates
  and version pairs. A later stable build may use the same versionCode.
- A passing CI run proves host tests, compile and packaging only. It does not
  replace the firmware/device compatibility and evidence gates.
- Do not publish a release or run hardware operations without the owner's
  specific instruction. Keep local commands in §5 usable for fast checks.

### 6.2 Every change goes through a pull request

**Never commit or push directly to `main`** unless the owner explicitly says to
in that request. Work on a branch, open a PR, and let the owner decide when it
lands. This holds for documentation and one-line fixes as much as for code —
"it was trivial" is not an exemption, because the PR is also the record of what
changed and why.

A standing instruction to develop on a named branch is not permission to bypass
the PR; it is where the PR comes from. Rewriting history on a branch you did not
create is separately out of bounds.

### 6.3 Releases are published as stable, not pre-release

**Publish releases as the stable/latest release.** `release.yml` defaults
`prerelease` to `false`, and that default stands; marking one as a pre-release
is an explicit choice the owner makes, not something an agent does because a
gate is unverified.

This is not a softening of anything. The pre-release flag is a GitHub label on a
download page; it never gated anything. What actually protects the device is the
fail-closed chain inside the APK, which refuses on its own evidence and is
unaffected by how the release is labelled. The compatibility state is
communicated where it can be precise — the release notes, generated by
`tools/release_notes.py` from the compiled profile, which state every gate and
say plainly when and why the build will refuse.

So: keep the notes generated and truthful, and do not hand-write release prose.
The one failure this pair must never produce is a release whose notes claim a
gate state the shipped profile does not have.

## 7. Things that look like defects and are not

- **`libexp.so` is arm64-only.** A load failure on an x86_64 emulator is
  expected and non-fatal, so the Java hop stays testable there.
- **The JNI package name `org.lsposed.lspromise.DirtyFrag` is load-bearing.**
  `exp.c` registers `Java_org_lsposed_lspromise_DirtyFrag_*` and `JNI_OnLoad`
  looks the class up by that name. Renaming either side breaks linkage.
- **`REFERENCE_DIRTYFRAG_FIX_ABSENT=CONFIRMED`** is an independent static fact.
  It is not proof of exploitability and must not be used to promote any gate.
- **The kernel release string parsing to `android15`** is kernel-*family* module
  selection. It is not identity, and it never substitutes for the identity gate.
- **A run that refuses at a gate and writes nothing is the tool working.** Do not
  "fix" it by weakening the gate.

---

## 8. Working conventions

- **Write the reason, not the change.** Comments in this repository explain why
  a boundary exists and what breaks without it, because the next agent's failure
  mode is deleting something that looks redundant. Match that density.
- **Never promote a gate without independent evidence for every boundary it
  covers**, and record the evidence in `docs/S25U_ZZIC_COMPATIBILITY.md`.
- **Keep documentation behind the code, not ahead of it.** Release notes are
  generated from the profile precisely because hand-written prose once
  advertised blockers the build had already cleared. When a doc states a fact
  that can change, either generate it or say where the authoritative copy is.
- **Report refusals as refusals.** If a gate blocks the work you were asked to
  do, say so and say which evidence would unblock it. Do not route around it.
