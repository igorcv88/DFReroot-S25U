# Proposal: a per-phase timing record for the soft-reboot dispatch

Status: **proposal, not implemented.** It touches `DfrSoftRebootReceiver`, the
path that took this device down once (AGENTS.md §3.6.1). Nothing here changes
until the owner decides.

## 1. The question it answers

From `CHAIN_SOFT_REBOOT` to ksud's `init_event: stop` (the framework teardown),
boot `e8146b67` spent ~1 395 ms, and in both boots where it can be bounded the
dispatch-to-restarted-`boot_progress_start` interval was ~2.65 s. That is now
the largest single block between the end of the boot animation and the end of
lock-screen exposure, larger than post-root.

It cannot be decomposed today, and no collector can fix that:

- the `main` logcat buffer holding the receiver's lines rotates within seconds
  of the restart; collected at 62 s it began 0.5 s too late, at 116 s it began
  after the restart;
- `/data/system/dfreroot-softreboot-trace` is single-slot by design: it keeps
  only the last phase, so it answers "how far" and never "how long each step".

What is known of the ~1 395 ms in `e8146b67`:

| interval | ms | attribution |
|---|---|---|
| `CHAIN_SOFT_REBOOT` → receiver's first log line (`DFR_SU_STEP=OK` of the probe) | ~545 | **none** |
| that line → ksud `command: SoftReboot` | ~334 | precheck, health write, second transport — not split |
| ksud `SoftReboot` → `stop` | ~516 | ksud + module `emulated-soft-reboot.sh`; not this app's code |

## 2. What the 545 ms contains, read from the code

Between `sendBroadcast` in `DfrEarlyRootService` and the probe's first log line
the code performs, in order (`DfrSoftRebootReceiver.dispatch`,
`RootTransport.prepare`):

1. broadcast delivery to `DfrSoftRebootReceiver.onReceive`, then a new thread;
2. `traceSoftReboot("DISPATCH_ENTERED")` — an atomic, fsync'd write
   (stage, read back, fsync, rename, directory fsync);
3. the boot-health snapshot (property reads), post-root record read, live SELinux;
4. `traceSoftReboot("PREPARE")` — second fsync'd write;
5. `RootTransport.prepare`: `KsudStage.stageFromAssets` (re-stages the 5.8 MB
   daemon from the APK and verifies it) and `sha256File` of the staged copy;
6. `traceSoftReboot("TRANSPORT_READY")` — third fsync'd write;
7. `probeAndHashAsRoot`: the root transport, which runs `sha256sum` over the
   candidate daemons as root.

After it, before the exec: `PROBE_RETURNED` trace, the lock claim, `CLAIMED`
trace, the pre-exec boot-health record (each fsync'd), then `execPinnedDaemon`,
whose launcher hashes the 5.8 MB daemon once more before `execveat`.

So the path holds about seven durable writes (≈14 fsyncs) and four SHA-256
passes over 5.8 MB, all during the busiest seconds of the boot. **That is a list
of candidates, not a finding.** Which of them, if any, carries the time is
exactly what is unmeasured — this repository has twice planned an optimisation
on an attribution read from where a line sits rather than from a measurement
(HANDOFF §9). This proposal exists to avoid a third.

## 3. The proposal

A new record, `/data/system/dfreroot-softreboot-timing`, **separate from the
trace**, holding one monotonic stamp per boundary:

| key | stamped at |
|---|---|
| `sent_ms` | in `DfrEarlyRootService`, immediately before `sendBroadcast`; carried in a new intent extra |
| `received_ms` | first line of `onReceive` (main thread) |
| `thread_ms` | first line of the `dfr-softreboot` thread |
| `entered_traced_ms` | after `traceSoftReboot("DISPATCH_ENTERED")` returns |
| `inputs_ms` | after the health snapshot and record reads |
| `prepare_traced_ms` | after `traceSoftReboot("PREPARE")` |
| `transport_prepared_ms` | after `RootTransport.prepare` (stage + verify + hash) |
| `transport_traced_ms` | after `traceSoftReboot("TRANSPORT_READY")` |
| `probe_returned_ms` | after `probeAndHashAsRoot` |
| `claimed_ms` | after `claimSoftReboot` + `traceSoftReboot("CLAIMED")` |
| `health_written_ms` | after the pre-exec boot-health record |
| `exec_start_ms` | immediately before `execPinnedDaemon` |
| `exec_returned_ms` | when it returns |

plus `boot_id`, `outcome` and, for each fsync'd write, nothing extra: the
difference between adjacent stamps is the write's cost.

### Three properties, and why each is load-bearing

1. **Stamps are kept in memory and written once, after `execPinnedDaemon`
   returns.** Writing per phase would add the very I/O being measured to the
   path being measured. The exec returns before the teardown (`EXEC_OUTCOME=
   RETURNED` at 00.956, ksud `stop` at 01.437 in `e8146b67`), and a userspace
   restart does not drop the page cache, so a write at that point survives the
   soft reboot. Only a kernel panic would lose it — and the existing
   single-slot trace already covers that case, unchanged.
2. **It is telemetry, not a pre-operation record, so a failed write refuses
   nothing.** §3.6.1/§3.11's "a trace that cannot be written refuses the step"
   applies to the record that *precedes* a privileged step. That record
   (`traceSoftReboot`) stays exactly as it is, with its refusals. This one is
   written after the last privileged step this process takes; a failure is
   logged and nothing else. Making it refusing would change when a teardown is
   refused, which is out of scope and needs its own evidence.
3. **The decision path does not read it.** Nothing in `SoftRebootPolicy`,
   `SoftRebootHealthPolicy` or the gates consumes the file. An audit guard in
   `tools/profile_binding_audit.py` asserts that the timing record is written
   only after `execPinnedDaemon` and that no policy class references its path.

The collector gains one line to archive it (`42_timing.txt`).

### What it does not do

- It does not change any gate, refusal, record format or the order of steps.
- It does not decompose the ~516 ms inside ksud; that belongs to
  RMGLabs-Payloads and is read from ksud's own log.
- It shortens nothing. Any change to the path comes after a few boots of
  numbers, as a separate proposal naming the step it removes and its evidence.

## 4. Cost and risk

- Runtime: ~13 `SystemClock.elapsedRealtime()` reads and one small non-fsync'd
  write after the exec. Negligible beside the measured interval.
- Risk: the edit touches the receiver's body. The added code cannot alter
  control flow if every stamp is a plain assignment and the single write sits
  in its own `try` after the exec outcome is computed. The negative test is the
  audit guard above; there is no Android runtime here to test the receiver
  itself (AGENTS.md §5).

## 5. What the owner is asked to decide

1. Approve the record as specified (memory stamps, one post-exec write,
   non-refusing, unread by policy), or
2. ask for a variant: e.g. stamps only around the four hashes and the seven
   writes, or durable per-phase writes despite their cost.

Nothing is implemented until one of these is chosen.
