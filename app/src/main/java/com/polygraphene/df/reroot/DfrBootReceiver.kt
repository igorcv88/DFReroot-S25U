package com.polygraphene.df.reroot

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.Build
import android.os.SystemClock
import android.util.Log
import java.util.concurrent.Executors

/**
 * BOOT_COMPLETED entry point for Auto Root.
 *
 * It decides nothing. Its whole job is to notice that a boot finished and hand
 * the question to [DfrAutoRootService], which re-derives every permission from
 * [AutoRootPolicy] and observed device state. An intent - from the system, from
 * RMGLabs, from anything - is a request to consider running, never authority to
 * run. The only shortcut taken here is the cheap opt-in read, so a device that
 * never qualified does not start a service to be told so.
 *
 * `exported="true"` in the manifest is required because BOOT_COMPLETED arrives
 * from the system rather than from this app's own components. It is a protected
 * broadcast that only the system may send, and the action is compared here
 * anyway; anything that did reach this receiver would still face the full local
 * policy, whose first requirement is a qualification record no external sender
 * can produce.
 */
class DfrBootReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent?) {
        val arrivalMs = try {
            SystemClock.elapsedRealtime()
        } catch (t: Throwable) {
            Log.e(TAG, "[DFR][AUTOROOT] receiver monotonic clock unavailable: $t")
            -1L
        }
        val action = intent?.action
        /*
         * Shutdown is the standing enablement's one action, and it is handled
         * before anything else because the budget here is the firmware's, not
         * ours: ACTION_SHUTDOWN gives every receiver on the device about ten
         * seconds between them.
         *
         * Synchronously, on this looper, unlike every other dispatch in this
         * file. The usual argument for a thread is that this looper is
         * system_server's and delaying it delays the boot - at shutdown there is
         * no boot left to delay, and a worker thread the process is about to
         * lose is how a re-arm silently does not happen.
         */
        if (action == Intent.ACTION_SHUTDOWN || action == ACTION_REBOOT) {
            rearmForNextBoot(context, action)
            return
        }
        if (action != Intent.ACTION_BOOT_COMPLETED &&
            action != Intent.ACTION_LOCKED_BOOT_COMPLETED) {
            Log.i(TAG, "[DFR][AUTOROOT] ignoring unexpected action=$action")
            return
        }
        Log.i(TAG, "[DFR][AUTOROOT][TIMELINE] receiver_arrival" +
            " action=$action elapsed_ms=$arrivalMs")
        /*
         * Early Integrated Root's deterministic trigger, FIRST and off this
         * looper.
         *
         * First, because everything after it on this thread - the opt-in read,
         * Auto Root's startService - is time taken out of the only budget this
         * path has: the boot animation is still on the screen and the chain
         * needs every millisecond of it. Off the looper, because this is
         * system_server's main looper (the app declares
         * `android:process="system"`), and the dispatch does an AMS reflection
         * sweep plus several fsync'd appends - inline, that would delay the boot
         * it is trying to get ahead of.
         *
         * Why this broadcast is a trigger at all: the persisted job is a floor,
         * not a deadline. On 2026-10-13 the scheduler called it back at
         * 521.707 s, 401 s past the early window, in a boot that had already
         * completed and whose animation had already exited. AMS dispatches
         * LOCKED_BOOT_COMPLETED at a fixed point of user 0's
         * unlock-for-locked-boot - 2.69-2.90 s after the job callback on the
         * boots where the job did fire - so it is later at best and bounded,
         * which the job is not.
         *
         * It authorises nothing. EarlyRootPolicy refuses unless an arming is on
         * disk, bound to this boot and unclaimed, the build is qualified, the
         * animation is still up and the boot has not completed - and this
         * broadcast is not evidence for any of that.
         */
        if (action == Intent.ACTION_LOCKED_BOOT_COMPLETED) {
            dispatchEarlyRoot(context, arrivalMs)
        }
        /*
         * The runtime registration for the shutdown broadcast, AFTER the early
         * dispatch for the reason given above: that dispatch owns the first
         * milliseconds of this looper and a binder call to AMS is not free.
         *
         * Unconditional, and not keyed on the standing enablement. The gate that
         * decides whether a re-arm may happen is EarlyRootPolicy.evaluateRearm,
         * reached through the one handler; reading the enablement HERE as well
         * would put a second copy of that decision on a second code path, which
         * is 3.2 at the scale this receiver operates on. What is registered is
         * one object in a process the platform keeps for the whole boot anyway.
         */
        ensureShutdownReceiverRegistered(context)
        /*
         * LOCKED_BOOT_COMPLETED arrives before the user unlocks; BOOT_COMPLETED
         * after. Both are accepted because the state this needs lives in
         * device-protected storage, and the policy's own one-attempt-per-boot
         * journal - not the number of broadcasts - is what keeps a single attempt
         * single.
         */
        /*
         * The verdict is logged, not a boolean. This line used to read "not opted
         * in for this build" for every reason isOptedIn() could be false - an
         * absent record, an unreadable one, a version bump, a changed ksud digest,
         * a firmware update, or a deliberate opt-out - and step 7 of
         * docs/AUTO_ROOT.md needs to observe the LAST of those specifically. A
         * reader who has to guess which one fired is reading no evidence at all.
         */
        /*
         * optInVerdict() is a filesystem read, and it is still on this looper.
         * It no longer corrupts the early-job measurement - arrivalMs is
         * sampled above, before it - but it does sit between the broadcast and
         * DfrAutoRootService, so it can delay the automatic run. Whether that
         * matters is a question about milliseconds nobody has measured, so
         * measure it rather than restructure Auto Root on a guess: three
         * monotonic readings, logged, no extra I/O and no new file.
         */
        val optInStartMs = monotonicNow()
        val verdict = AutoRootStore.optInVerdict()
        val optInEndMs = monotonicNow()
        if (verdict != AutoRootPolicy.OPT_IN_OK) {
            Log.i(TAG, "[DFR][AUTOROOT] no automatic attempt: $verdict")
        } else {
            try {
                context.startService(Intent(context, DfrAutoRootService::class.java)
                    .setAction(action)
                    .putExtra(EXTRA_RECEIVER_UPTIME_MS, arrivalMs))
                Log.i(TAG, "[DFR][AUTOROOT] boot=$action handed to DfrAutoRootService")
            } catch (t: Throwable) {
                // Never silent: an unattended path that fails to start must say so,
                // because the alternative is a device the owner believes is rooting
                // itself and is not.
                Log.e(TAG, "[DFR][AUTOROOT] FAIL cannot start the service: $t", t)
            }
        }
        /*
         * Telemetry LAST, and off this thread.
         *
         * This receiver runs on system_server's main looper (the app declares
         * android:process="system"). The early-job marker costs two fsyncs and a
         * read-modify-write; doing that here would delay DfrAutoRootService on
         * every boot, permanently, for a temporary experiment - and it would
         * delay it by exactly the quantity the experiment is trying to measure.
         * goAsync() keeps the receiver alive while the worker persists it.
         */
        Log.i(TAG, "[DFR][AUTOROOT][TIMELINE] receiver_dispatch_cost" +
            " action=$action receiver_arrival_ms=$arrivalMs" +
            " optin_start_ms=$optInStartMs optin_end_ms=$optInEndMs" +
            " dispatch_return_ms=${monotonicNow()}")
        persistLockedBootEvidence(action, arrivalMs)
    }

    private fun monotonicNow(): Long = try {
        SystemClock.elapsedRealtime()
    } catch (_: Throwable) {
        -1L
    }

    /**
     * Re-arm the early window for the NEXT kernel boot, if standing-enabled.
     *
     * A no-op on every device the owner has not enabled, which is the default
     * and stays the default: [DfrEarlyRoot.rearmForNextBoot] answers
     * `EARLY_ROOT_REARM_NOT_ENABLED` without touching a thing.
     *
     * ## Once per shutdown, and why that guard is here rather than in the policy
     *
     * This receiver is reached twice for one shutdown by construction: the
     * manifest filter and the runtime registration both route here, and on a
     * reboot both may arrive. A second re-arm is not dangerous (it mints a new
     * generation and replaces the job), it is just the one thing there is no
     * time for in a ten-second window. The flag is process-scoped, and this
     * app's process IS system_server, so it lives exactly as long as the boot it
     * belongs to.
     *
     * ## Which delivery works here
     *
     * The Intent reference says of ACTION_SHUTDOWN: "As of Build.VERSION_CODES.P
     * this broadcast is only sent to receivers registered through
     * Context.registerReceiver". This app targets API 36, so the MANIFEST filter
     * for it is expected not to fire - an earlier note here said AOSP had done
     * this "in some versions", which understated a contract that has held since
     * Android 9. That is what the runtime registration is for. ACTION_REBOOT
     * carries no equivalent restriction in that same reference, so the manifest
     * filter may still serve it; whether this platform broadcasts it at all is
     * what remains unverified, and it is a reboot rather than a power-off
     * either way.
     *
     * A discharge to the battery cutoff is NOT a power loss from this receiver's
     * point of view: the platform runs its ordinary shutdown sequence, so
     * ACTION_SHUTDOWN is broadcast and the runtime registration receives it.
     * That case is the reason this registration exists rather than being an
     * optimisation - on a device whose owner does not reboot, it is the only
     * unattended shutdown there is.
     *
     * The documented case is covered by [ensureShutdownReceiverRegistered],
     * which is why this handler can be reached twice in one shutdown and why the
     * guard above is not decorative. The line below names the action AND the
     * delivery that reached us, so the next physical shutdown measures which of
     * the two actually arrives instead of it being reasoned about a fifth time
     * (AGENTS.md 3.6.1's closing note).
     */
    private fun rearmForNextBoot(context: Context, action: String) {
        if (!rearmAttempted.compareAndSet(false, true)) {
            Log.i(TAG, "[DFR][EARLY_ROOT] REARM already attempted in this boot;" +
                " ignoring action=$action")
            return
        }
        val appContext = context.applicationContext ?: context
        val elapsed = monotonicNow()
        Log.i(TAG, "[DFR][EARLY_ROOT] REARM_TRIGGER action=$action" +
            " elapsed_ms=$elapsed")
        /*
         * THE RECORD PRECEDES THE STEP, and a record that cannot be written
         * refuses it (AGENTS.md 3.6.1).
         *
         * This used to report its outcome through Log.i alone, and on
         * 2026-12-23 that cost a whole diagnosis: the early path did not
         * dispatch, the job was absent from the scheduler, the device was cold
         * so the thermal restriction behind three earlier failures was ruled
         * out - and nothing on disk could separate "arm() refused this attempt"
         * from "this attempt never happened". Those two have opposite fixes.
         * The log buffer of the boot in question had rotated hours earlier,
         * which is the normal case and not bad luck.
         *
         * Refusing on a failed pre-write is the fail-closed direction and the
         * one 3.11 already documents: the degradation is "no early run", never
         * "an early run nobody authorised". Re-arming with no record would
         * reproduce exactly the state that was undiagnosable.
         */
        val bootId = DfrRootCoordinator.readBootId()
        val preFailure = EarlyRootStore.writeRearm(
            bootId, action, delivery(), EarlyRootPolicy.ATTEMPT_PENDING, elapsed, "")
        if (preFailure != null) {
            Log.e(TAG, "[DFR][EARLY_ROOT] ATTEMPT_REFUSED_NO_RECORD $preFailure")
            return
        }
        var outcome = EarlyRootPolicy.ATTEMPT_THREW
        var detail: String
        var persist: String? = null
        var persistWaitMs = -1L
        try {
            val line = DfrEarlyRoot.rearmForNextBoot(appContext)
            outcome =
                if (EarlyRootPolicy.armOutcome(line) == EarlyRootPolicy.ARM_OUTCOME_ARMED) {
                    EarlyRootPolicy.ATTEMPT_ARMED
                } else {
                    EarlyRootPolicy.ATTEMPT_REFUSED
                }
            detail = line
            Log.i(TAG, "[DFR][EARLY_ROOT] REARM_RESULT $line")
            /*
             * Only an ARMED attempt has a job to wait for. The wait happens
             * AFTER schedule() and BEFORE this receiver returns, because the
             * return is what lets ShutdownThread move on and take system_server
             * - and the job store's delayed write - down with it. See
             * EarlyRootPolicy PERSIST_* for the mechanism, the budget and why
             * none of the verdicts refuses anything.
             */
            if (outcome == EarlyRootPolicy.ATTEMPT_ARMED) {
                val reading = awaitJobPersisted(EarlyRootPolicy.generationFromArmLine(line))
                persist = reading.first
                persistWaitMs = reading.second
                Log.i(TAG, "[DFR][EARLY_ROOT] REARM_PERSIST=$persist" +
                    " waited_ms=$persistWaitMs")
            }
        } catch (t: Throwable) {
            // Never silent, for the reason the Auto Root failure path gives: a
            // device the owner believes re-arms itself and does not is worse
            // than one that says it could not.
            detail = "threw $t"
            Log.e(TAG, "[DFR][EARLY_ROOT] REARM FAILED: $t", t)
        }
        /*
         * The outcome write is NOT allowed to refuse anything - the re-arm has
         * already happened by now, and refusing after the fact would only
         * discard the one thing worth keeping. A failure here leaves the
         * PENDING record, which reads as "the attempt began and its end was not
         * recorded" rather than as a clean state.
         */
        val postFailure = EarlyRootStore.writeRearm(
            bootId, action, delivery(), outcome, elapsed, detail, persist, persistWaitMs)
        if (postFailure != null) {
            Log.e(TAG, "[DFR][EARLY_ROOT] REARM_OUTCOME_LOST $postFailure")
        }
    }

    /**
     * Wait, bounded, until the job store on disk carries this arming.
     *
     * Returns a PERSIST_* verdict and the milliseconds spent. Never throws and
     * never refuses: the job is already scheduled, so the worst a failure here
     * can do is record UNCHECKABLE or UNCONFIRMED and let the shutdown go on.
     *
     * Synchronous on this looper, for the reason the shutdown branch already
     * runs synchronously: returning is what releases ShutdownThread. It reads
     * every `jobs*.xml` under the store directory (split per-uid files and the
     * single legacy file alike) because which one holds uid 1000's jobs is the
     * platform's choice, and reads them whole - a store of a few hundred jobs is
     * small, and the generation can sit anywhere in it.
     */
    private fun awaitJobPersisted(generation: String?): Pair<String, Long> {
        val start = monotonicNow()
        if (generation == null || start < 0) {
            return Pair(EarlyRootPolicy.PERSIST_UNCHECKABLE, -1L)
        }
        val dir = java.io.File(JOB_STORE_DIR)
        var sawAnyFile = false
        while (true) {
            val files = try {
                dir.listFiles()?.filter { it.name.startsWith("jobs") && it.name.endsWith(".xml") }
            } catch (_: Throwable) {
                null
            }
            if (files != null) {
                for (f in files) {
                    val bytes = try {
                        f.readBytes()
                    } catch (_: Throwable) {
                        null
                    } ?: continue
                    sawAnyFile = true
                    if (EarlyRootPolicy.storeContainsGeneration(bytes, bytes.size, generation)) {
                        return Pair(EarlyRootPolicy.PERSIST_CONFIRMED, monotonicNow() - start)
                    }
                }
            }
            val waited = monotonicNow() - start
            if (waited < 0) return Pair(EarlyRootPolicy.PERSIST_UNCHECKABLE, -1L)
            if (waited >= EarlyRootPolicy.PERSIST_WAIT_BUDGET_MS) {
                // Nothing readable at all is a different fact from "read and not
                // there" (AGENTS.md 3.7): the first says nothing about the job.
                return Pair(
                    if (sawAnyFile) EarlyRootPolicy.PERSIST_UNCONFIRMED
                    else EarlyRootPolicy.PERSIST_UNCHECKABLE,
                    waited)
            }
            try {
                Thread.sleep(EarlyRootPolicy.PERSIST_POLL_MS)
            } catch (_: InterruptedException) {
                return Pair(EarlyRootPolicy.PERSIST_UNCHECKABLE, monotonicNow() - start)
            }
        }
    }

    /**
     * Which DELIVERY reached us, read from identity.
     *
     * The runtime registration holds one specific instance of this class, so
     * `this === shutdownReceiver` distinguishes it from an instance the
     * manifest filter created. Collapsing the two into one word would lose
     * exactly the fact the next physical shutdown is meant to settle
     * (AGENTS.md 3.7), and it is now in a durable record rather than in a log
     * line nobody will still have.
     */
    private fun delivery(): String =
        if (this === shutdownReceiver) "registered" else "manifest"

    /**
     * Hand LOCKED_BOOT_COMPLETED to the one early-root dispatch sequence, on a
     * thread of its own.
     *
     * Its own thread, not the marker worker: that executor is a single thread
     * that also carries the probe's read-modify-write and two fsyncs, and
     * serialising the one trigger that is racing the boot animation behind
     * unrelated telemetry would spend the margin this trigger exists to add.
     *
     * No `goAsync()`. A pending result keeps a receiver's PROCESS alive, and
     * this receiver is hosted in system_server, which does not get killed for
     * being idle - so the only thing it would buy here is a timeout to run out
     * of while the chain is mid-flight. The thread outlives onReceive by
     * construction.
     *
     * A thread that cannot be started is a refusal, recorded in logcat and
     * nowhere else - the dispatch's own durable trace begins inside it, and
     * writing a trace step from this looper is what the thread exists to avoid.
     * The job trigger, if the scheduler calls back in this boot, still covers it.
     */
    private fun dispatchEarlyRoot(context: Context, arrivalMs: Long) {
        val appContext = context.applicationContext ?: context
        val task = Runnable {
            try {
                DfrEarlyRootDispatch.gateAndDispatch(
                    appContext,
                    EarlyRootPolicy.TRIGGER_LOCKED_BOOT,
                    EarlyRootPolicy.STEP_TRIGGER_ENTERED,
                    arrivalMs,
                    /*
                     * Asserted, not observed: there is no live callback here, so
                     * these are the identity this runtime would have armed in and
                     * the policy compares them against the arm record. The
                     * generation is resolved the same way inside the dispatch,
                     * and the comment there says plainly why that is
                     * self-consistency rather than scheduler evidence.
                     */
                    DfrEarlyRoot.JOB_ID,
                    DfrEarlyRoot.namespaceForRuntime(),
                    "",
                ) { false }
            } catch (t: Throwable) {
                Log.e(TAG, "[DFR][EARLY_ROOT] locked-boot trigger failed", t)
            }
        }
        try {
            Thread(task, "dfr-early-root-trigger").apply { isDaemon = true }.start()
        } catch (t: Throwable) {
            Log.e(TAG, "[DFR][EARLY_ROOT] TRIGGER=UNAVAILABLE reason=thread_start" +
                " ($t); refusing to run the dispatch on system_server's looper")
        }
    }

    /**
     * Persist the locked-boot timestamp on a worker, and only while the probe
     * experiment is actually armed.
     *
     * The arm check is not an optimisation. Without it every boot of every
     * install pays for a marker nobody will read, which is instrumentation
     * changing the system it instruments long after the question was answered.
     */
    private fun persistLockedBootEvidence(action: String?, arrivalMs: Long) {
        val locked = action == Intent.ACTION_LOCKED_BOOT_COMPLETED
        val booted = action == Intent.ACTION_BOOT_COMPLETED
        if (!locked && !booted) return
        val pending = try {
            goAsync()
        } catch (t: Throwable) {
            Log.e(TAG, "[DFR][EARLY_JOB] goAsync unavailable: $t")
            null
        }
        val task = Runnable {
            try {
                /*
                 * The post-restart half of the soft-reboot boot-health record,
                 * and only on BOOT_COMPLETED.
                 *
                 * An emulated soft reboot re-delivers BOTH broadcasts in the same
                 * boot, and LOCKED_BOOT_COMPLETED is the earlier one - it arrives
                 * before `sys.boot_completed` is 1, so Samsung's handshake cannot
                 * have converged yet by construction. Sampling there would record
                 * BOOT_HEALTH_PENDING on every run and the record writes once, so
                 * the measurement would be spent on a reading that cannot answer
                 * the question. BOOT_COMPLETED is the first point at which a
                 * converged answer is even possible.
                 */
                /*
                 * BOTH broadcasts, unlike the soft-reboot health record below.
                 * A hold holds `dev.bootcomplete` at 0, so BOOT_COMPLETED may
                 * never arrive in a boot a hold went wrong in.
                 */
                completeBootanimHoldRecord(if (booted) "BOOT_COMPLETED" else "LOCKED_BOOT_COMPLETED")
                if (booted) completeSoftRebootHealth()
                if (locked) recordLockedBoot(arrivalMs) else retryPendingFinalize()
                /*
                 * The early path's locked-boot timestamp, as an observation.
                 *
                 * Separate from the dispatch trigger on purpose: that one may
                 * refuse, and once an arming is claimed it stands down without
                 * writing anything. This line is what keeps the moment
                 * LOCKED_BOOT_COMPLETED arrived - and the boot-state properties
                 * at that moment - in the evidence file of the boot being
                 * measured. On the first PASS boot it was the only record
                 * placing the animation's exit within 2.5 s.
                 */
                if (locked) recordEarlyRootLockedBoot(arrivalMs)
                /*
                 * The comparison point for Early Integrated Root, taken by the
                 * one component that is not part of what it measures.
                 *
                 * The first milestone is an ORDERING - POST_ROOT_COMPLETE before
                 * BOOT_COMPLETED - and the early path cannot time itself against
                 * a broadcast it never receives. This is the uninvolved observer:
                 * it writes no decision, reads nothing it then acts on, and only
                 * appends when this boot already has an early-root trace.
                 */
                if (booted) recordEarlyRootBootCompleted(arrivalMs)
            } catch (t: Throwable) {
                Log.e(TAG, "[DFR][EARLY_JOB] LOCKED_BOOT_MARKER=FAIL $t", t)
            } finally {
                try {
                    pending?.finish()
                } catch (t: Throwable) {
                    Log.e(TAG, "[DFR][EARLY_JOB] pending result finish failed: $t")
                }
            }
        }
        try {
            worker.execute(task)
        } catch (t: Throwable) {
            /*
             * Lose the evidence, never the invariant.
             *
             * Running inline here would put the read-modify-write and two
             * fsyncs back on system_server's main looper - the exact defect
             * this whole path exists to remove - and it would do it on the
             * failure path, where nobody is watching. A fail-closed design
             * does not keep a fallback that reproduces the thing it forbids.
             * An unwritten marker costs one boot of the experiment; a blocked
             * looper corrupts the measurement and delays Auto Root.
             */
            Log.e(TAG, "[DFR][EARLY_JOB] LOCKED_BOOT_MARKER=UNKNOWN" +
                " reason=worker_unavailable ($t); refusing to record on the " +
                "main looper")
            try {
                pending?.finish()
            } catch (f: Throwable) {
                Log.e(TAG, "[DFR][EARLY_JOB] pending result finish failed: $f")
            }
        }
    }

    /**
     * Complete the soft-reboot boot-health record, if this boot has a pending
     * pre-exec half.
     *
     * Self-contained and fully guarded, because it runs on the shared worker
     * ahead of the early-job evidence and must not be able to take that with it.
     * It never creates a record: a BOOT_COMPLETED that follows no dispatch leaves
     * nothing behind, so a record's existence keeps meaning "a dispatch reached
     * the exec in the boot it names".
     *
     * This is the only observation of what the firmware made of the restart that
     * exists anywhere. The process that asked for the soft reboot was killed by
     * it, and on 2026-10-01 that left the device's own `bootchecker_timeout`
     * rollback with nothing in this app to correlate it against.
     */
    /**
     * The post half of a boot-animation hold's record, written unconditionally.
     *
     * Unconditional is the whole point. The soft-reboot health record is scoped
     * to boots where a teardown was dispatched, which is correct for the
     * teardown's question and blind to the hold's: a hold pins
     * `dev.bootcomplete` at 0, so it can cause a `bootchecker_timeout` in a boot
     * that never dispatched anything. Under a gate, that boot would leave no
     * reading - which is exactly how this device's two rollbacks came to have
     * none. If this ever grows a condition, the next rollback is unexplained
     * again.
     *
     * Written by the RESTARTED framework when the hold preceded a teardown, and
     * by this one when it did not; either way a different reader than the writer
     * of the pre half, in the same boot (AGENTS.md 3.6.2).
     */
    private fun completeBootanimHoldRecord(which: String) {
        try {
            val stored = AutoRootStore.bootanimHold() ?: return
            if (stored == AutoRootPolicy.RECORD_UNREADABLE) {
                Log.e(TAG, "[DFR][BOOTANIM] a hold record exists and cannot be read")
                return
            }
            val bootId = DfrRootCoordinator.readBootId()
            if (bootId.isEmpty() || !stored.contains("boot_id=$bootId")) {
                // A record from an earlier boot says nothing about this one, and
                // merging the two would be the cross-boot combination 3.8
                // forbids.
                return
            }
            /*
             * Appended, never skipped, and taken at BOTH broadcasts.
             *
             * LOCKED_BOOT_COMPLETED arrives before `sys.boot_completed` is 1, so
             * its reading cannot show a converged handshake - but a hold pins
             * `dev.bootcomplete` at 0, so BOOT_COMPLETED may never arrive in the
             * boot this record is about. Taking only the late one would leave
             * the exact boot that went wrong with nothing, which is the gap this
             * record exists to close. Two readings, each named, and the reader
             * compares them.
             */
            val post = SoftRebootHealth.snapshotDetails(SoftRebootHealth.snapshot())
            val failure = AutoRootStore.writeBootanimHold(
                stored + "post_at=" + which +
                    " post_pid=" + android.os.Process.myPid() + "\n" +
                    "post=" + post + "\n")
            Log.i(TAG, "[DFR][BOOTANIM] hold record completed" +
                (if (failure != null) " FAILED: $failure" else "") + " $post")
        } catch (t: Throwable) {
            Log.e(TAG, "[DFR][BOOTANIM] cannot complete the hold record: $t")
        }
    }

    private fun completeSoftRebootHealth() {
        try {
            /*
             * Scoped the same way the dispatch is: a device that does not assert
             * this target's model or codename never writes this record, so it has
             * nothing to complete and takes the unchanged upstream path.
             */
            if (!SoftRebootHealth.targetAnchorAsserted()) return
            val bootId = DfrRootCoordinator.readBootId()
            val outcome = SoftRebootHealth.completePostExec(bootId)
            Log.i(TAG, "[DFR][SOFT_REBOOT_HEALTH] $outcome boot_id=$bootId")
            /*
             * This broadcast is the first moment a converged answer is POSSIBLE,
             * and no single sample after it concludes anything in EITHER
             * direction. A first PENDING may be the init trigger and the
             * `bootchecker-bootc` oneshot still in flight; a first CONVERGED may
             * be a device that reboots two minutes later, which is what the
             * incident did. So the observation is handed to a bounded observer
             * that outlives this broadcast and closes its window on TIME, never
             * on a verdict - including a good one.
             *
             * The observer is not started on this receiver's shared worker: that
             * executor also carries the early-boot evidence, and a multi-minute
             * poll on it would serialise unrelated work behind this one.
             */
            val o = SoftRebootHealth.observe(bootId)
            if (o.state == SoftRebootHealthPolicy.OBS_POST_EXEC && !o.postWindowClosed) {
                SoftRebootHealth.startSettleObserver(bootId)
            }
        } catch (t: Throwable) {
            Log.e(TAG, "[DFR][SOFT_REBOOT_HEALTH] POST_EXEC=FAIL $t", t)
        }
    }

    /**
     * The third and last chance to complete an ordering that both timestamps
     * already support.
     *
     * The two-sided convergence closes the race, but not a transient write
     * failure: if the receiver's finalize and the callback's own retry both
     * fail, the record stays PENDING for the rest of the boot with the answer
     * sitting in two files nobody compares again. BOOT_COMPLETED is the right
     * third attempt precisely because it is late and uninvolved - it is not a
     * comparison timestamp, it never touches the locked marker, and it is off
     * the early-trigger path entirely.
     *
     * It can only ever move PENDING to a verdict the stored timestamps already
     * imply. It writes no new time and creates no marker.
     */
    private fun retryPendingFinalize() {
        val armRecord = EarlyBootProbeStore.readArm() ?: return
        if (armRecord == AutoRootPolicy.RECORD_UNREADABLE ||
            EarlyBootProbePolicy.parseArm(armRecord) == null) {
            return
        }
        val probeRecord = EarlyBootProbeStore.readProbe() ?: return
        if (probeRecord == AutoRootPolicy.RECORD_UNREADABLE) {
            Log.i(TAG, "[DFR][EARLY_JOB] LATE_FINALIZE=SKIP probe record unreadable")
            return
        }
        val probe = EarlyBootProbePolicy.parseProbe(probeRecord)
        if (probe == null) {
            Log.i(TAG, "[DFR][EARLY_JOB] LATE_FINALIZE=SKIP probe record malformed")
            return
        }
        // Only a record still missing its verdict. Anything else is settled.
        if (probe.lockedBootState != EarlyBootProbePolicy.LOCKED_PENDING) return
        val bootId = DfrRootCoordinator.readBootId()
        if (bootId.isEmpty()) {
            Log.e(TAG, "[DFR][EARLY_JOB] LATE_FINALIZE=FAIL boot_id unavailable")
            return
        }
        val failure = EarlyBootProbeStore.finalizeFromStoredLockedBoot(bootId)
        if (failure != null) {
            Log.e(TAG, "[DFR][EARLY_JOB] LATE_FINALIZE=FAIL $failure")
        } else {
            Log.i(TAG, "[DFR][EARLY_JOB] LATE_FINALIZE=ATTEMPTED boot_id=$bootId")
        }
    }

    /**
     * Append `BOOT_COMPLETED` to this boot's early-root trace, if there is one.
     *
     * The gate is "this boot already has a trace", not "an arm record exists",
     * and the difference matters. The arm record outlives its cycle, so keying on
     * it would make every boot of every install pay two writes for a cycle that
     * is spent - instrumentation changing the system it instruments long after
     * the question was answered. A trace whose first step names THIS boot means a
     * dispatch happened here and the ordering is still being established.
     *
     * It can only ever add one line. It writes no verdict, takes no decision from
     * what it reads, and a failure costs the comparison, never the run.
     */
    /**
     * Append `LOCKED_BOOT_COMPLETED`'s arrival to this boot's early-root trace.
     *
     * The passive half of what the dispatch trigger used to record incidentally.
     * Identical in shape to [recordEarlyRootBootCompleted] and identical in what
     * it may do: one line, once per boot, only when this boot already has a
     * trace, no decision taken from what it reads, and a failure costs the
     * measurement rather than the run.
     *
     * Why it is worth a line at all: `bootanim_exit` and `sys.boot_completed`
     * both move between `BEFORE_NATIVE` and the verdict steps, and this is the
     * only sample taken inside that window. Without it the animation's exit can
     * only be bracketed across the whole native call.
     *
     * It cannot arm, claim or dispatch anything, and it is deliberately NOT the
     * trigger: a component that may refuse is not a component that can be
     * trusted to leave a timestamp behind.
     */
    private fun recordEarlyRootLockedBoot(arrivalMs: Long) {
        val trace = EarlyRootStore.readTrace() ?: return
        if (trace == AutoRootPolicy.RECORD_UNREADABLE) {
            Log.i(TAG, "[DFR][EARLY_ROOT] LOCKED_BOOT_OBSERVED=SKIP trace unreadable")
            return
        }
        val bootId = DfrRootCoordinator.readBootId()
        if (bootId.isEmpty()) {
            Log.e(TAG, "[DFR][EARLY_ROOT] LOCKED_BOOT_OBSERVED=FAIL boot_id unavailable")
            return
        }
        // Last boot's trace is not this boot's record (AGENTS.md 3.8), and a
        // boot where the early path never wrote pays nothing.
        if (!EarlyRootPolicy.traceBelongsToBoot(trace, bootId)) return
        /*
         * Once per boot. LOCKED_BOOT_COMPLETED is re-delivered by a framework
         * restart under the same boot_id - it happened twice in the first PASS
         * boot - and the measurement is about the first arrival.
         */
        if (EarlyRootPolicy.traceHasStep(
                trace, EarlyRootPolicy.STEP_LOCKED_BOOT_OBSERVED)) {
            return
        }
        if (arrivalMs < 0) {
            Log.e(TAG, "[DFR][EARLY_ROOT] LOCKED_BOOT_OBSERVED=UNKNOWN" +
                " reason=monotonic_clock_unavailable boot_id=$bootId")
            return
        }
        val failure = EarlyRootStore.trace(
            bootId, EarlyRootPolicy.STEP_LOCKED_BOOT_OBSERVED, arrivalMs,
            EarlyRootEnv.bootState(null), "action=LOCKED_BOOT_COMPLETED"
        )
        if (failure != null) {
            Log.e(TAG, "[DFR][EARLY_ROOT] LOCKED_BOOT_OBSERVED=FAIL $failure")
            return
        }
        Log.i(TAG, "[DFR][EARLY_ROOT] LOCKED_BOOT_OBSERVED=PASS boot_id=$bootId" +
            " elapsed_ms=$arrivalMs")
    }

    private fun recordEarlyRootBootCompleted(arrivalMs: Long) {
        val trace = EarlyRootStore.readTrace() ?: return
        if (trace == AutoRootPolicy.RECORD_UNREADABLE) {
            Log.i(TAG, "[DFR][EARLY_ROOT] BOOT_COMPLETED_OBSERVED=SKIP trace unreadable")
            return
        }
        val bootId = DfrRootCoordinator.readBootId()
        if (bootId.isEmpty()) {
            Log.e(TAG, "[DFR][EARLY_ROOT] BOOT_COMPLETED_OBSERVED=FAIL boot_id unavailable")
            return
        }
        // A trace opening on another boot is last boot's record. Appending to it
        // would build one apparent sequence out of two boots (AGENTS.md 3.8);
        // EarlyRootStore rotates it instead when the early path next writes.
        if (!EarlyRootPolicy.traceBelongsToBoot(trace, bootId)) return
        /*
         * Once per boot, and the first one wins.
         *
         * ACTION_BOOT_COMPLETED is not once per kernel boot: a framework restart
         * re-delivers it under the same boot_id, which is the very property the
         * soft-reboot path relies on elsewhere. On the first PASS boot that
         * happened 66 minutes in, and the second append left the trace ending at
         * 3 982 637 ms beside the real comparison point at 42 457 ms - so a
         * reader taking the last step, as DfrEarlyRoot's row does, read a margin
         * 66 minutes wrong.
         *
         * The milestone is an ordering against the moment this boot was first
         * declared complete, so the earliest line is the one that answers it.
         */
        if (EarlyRootPolicy.traceHasStep(
                trace, EarlyRootPolicy.STEP_BOOT_COMPLETED_OBSERVED)) {
            Log.i(TAG, "[DFR][EARLY_ROOT] BOOT_COMPLETED_OBSERVED=SKIP already" +
                " recorded in boot $bootId; a re-delivered broadcast is a" +
                " different event and must not move the comparison point")
            return
        }
        if (arrivalMs < 0) {
            Log.e(TAG, "[DFR][EARLY_ROOT] BOOT_COMPLETED_OBSERVED=UNKNOWN" +
                " reason=monotonic_clock_unavailable boot_id=$bootId")
            return
        }
        val failure = EarlyRootStore.trace(
            bootId, EarlyRootPolicy.STEP_BOOT_COMPLETED_OBSERVED, arrivalMs,
            EarlyRootEnv.bootState(null), "action=BOOT_COMPLETED"
        )
        if (failure != null) {
            Log.e(TAG, "[DFR][EARLY_ROOT] BOOT_COMPLETED_OBSERVED=FAIL $failure")
            return
        }
        Log.i(TAG, "[DFR][EARLY_ROOT] BOOT_COMPLETED_OBSERVED=PASS boot_id=$bootId" +
            " elapsed_ms=$arrivalMs")
    }

    private fun recordLockedBoot(arrivalMs: Long) {
        val armRecord = EarlyBootProbeStore.readArm()
        if (armRecord == null) return
        if (armRecord == AutoRootPolicy.RECORD_UNREADABLE ||
            EarlyBootProbePolicy.parseArm(armRecord) == null) {
            Log.i(TAG, "[DFR][EARLY_JOB] LOCKED_BOOT_MARKER=SKIP no valid arm record")
            return
        }
        /*
         * Armed is not the same as resolved. The positive result we are trying
         * to observe is callback -> PENDING probe -> LOCKED_BOOT timestamp ->
         * PRE_LOCKED finalization. A breadcrumb or PENDING probe from THIS boot
         * therefore makes the marker more necessary, not less. Evidence from
         * an older fired boot is spent: this boot's timestamp cannot finalize it
         * and must not cost two fsyncs forever.
         */
        val bootId = DfrRootCoordinator.readBootId()
        if (bootId.isEmpty()) {
            Log.e(TAG, "[DFR][EARLY_JOB] LOCKED_BOOT_MARKER=FAIL boot_id unavailable")
            return
        }
        val probeRecord = EarlyBootProbeStore.readProbe()
        val callbackRecord = EarlyBootProbeStore.readCallbackEntered()
        if (!EarlyBootProbePolicy.needsLockedBootMarker(
                probeRecord, callbackRecord, bootId)) {
            Log.i(TAG, "[DFR][EARLY_JOB] LOCKED_BOOT_MARKER=SKIP cycle already resolved/spent")
            return
        }
        if (probeRecord == AutoRootPolicy.RECORD_UNREADABLE) {
            Log.i(TAG, "[DFR][EARLY_JOB] probe record unreadable; recording the " +
                "marker rather than assuming the cycle is spent")
        } else if (probeRecord != null) {
            val parsed = EarlyBootProbePolicy.parseProbe(probeRecord)
            if (parsed == null) {
                Log.i(TAG, "[DFR][EARLY_JOB] probe record malformed; recording the " +
                    "marker rather than assuming the cycle is spent")
            } else {
                Log.i(TAG, "[DFR][EARLY_JOB] probe still PENDING in this boot; " +
                    "preserving the timestamp needed to finalize it")
            }
        } else if (callbackRecord != null) {
            Log.i(TAG, "[DFR][EARLY_JOB] callback entered in this boot without a " +
                "final probe; preserving the locked-boot timestamp")
        }
        /*
         * A file that wrote successfully is not a timestamp that can be
         * compared. recordLockedBoot refuses a negative monotonic reading
         * outright, so this never logs PASS over evidence that orders nothing.
         */
        if (arrivalMs < 0) {
            Log.e(TAG, "[DFR][EARLY_JOB] LOCKED_BOOT_MARKER=UNKNOWN" +
                " reason=monotonic_clock_unavailable boot_id=$bootId")
            return
        }
        val failure = EarlyBootProbeStore.recordLockedBoot(bootId, arrivalMs)
        if (failure != null) {
            Log.e(TAG, "[DFR][EARLY_JOB] LOCKED_BOOT_MARKER=FAIL $failure")
            return
        }
        Log.i(TAG, "[DFR][EARLY_JOB] LOCKED_BOOT_MARKER=PASS" +
            " boot_id=$bootId elapsed_ms=$arrivalMs")
        // Converge with the job callback's own attempt. Whichever worker gets
        // here second completes the comparison; the first is a no-op.
        val finalizeFailure = EarlyBootProbeStore.finalizeFromStoredLockedBoot(bootId)
        if (finalizeFailure != null) {
            Log.e(TAG, "[DFR][EARLY_JOB] LOCKED_BOOT_FINALIZE=FAIL $finalizeFailure")
        }
    }

    companion object {
        const val TAG = "DFReroot"
        /** JobStore's directory: `new File(systemDir, "job")` in AOSP. */
        private const val JOB_STORE_DIR = "/data/system/job"
        const val EXTRA_RECEIVER_UPTIME_MS = "dfr_receiver_uptime_ms"

        /**
         * `Intent.ACTION_REBOOT`, spelled out.
         *
         * The constant is `@SystemApi`-adjacent in some SDK surfaces and this
         * module compiles against the public one, so naming the string keeps the
         * filter and the comparison from drifting apart - which is the only way
         * a manifest filter and an `onReceive` test ever disagree.
         */
        const val ACTION_REBOOT = "android.intent.action.REBOOT"

        /**
         * Has a re-arm already been attempted in this boot?
         *
         * Process-scoped, and this app's process is system_server: it is created
         * with the boot and dies with it, which is exactly the scope "once per
         * shutdown" needs. A durable flag would have to be cleared by something,
         * and the thing that clears it would be a new way to get two re-arms.
         */
        private val rearmAttempted = java.util.concurrent.atomic.AtomicBoolean(false)

        /**
         * Has the runtime shutdown receiver been registered in this boot?
         *
         * Process-scoped for the same reason [rearmAttempted] is, and reset on a
         * failed registration so a later boot broadcast can try again. Both boot
         * actions reach [ensureShutdownReceiverRegistered], so a device that
         * gets only one of them is still covered.
         */
        private val shutdownRegistered = java.util.concurrent.atomic.AtomicBoolean(false)

        /**
         * The receiver registered at run time: an instance of THIS class.
         *
         * Not a second receiver with a copy of the handler. The shutdown branch
         * at the top of [onReceive] is the one path a re-arm takes, whichever
         * delivery reached it, and a separate class would be a second place the
         * once-per-shutdown guard and the policy call have to be remembered
         * (AGENTS.md 3.2). Its filter carries only the two shutdown actions, so
         * this instance never sees a boot broadcast and never runs the boot
         * path.
         */
        private val shutdownReceiver = DfrBootReceiver()

        /**
         * Register for the shutdown broadcast the way the platform delivers it.
         *
         * ## Why this exists at all
         *
         * The manifest filter for `ACTION_SHUTDOWN` does not fire: the `Intent`
         * reference states that as of `Build.VERSION_CODES.P` the broadcast is
         * "only sent to receivers registered through `Context.registerReceiver`",
         * and this app targets API 36. Without this registration the standing
         * enablement re-arms on a reboot at best - and on the owner's device the
         * only unattended shutdown is the battery reaching its cutoff, which is
         * a shutdown and not a reboot. The feature would then work exactly and
         * only in the controlled reboots taken to test it.
         *
         * ## Why it costs nothing, and is not the permanent component
         *
         * An earlier note here, and the first answer to the review that raised
         * this, said a runtime registration needs "a process alive at shutdown"
         * and therefore a long-lived component. That was wrong, and wrong from a
         * premise nobody read: the manifest declares `android:process="system"`,
         * so this app's code runs inside `system_server`. The process is alive
         * for the whole boot by the platform's own construction. What is added
         * is one `BroadcastReceiver` object and one `IntentFilter` - no service,
         * no thread, no wakelock, no polling.
         *
         * ## What it still does not cover
         *
         * A power loss that does not run an orderly shutdown - a kernel panic, a
         * hardware cutoff a deep discharge did not get ahead of - broadcasts
         * nothing, so nothing re-arms and the next boot is unarmed. That
         * residual is irreducible from userspace, and it degrades the way
         * [DfrEarlyRoot.rearmForNextBoot] documents: to "no early run", never to
         * "an early run nobody authorised".
         */
        fun ensureShutdownReceiverRegistered(context: Context) {
            if (!shutdownRegistered.compareAndSet(false, true)) return
            val app = try {
                context.applicationContext ?: context
            } catch (t: Throwable) {
                // A receiver's own context may not register a long-lived
                // receiver; the application context is the one that may. If even
                // that read throws, try the context we were handed rather than
                // skip the registration silently.
                Log.e(TAG, "[DFR][EARLY_ROOT] application context unavailable: $t")
                context
            }
            val filter = IntentFilter().apply {
                addAction(Intent.ACTION_SHUTDOWN)
                addAction(ACTION_REBOOT)
            }
            /*
             * Both actions are protected broadcasts only the system may send, so
             * RECEIVER_NOT_EXPORTED is the correct flag and the platform still
             * delivers them. The fallback is NOT a weakening: a platform that
             * refuses the flagged form would otherwise leave this unregistered,
             * which is the failure this whole change exists to remove. Which
             * form took is logged, because "registered unexported" and
             * "registered without the flag" are different facts (3.7).
             */
            try {
                if (Build.VERSION.SDK_INT >= 33) {
                    app.registerReceiver(shutdownReceiver, filter,
                        Context.RECEIVER_NOT_EXPORTED)
                } else {
                    app.registerReceiver(shutdownReceiver, filter)
                }
                Log.i(TAG, "[DFR][EARLY_ROOT] SHUTDOWN_RECEIVER_REGISTERED" +
                    " exported=0 sdk=${Build.VERSION.SDK_INT}")
                return
            } catch (t: Throwable) {
                Log.e(TAG, "[DFR][EARLY_ROOT] SHUTDOWN_RECEIVER_REGISTER_FAILED" +
                    " (unexported form): $t", t)
            }
            try {
                @Suppress("UnspecifiedRegisterReceiverFlag")
                app.registerReceiver(shutdownReceiver, filter)
                Log.i(TAG, "[DFR][EARLY_ROOT] SHUTDOWN_RECEIVER_REGISTERED" +
                    " exported=UNSPECIFIED sdk=${Build.VERSION.SDK_INT}")
            } catch (t: Throwable) {
                // Reset, so the other boot broadcast of this boot can retry.
                shutdownRegistered.set(false)
                Log.e(TAG, "[DFR][EARLY_ROOT] SHUTDOWN_RECEIVER_UNREGISTERED" +
                    " - the standing enablement will not re-arm in this boot: $t", t)
            }
        }

        /*
         * Single daemon thread: the marker is a read-modify-write, and two
         * broadcasts of one boot must not race each other into it.
         */
        private val worker = Executors.newSingleThreadExecutor { runnable ->
            Thread(runnable, "dfr-locked-boot").apply { isDaemon = true }
        }
    }
}
