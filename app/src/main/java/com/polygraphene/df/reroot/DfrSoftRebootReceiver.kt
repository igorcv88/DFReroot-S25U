package com.polygraphene.df.reroot

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.util.Log

/**
 * "Apply Modules (Soft Reboot)": hands an already-rooted boot back to the
 * resident KernelSU so it re-applies the module lifecycle.
 *
 * ## What it does, and why that is not a re-root
 *
 * At the KernelSU revision this pair pins
 * (932014ab5b2c9b74a3d11e2ec4d17dd10fc9442e), `soft_reboot()` daemonises into PID
 * 1's mount namespace, runs `stop`, calls `on_post_data_fs()` again, then `start`,
 * `on_services()` and `on_boot_completed()`. The kernel is never restarted, so
 * `kernelsu.ko` stays loaded and `boot_id` stays the same; a `su` shell open
 * across the `stop` dies with the rest of userspace, which is not the same thing
 * as losing root. [SoftRebootPolicy] carries the full reading of that source.
 *
 * ## The two rules that make this safe to expose on a notification
 *
 * 1. **It cannot root anything.** There is no reference to [DfrRootCoordinator]
 *    here and there must never be one: this class may only ever ask a boot that is
 *    ALREADY rooted, by our own verified record, to re-apply modules.
 *    `tools/profile_binding_audit.py` fails if the exploit entry point appears in
 *    this file.
 * 2. **Every permission is re-derived.** The notification action is a request, not
 *    an authorisation - the same distinction [DfrBootReceiver] makes. The boot_id
 *    it carries is compared, the post-root record is re-validated for this boot,
 *    and the binary is chosen by digest rather than by path.
 *
 * ## Why "dispatched" and never "applied"
 *
 * `stop` kills this process, so nothing here can observe the outcome. And exit
 * status cannot substitute: `soft_reboot()` exits 0 both when it daemonises and
 * when it skips the operation entirely on a UAPI mismatch. The report therefore
 * stops at what is actually known.
 */
class DfrSoftRebootReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent?) {
        if (intent?.action != ACTION_APPLY_MODULES) {
            Log.i(TAG, "[DFR][SOFT_REBOOT] ignoring action=${intent?.action}")
            return
        }
        val requestBootId = intent.getStringExtra(RootNotifier.EXTRA_BOOT_ID) ?: ""
        // Stamped on the main thread, before the worker exists: the handoff's own
        // arrival is one of the intervals being decomposed.
        val receivedMs = now()
        val sentMs = intent.getLongExtra(EXTRA_SENT_MS, -1L)
        /*
         * onReceive runs on the main thread of a process that is, on this
         * firmware, system_server. Hashing a 6.5 MB binary and opening a shell
         * there would block it; a blocked system_server main thread is a watchdog
         * reboot. So nothing below this line runs here.
         */
        Thread({
            try {
                dispatch(context.applicationContext, requestBootId, receivedMs, sentMs)
            } catch (t: Throwable) {
                Log.e(TAG, "[DFR][SOFT_REBOOT] FAIL unexpected: $t", t)
                RootNotifier.notifySoftReboot(
                    context.applicationContext,
                    context.getString(R.string.notif_soft_reboot_refused),
                    "unexpected failure: $t"
                )
            }
        }, "dfr-softreboot").start()
    }

    private fun dispatch(context: Context, requestBootId: String, receivedMs: Long,
                         sentMs: Long) {
        /*
         * Two taps in quick succession give two receiver threads, and both could
         * clear the policy before either had written the lock. The persistent lock
         * alone cannot stop that: it is a durable record, not a mutex. So the
         * in-process race is closed here, first, and the exclusive on-disk claim
         * below covers the other case the persistent record is for - a process that
         * restarted within the same boot.
         *
         * This guard owns only the interval before the durable claim. Ordinary
         * refusals release it so a repaired precondition can be retried without
         * a full reboot. Once claimSoftReboot succeeds, the lease stays held for
         * this process and the on-disk lock keeps the guarantee across restart.
         */
        val lease = dispatchGuard.tryAcquire()
        if (lease == null) {
            Log.i(TAG, "[DFR][SOFT_REBOOT] REFUSED a dispatch is already in flight")
            return
        }
        try {
        val bootId = DfrRootCoordinator.readBootId()
        val timing = SoftRebootTiming(bootId)
        timing.at("sent_ms", sentMs)
        timing.at("received_ms", receivedMs)
        timing.at("thread_ms", now())
        /*
         * The receiver reached its worker, timestamped.
         *
         * Not a refusing trace, unlike PROBE_ENTER: nothing privileged has
         * happened yet, so a failed write here costs a measurement and not a
         * guarantee, and refusing on it would add a way for the chained soft
         * reboot to decline before it has done anything.
         *
         * What it buys, given that each phase REPLACES the previous one: if the
         * device dies between here and the next mark, the record names this
         * stretch instead of reading as "no dispatch ever started". That is the
         * reasoning-from-an-absence failure AGENTS.md 3.6.1 is about, and the
         * early chain's handoff made this stretch reachable pre-unlock, where
         * nothing has ever run before.
         */
        AutoRootStore.traceSoftReboot(bootId, "DISPATCH_ENTERED")
        val inputs = SoftRebootPolicy.Inputs()
        inputs.currentBootId = bootId
        inputs.requestBootId = requestBootId
        // Capture the OEM state once before dispatch. It is diagnostic only.
        val anchorAsserted = SoftRebootHealth.targetAnchorAsserted()
        val healthSnapshot = if (anchorAsserted) SoftRebootHealth.snapshot() else null
        inputs.postRootRecord = readPostRoot()
        inputs.liveSelinux = DfrRootCoordinator.readLiveSelinux()
        inputs.lockRecord = AutoRootStore.softRebootLock()
        inputs.pinnedKsudSha256 = KsudStage.pinnedKsudSha256()
        inputs.bootHealthVerdict = if (anchorAsserted) {
            SoftRebootHealthPolicy.verdict(healthSnapshot)
        } else {
            SoftRebootHealthPolicy.NOT_APPLICABLE
        }
        Log.i(TAG, "[DFR][SOFT_REBOOT_HEALTH] PRE_DISPATCH=${inputs.bootHealthVerdict}" +
            " in_scope=${if (anchorAsserted) 1 else 0} boot_id=$bootId")
        if (healthSnapshot != null) {
            Log.i(TAG, "[DFR][SOFT_REBOOT_HEALTH] PRE_DISPATCH_PROPERTIES=" +
                SoftRebootHealth.snapshotDetails(healthSnapshot))
        }
        /*
         * Everything decidable without privilege, first. A notification minted in
         * another boot, or a boot this build did not root, must be refused WITHOUT
         * asking for a root shell - the cheap refusals cost nothing and the shell
         * may prompt the operator.
         */
        val pre = SoftRebootPolicy.precheck(inputs)
        if (!pre.allow) {
            Log.i(TAG, "[DFR][SOFT_REBOOT] REFUSED ${pre.reason}")
            RootNotifier.notifySoftReboot(
                context, context.getString(R.string.notif_soft_reboot_refused), pre.reason
            )
            return
        }

        /*
         * Prepare the exact DFR helper in /data/system. The active DFR KernelSU
         * module permits GRANT_ROOT only when this helper and its real parent carry
         * the policy-owned system_server SID. Its task name is defense in depth,
         * not the identity boundary. The module does not allowlist uid 1000 and
         * does not expose /system/bin/su in this namespace.
         */
        if (refuseWithoutTrace(context, bootId, "PREPARE")) return
        /*
         * AGENTS.md 3.6.1's gate, decided here because this is the only layer
         * that can read the evidence. The driver-fd supercall itself is not
         * what took this device down - the panic record shows the fd installed
         * and the kernel dying 152 us later inside the paired module's
         * predicate, on a put_cred() that CONFIG_KSU_SAMSUNG_KDP refuses. So
         * the question is whether the module that would service the grant
         * carries the fix, and the only thing that can answer it is that
         * module's own ksud, through transport_fix=kdp-cred-1 in a record for
         * THIS boot. Absent, stale, unknown or unreadable is false, and false
         * makes the native side refuse at TRANSPORT_FIX_GATED before an inherited
         * fd, a supercall, or grant_root can be reached.
         *
         * inputs.postRootRecord is reused rather than re-read: the precheck
         * above has already accepted this boot on the strength of it, and a
         * second read could disagree with the decision already taken.
         */
        val transportFixAllowed = PostRootStatus.transportFixAllowed(
            PostRootStatus.evaluate(inputs.postRootRecord, bootId, inputs.liveSelinux)
        )
        Log.i(
            TAG,
            "[DFR][SOFT_REBOOT] TRANSPORT_FIX_GATE=" +
                (if (transportFixAllowed) "PERMITTED" else "WITHHELD") +
                " expected=${PostRootStatus.EXPECTED_TRANSPORT_FIX}"
        )
        val preparation = RootTransport.prepare(context, transportFixAllowed)
        val transport = preparation.transport
        if (transport == null) {
            Log.e(TAG, "[DFR][SOFT_REBOOT] PINNED_TRANSPORT_UNAVAILABLE ${preparation.detail}")
            RootNotifier.notifySoftReboot(
                context, context.getString(R.string.notif_soft_reboot_refused),
                "the pinned DFR helper could not be staged and verified" +
                    " (${preparation.detail}). Root itself is unaffected; the module" +
                    " lifecycle was not re-applied."
            )
            return
        }
        /*
         * The helper is staged and verified, and nothing privileged has run.
         *
         * Separates two stretches the record used to merge: staging and hashing
         * a 6.5 MB helper, and the first privileged call. They have different
         * costs and different failure modes, and on the early chain's pre-unlock
         * handoff neither has been timed even once.
         */
        AutoRootStore.traceSoftReboot(bootId, "TRANSPORT_READY")
        timing.at("transport_ready_ms", now())
        /*
         * The first privileged thing this build does. A teardown between this
         * line and the next trace is a teardown caused by the transport itself,
         * which is precisely the ambiguity that cost a cycle when a probe
         * rebooted the device and left nothing behind.
         */
        if (refuseWithoutTrace(context, bootId, "PROBE_ENTER")) return
        /*
         * One grant, every reading this receiver needs. The three separate
         * invocations this replaces cost 461 ms on boot b347f619 (2026-12-23),
         * almost all of it the per-invocation fork, supercall and grant rather
         * than the hashing itself - see RootTransport.probeAndHashAsRoot. The
         * candidate digests are taken here, inside the same shell that proves
         * the grant, and consumed below; the bytes that finally run are hashed
         * again by execPinnedDaemon from the descriptor it execs, so nothing
         * about the binding to bytes changes (AGENTS.md 3.5.1).
         */
        val readings = transport.probeAndHashAsRoot(
            CANDIDATE_PATHS, RootTransport.PROBE_TIMEOUT_MS
        )
        val probe = readings.outcome
        AutoRootStore.traceSoftReboot(bootId, "PROBE_RETURNED rc=${probe.rc}")
        timing.at("probe_returned_ms", now())
        if (probe.rc == RootTransport.RC_NO_TRANSPORT) {
            Log.e(TAG, "[DFR][SOFT_REBOOT] NO_ROOT_TRANSPORT ${probe.output}")
            RootNotifier.notifySoftReboot(
                context, context.getString(R.string.notif_soft_reboot_refused),
                "the DFR root transport could not start (${probe.output}). The step" +
                    " named there is the boundary that refused. Root itself is" +
                    " unaffected; the module lifecycle was not re-applied."
            )
            return
        }
        if (!probe.ran || readings.id?.contains("uid=0") != true) {
            Log.e(TAG, "[DFR][SOFT_REBOOT] NOT_ROOT rc=${probe.rc} ${probe.output}")
            RootNotifier.notifySoftReboot(
                context, context.getString(R.string.notif_soft_reboot_refused),
                "the DFR-specific KernelSU transport did not grant root" +
                    " (rc=${probe.rc}: ${probe.output}). The step in that message is" +
                    " the boundary that refused. A KernelSU Manager grant for uid" +
                    " 1000 is neither required nor recommended. Root itself is" +
                    " unaffected; the module lifecycle was not re-applied."
            )
            return
        }

        for (path in CANDIDATE_PATHS) {
            inputs.candidates.add(
                SoftRebootPolicy.Candidate(path, readings.sha256(path))
            )
        }

        /*
         * Keep the boot animation up across the teardown (BootAnimationHold).
         *
         * Issued HERE, and the position is the whole of it: root has just been
         * proven by the reading above, the claim has not been taken, and the
         * teardown is the next privileged thing that happens. Earlier is not
         * possible without a second grant, and later is after the point of no
         * return.
         *
         * It cannot refuse the chain. Every verdict is recorded and discarded;
         * the soft reboot proceeds exactly as it did before, because a cosmetic
         * window is not a reason to withhold an operation the owner authorised.
         */
        var animationHeld = false
        timing.at("bootanim_hold_start_ms", now())
        try {
            val hold = transport.runAsRoot(
                BootAnimationHold.holdCommand(), BOOTANIM_TIMEOUT_MS)
            val verdict = BootAnimationHold.verdict(hold.ran, hold.output)
            animationHeld = BootAnimationHold.HELD == verdict
            AutoRootStore.traceSoftReboot(bootId, "BOOTANIM_HOLD $verdict")
            Log.i(TAG, "[DFR][SOFT_REBOOT] BOOTANIM_HOLD=$verdict rc=${hold.rc}")
            timing.at("bootanim_hold_done_ms", now())
        } catch (t: Throwable) {
            Log.e(TAG, "[DFR][SOFT_REBOOT] BOOTANIM_HOLD=UNKNOWN threw: $t")
        }

        val decision = SoftRebootPolicy.evaluate(inputs)
        if (!decision.allow) {
            releaseBootAnimation(transport, animationHeld, bootId, "policy refused")
            Log.i(TAG, "[DFR][SOFT_REBOOT] REFUSED ${decision.reason}")
            RootNotifier.notifySoftReboot(
                context, context.getString(R.string.notif_soft_reboot_refused), decision.reason
            )
            return
        }
        Log.i(TAG, "[DFR][SOFT_REBOOT] ${decision.reason}")

        /*
         * Claim the boot BEFORE invoking anything. A lock written afterwards would
         * not be there to stop the second tap, and the second tap is the one that
         * tears userspace down while the first teardown is in flight.
         */
        val lockFailure = AutoRootStore.claimSoftReboot(bootId)
        if (lockFailure != null) {
            Log.e(TAG, "[DFR][SOFT_REBOOT] REFUSED cannot claim the boot: $lockFailure")
            RootNotifier.notifySoftReboot(
                context, context.getString(R.string.notif_soft_reboot_refused),
                "could not record the one-shot claim ($lockFailure); refusing rather than" +
                    " allowing a second one"
            )
            return
        }
        lease.markDurableClaimed()
        AutoRootStore.traceSoftReboot(bootId, "CLAIMED")
        timing.at("claimed_ms", now())

        /*
         * Bind the digest to the bytes that run, in the call that runs them.
         *
         * Hashing a path and then executing that path binds the claim to a NAME
         * (AGENTS.md 3.5.1), and this particular name is documented to change:
         * /data/adb/ksud has held the root manager's build and the pinned daemon
         * at different times on this device. Between the candidate hash above and
         * this call there were another hash, a policy evaluation and a lock write
         * with an fsync - easily seconds.
         *
         * The previous form closed most of that with `sha256sum && exec` inside
         * one privileged shell, and documented the two-syscall remainder as
         * accepted because nothing here could verify that ksud behaves identically
         * when started from a descriptor. The transport rewrite settled that
         * question by testing it: tools/tests/test_verified_exec.sh proves
         * execveat(AT_EMPTY_PATH) preserves the daemon's own basename as the task
         * comm, which is the only property of a path-started ksud the paired
         * module reads. So the window is now closed rather than named: one open,
         * one hash of that open file description, one execveat on the same
         * descriptor. A replacement landing after the open cannot change the bytes
         * that run.
         */
        /*
         * The pre-teardown boot-health half, written BEFORE the exec for exactly
         * the reason the trace is: the process that would report what happened
         * next is the process `stop` kills. Its companion half is written by the
         * restarted framework's own BOOT_COMPLETED in this same boot
         * (SoftRebootHealth.completePostExec), and the absence of that half is
         * itself the observation that the framework did not come back far enough.
         *
         * A failure to persist it is a refusal, not a logged inconvenience: this
         * is the pre-operation record for an operation that has already taken this
         * device down once with nothing readable afterwards (AGENTS.md 3.6.1).
         */
        if (healthSnapshot != null) {
            val healthFailure = SoftRebootHealth.recordPreExec(bootId, healthSnapshot)
            if (healthFailure != null) {
                Log.e(TAG, "[DFR][SOFT_REBOOT] REFUSED no durable boot-health record:" +
                    " $healthFailure")
                RootNotifier.notifySoftReboot(
                    context, context.getString(R.string.notif_soft_reboot_refused),
                    "the pre-teardown boot-health record could not be written" +
                        " ($healthFailure), so a firmware boot-health failure after the" +
                        " restart would again leave nothing to diagnose. No teardown was" +
                        " executed and root is unaffected, but this boot's one dispatch" +
                        " claim is already spent: a retry needs a full reboot."
                )
                return
            }
            // Record a fresh boundary reading without withholding the verified exec.
            val finalVerdict = SoftRebootHealth.liveVerdict()
            Log.i(TAG, "[DFR][SOFT_REBOOT_HEALTH] BEFORE_EXEC=$finalVerdict boot_id=$bootId")
        }
        if (refuseWithoutTrace(context, bootId, "EXEC_ENTER path=${decision.binaryPath}",
                claimSpent = true)) {
            /*
             * The boot-health record is already on disk and nothing was executed.
             * Saying so is the difference between "the framework was torn down and
             * never reported" and "a refusal landed before the call": both leave a
             * pre-exec half, and only this line tells them apart.
             */
            SoftRebootHealth.recordExecOutcome(
                bootId, SoftRebootHealthPolicy.EXEC_NOT_ATTEMPTED
            )
            return
        }
        /*
         * The pre-exec half of the phase record, and the half that matters: a
         * successful teardown never returns to the line below, so a record
         * written only afterwards would exist exactly for the runs that failed.
         * Telemetry - it refuses nothing and its failure is logged and dropped.
         */
        timing.at("exec_start_ms", now())
        AutoRootStore.writeSoftRebootTiming(timing.format(false))
        val outcome = transport.execPinnedDaemon(
            decision.binaryPath, "soft-reboot", TRANSPORT_TIMEOUT_MS
        )
        AutoRootStore.traceSoftReboot(bootId, "EXEC_RETURNED rc=${outcome.rc}")
        timing.at("exec_returned_ms", now())
        AutoRootStore.writeSoftRebootTiming(timing.format(true))
        /*
         * ONLY on a failed exec, and the difference cost a physical boot.
         *
         * The first draft released here unconditionally, reasoning that a
         * process still alive means the teardown did not happen. Boot 92038a97
         * refuted it: `BOOTANIM_HOLD=HELD` at 22:14:32.841,
         * `BOOTANIM_RELEASE=DONE (exec returned rc=0)` 252 ms later, and the
         * framework restart after that. ksud daemonises and returns 0, THEN
         * tears userspace down - so rc=0 is the path the hold exists for, and
         * releasing on it took the animation away immediately before the
         * teardown it was covering. The hold worked; its release defeated it.
         *
         * A non-zero rc is the real "the restart is not coming": released at
         * once rather than left to the watchdog, because an animation over a
         * working framework is the failure this must never produce.
         */
        if (outcome.rc != 0) {
            releaseBootAnimation(
                transport, animationHeld, bootId, "exec failed rc=${outcome.rc}")
        }
        /*
         * Reaching this line at all means the teardown did not take this process,
         * so the record must stop implying one. Every outcome below is a fact this
         * process observed about the call; a dispatch that succeeds is precisely
         * the case that never gets here, which is why there is no value for it.
         */
        SoftRebootHealth.recordExecOutcome(bootId, when {
            outcome.rc == RootTransport.RC_DIGEST_CHANGED ->
                SoftRebootHealthPolicy.EXEC_REFUSED_DIGEST
            outcome.rc == RootTransport.RC_NO_TRANSPORT ->
                SoftRebootHealthPolicy.EXEC_TRANSPORT_LOST
            outcome.rc == RootTransport.RC_TIMEOUT -> SoftRebootHealthPolicy.EXEC_UNDETERMINED
            outcome.ran -> SoftRebootHealthPolicy.EXEC_RETURNED
            else -> SoftRebootHealthPolicy.EXEC_FAILED
        })
        when {
            outcome.rc == RootTransport.RC_DIGEST_CHANGED -> {
                /*
                 * The binary at that path is no longer the pinned daemon. Nothing
                 * was executed, and the lock stays claimed: this boot has spent its
                 * dispatch, and a retry would race the same replacement again.
                 */
                Log.e(TAG, "[DFR][SOFT_REBOOT] DIGEST_CHANGED at ${decision.binaryPath}")
                RootNotifier.notifySoftReboot(
                    context, context.getString(R.string.notif_soft_reboot_refused),
                    "the bytes at ${decision.binaryPath} are not the pinned daemon," +
                        " so the descriptor was closed and nothing was run." +
                        " Root is unaffected; a full reboot re-applies modules."
                )
            }
            outcome.rc == RootTransport.RC_NO_TRANSPORT -> {
                // The transport worked seconds ago; losing it here is a real anomaly.
                Log.e(TAG, "[DFR][SOFT_REBOOT] TRANSPORT_LOST ${outcome.output}")
                RootNotifier.notifySoftReboot(
                    context, context.getString(R.string.notif_soft_reboot_failed),
                    "the root shell that answered the probe could not be started" +
                        " again (${outcome.output}); nothing was re-applied."
                )
            }
            outcome.rc == RootTransport.RC_TIMEOUT -> {
                /*
                 * UNDETERMINED, and kept apart from a dispatch (AGENTS.md 3.7).
                 *
                 * An earlier version merged this with a zero exit on the theory
                 * that a timeout is the expected shape of success, since the
                 * command tears down the userspace this process lives in. That was
                 * a collapse: a shell that hangs before reaching ksud produces the
                 * same timeout and nothing was handed over at all. Reporting it as
                 * dispatched would turn an uncertainty into a claim.
                 *
                 * The lock is deliberately NOT released. If the command did reach
                 * ksud, a retry would be the second teardown the lock exists to
                 * prevent, and nothing here can tell the two apart. The recovery is
                 * an ordinary full reboot, which re-applies the module lifecycle
                 * through `post-fs-data` anyway - not a retry of this action.
                 */
                Log.e(TAG, "[DFR][SOFT_REBOOT] UNDETERMINED the shell outlived" +
                    " ${TRANSPORT_TIMEOUT_MS}ms: ${outcome.output}")
                RootNotifier.notifySoftReboot(
                    context, context.getString(R.string.notif_soft_reboot_undetermined),
                    context.getString(R.string.notif_soft_reboot_undetermined_detail)
                )
            }
            outcome.ran -> {
                /*
                 * Handed over, and that is all this means - never "applied": the
                 * command daemonises and then kills the process that would have
                 * observed the outcome.
                 */
                Log.i(TAG, "[DFR][SOFT_REBOOT] DISPATCHED rc=${outcome.rc}")
                RootNotifier.notifySoftReboot(
                    context, context.getString(R.string.notif_soft_reboot_dispatched),
                    context.getString(R.string.notif_soft_reboot_dispatched_detail)
                )
            }
            else -> {
                Log.e(TAG, "[DFR][SOFT_REBOOT] FAIL rc=${outcome.rc} ${outcome.output}")
                RootNotifier.notifySoftReboot(
                    context, context.getString(R.string.notif_soft_reboot_failed),
                    "ksud soft-reboot exited ${outcome.rc}: ${outcome.output}"
                )
            }
        }
        } finally {
            lease.close()
        }
    }

    /**
     * Write the pre-operation breadcrumb, or refuse the operation.
     *
     * The phases AFTER a step are ordinary telemetry and a failure there only
     * logs: the step already happened, and refusing would not unhappen it. The
     * phases BEFORE one are the record that has to outlive a teardown, so
     * failing to persist one is a refusal - proceeding would rebuild exactly the
     * undiagnosable reboot this whole mechanism came from.
     *
     * Returns true when the caller must stop.
     */
    /** The clock every phase stamp uses; -1 when unreadable, never 0. */
    private fun now(): Long = try {
        android.os.SystemClock.elapsedRealtime()
    } catch (_: Throwable) {
        -1L
    }

    /**
     * Take the boot-animation hold down when the teardown did not happen.
     *
     * Best-effort by construction: it runs after a refusal or a failed exec,
     * where there is nothing left to cover, and its own failure leaves the
     * watchdog as the floor. Recorded either way, because a hold whose release
     * failed is the state the owner needs named.
     */
    private fun releaseBootAnimation(
        transport: RootTransport.Prepared, held: Boolean, bootId: String, why: String
    ) {
        if (!held) return
        val released = try {
            transport.runAsRoot(
                BootAnimationHold.releaseCommand(), BOOTANIM_TIMEOUT_MS).ran
        } catch (t: Throwable) {
            Log.e(TAG, "[DFR][SOFT_REBOOT] BOOTANIM_RELEASE threw: $t")
            false
        }
        AutoRootStore.traceSoftReboot(
            bootId, "BOOTANIM_RELEASE " + (if (released) "DONE" else "FAILED"))
        Log.i(TAG, "[DFR][SOFT_REBOOT] BOOTANIM_RELEASE=" +
            (if (released) "DONE" else "FAILED") + " ($why)")
    }

    private fun refuseWithoutTrace(
        context: Context,
        bootId: String,
        phase: String,
        claimSpent: Boolean = false,
    ): Boolean {
        val failure = AutoRootStore.traceSoftReboot(bootId, phase) ?: return false
        Log.e(TAG, "[DFR][SOFT_REBOOT] REFUSED no durable trace for $phase: $failure")
        /*
         * "Nothing was attempted" stops being true once claimSoftReboot has
         * succeeded. No teardown ran either way - but the boot's one-shot claim is
         * durable and spent, so a message implying nothing changed would send the
         * operator to tap again, in a boot that will now refuse. The claim is
         * deliberately not released (a retry could race a teardown already in
         * flight); what has to change is what the operator is told.
         */
        val consequence = if (claimSpent) {
            " No teardown was executed and root is unaffected, but this boot's one" +
                " dispatch claim is already spent: a retry needs a full reboot."
        } else {
            " Nothing was attempted; root is unaffected."
        }
        RootNotifier.notifySoftReboot(
            context, context.getString(R.string.notif_soft_reboot_refused),
            "the dispatch record could not be written ($failure), so a failure" +
                " here would leave nothing to diagnose.$consequence"
        )
        return true
    }

    private fun readPostRoot(): String? {
        val f = java.io.File(PostRootStatus.PATH)
        val exists = try {
            f.exists()
        } catch (t: Throwable) {
            return AutoRootPolicy.RECORD_UNREADABLE
        }
        if (!exists) return null
        return try {
            f.readText()
        } catch (t: Throwable) {
            AutoRootPolicy.RECORD_UNREADABLE
        }
    }

    companion object {
        const val TAG = "DFReroot"

        /**
         * One in-flight attempt per process until the durable claim takes over.
         *
         * The on-disk lock is a durable record and cannot serialise two threads
         * that raced past the policy together; this can, and it runs before any of
         * them reads anything.
         */
        private val dispatchGuard = SoftRebootDispatchGuard()

        const val ACTION_APPLY_MODULES =
            "com.polygraphene.df.reroot.action.APPLY_MODULES_SOFT_REBOOT"

        /** KernelSU's own daemon path, offered as a candidate but never trusted. */
        const val ADB_KSUD = "/data/adb/ksud"

        /*
         * Preference order, but the DIGEST decides: neither path is trusted on
         * its own, and /data/adb/ksud has been observed holding the root
         * manager's own build as well as the pinned daemon.
         *
         * The staged path leads, and that ordering is now measured rather than
         * assumed. /data/adb/ksud used to lead on the reasoning that the staging
         * contract installs the daemon there - stage1.S calls
         * stage_daemon_from("/data/system/dfreroot-ksud") and ksud installs it,
         * so after a successful run the staged path would not exist. Every
         * profile that ships today is transient: boot 6e59c831 logged
         * DFR_PERSISTENT_INSTALL=SKIPPED, the staged copy survived, and
         * PRECHECK matched it - after hashing the 4.9 MB foreign daemon at
         * /data/adb/ksud cold first, for nothing. It stays as the second
         * candidate for the case the leading reasoning describes, should a
         * future change stop consuming the staged path.
         *
         * Declared ONCE because two lists would be two places this order can
         * drift: the batched reading asks for exactly these paths, in this
         * order, and the comparison below consumes exactly these paths, so a
         * path added to one and not the other cannot happen.
         */
        val CANDIDATE_PATHS: List<String> = listOf(KsudStage.DEST, ADB_KSUD)

        /**
         * Short on purpose. A successful dispatch daemonises and then kills this
         * process, so waiting longer buys nothing: the interesting answer is
         * whether a su shell existed at all, which arrives immediately.
         */
        const val TRANSPORT_TIMEOUT_MS = 20_000L

        /**
         * The boot-animation hold's ceiling: a few property writes plus the
         * 0.4 s the service needs to publish its state. A shell that has not
         * answered in 3 s is one this step gives up on, not one the teardown
         * waits for.
         */
        const val BOOTANIM_TIMEOUT_MS = 3_000L

        /** Elapsed-ms stamp of the handoff, for the phase record only. */
        const val EXTRA_SENT_MS = "com.polygraphene.df.reroot.extra.SENT_MS"
    }
}
