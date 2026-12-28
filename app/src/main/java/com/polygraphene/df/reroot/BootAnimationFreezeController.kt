package com.polygraphene.df.reroot

import android.util.Log

/**
 * The one place that writes [BootAnimationFreeze.EXIT_PROP].
 *
 * The policy, the verdict, the budget and what a release writes live in
 * [BootAnimationFreeze], which is host-testable. This class is only the
 * platform: the hidden `android.os.SystemProperties` API by reflection, the
 * property-change callback, one daemon thread, and the release.
 *
 * `tools/profile_binding_audit.py` fails if any other shipped source writes that
 * property, and if any shipped source names `ctl.bootanim` at all - the first is
 * the asymmetry AOSP policy grants this uid, the second is the half it does not.
 *
 * A singleton, because the hold is handed over mid-flight. It is taken in
 * [DfrEarlyRootDispatch] - the earliest code of ours that runs in a boot, and
 * the only place early enough to beat the animation's exit - and released by
 * whichever half still owns it: the dispatch when it refuses, the early-root
 * service when the chain does not reach the teardown, and the restarted
 * framework's WindowManagerService when it does.
 *
 * ## Ownership, and why it is not just a flag
 *
 * Boot 782db5bc had three dispatches in two boots. The second one found the
 * animation already gone, correctly declined to hold - and then released the
 * hold the FIRST one was still holding, reporting its 1 402 ms and 6 writes as
 * if they were its own. In that boot the animation had already exited so
 * nothing was lost, but the shape is a dispatch ending another dispatch's hold.
 * [hold] therefore returns a token and [release] ignores a caller that does not
 * hold it.
 */
object BootAnimationFreezeController {

    /** 0 when nothing is held; otherwise the current holder's token. */
    @Volatile
    private var token = 0

    @Volatile
    private var holding = false

    @Volatile
    private var handedOff = false

    /**
     * Whether a write of 1 was seen and cleared while this hold was up.
     *
     * This is the boot asking for the animation to end, and it is the only
     * thing that entitles a release to write 1. See
     * [BootAnimationFreeze.releaseValue].
     */
    @Volatile
    private var bootAskedToExit = false

    private var writes = 0
    private var holdStartMs = -1L
    private var changeCallback: Runnable? = null

    /** True once the teardown has been asked for: the release is then its job. */
    fun handedOff(): Boolean = handedOff

    /**
     * Tell this controller that the soft-reboot handoff was dispatched.
     *
     * The hold is deliberately NOT released here. The teardown's own `stop`
     * takes SurfaceFlinger down, the panel freezes on the frame the animation
     * was showing, and the restarted framework's WindowManagerService writes 1
     * itself from a process whose `mBootAnimationStopped` is false. Releasing
     * here would put the lock screen on the panel just before it freezes, which
     * is the state the owner reported as the cycle.
     */
    fun markHandedOff() {
        handedOff = true
    }

    /**
     * Start holding the animation that is running now.
     *
     * @return the holder's token, or 0 when nothing is held - which changes
     *   nothing about the run. The hold is a cosmetic property of the boot,
     *   never a gate, and must never refuse a chain that is otherwise
     *   permitted.
     */
    @Synchronized
    fun hold(bootId: String): Int {
        if (holding) return token
        holdStartMs = EarlyRootEnv.monotonicNow()
        bootAskedToExit = false
        val wrote = write(BootAnimationFreeze.HOLD)
        val verdict = BootAnimationFreeze.verdict(wrote, read())
        Log.i(TAG, "[DFR][BOOTANIM] HOLD=$verdict")
        AutoRootStore.traceSoftReboot(bootId, "BOOTANIM_HOLD $verdict")
        if (verdict != BootAnimationFreeze.HELD) return 0
        /*
         * The pre-operation record, and a failure to write it ENDS the hold.
         *
         * This is AGENTS.md 3.6.1's rule applied to the one hazard this hold
         * carries: it pins dev.bootcomplete at 0, so it can cause a
         * bootchecker_timeout in a boot where no teardown was ever dispatched -
         * and the soft-reboot health record cannot speak for that boot, because
         * completePostExec refuses without a pre-exec half. A hold nobody can
         * attribute afterwards is precisely how this device's two rollbacks came
         * to have no record. So: no record, no hold.
         */
        val snapshot = SoftRebootHealth.snapshot()
        val preFailure = AutoRootStore.writeBootanimHold(
            "boot_id=" + bootId + "\n" +
                "held_at_ms=" + holdStartMs + "\n" +
                "pid=" + android.os.Process.myPid() + "\n" +
                "pre=" + SoftRebootHealth.snapshotDetails(snapshot) + "\n")
        if (preFailure != null) {
            /*
             * Nothing is written back. The property is already where the boot
             * had it - the animation was running, so it was 0 or unset, and
             * both mean "not 1" to BootAnimation. Writing 1 here would be
             * defect 4 of boot 782db5bc again: ending an animation the boot
             * still wanted on screen.
             */
            Log.e(TAG, "[DFR][BOOTANIM] not holding: the record could not be" +
                " written ($preFailure), and an unattributable hold is the" +
                " failure that record exists to prevent")
            return 0
        }
        holding = true
        token++
        if (token == 0) token = 1
        /*
         * The callback is what actually wins the race, and boot 782db5bc is why
         * there is one. With a 300 ms rewrite alone the hold read back as held
         * and the animation exited 299 ms later: WindowManagerService writes 1
         * once, from this same process, and the animation re-reads at up to
         * 50 ms. A periodic rewrite can only lose that by a margin; a callback
         * that fires on the write itself clears it within about a millisecond.
         *
         * It fires for every property in the system, so the body is one cached
         * read and, rarely, one write. SystemProperties.get reads the shared
         * memory area rather than talking to init, so this is cheap.
         */
        changeCallback = Runnable {
            if (holding && BootAnimationFreeze.RELEASE == read()?.trim()) {
                bootAskedToExit = true
                write(BootAnimationFreeze.HOLD)
            }
        }.also { addChangeCallback(it) }
        /*
         * The backstop, for a callback that never fires. Daemon on purpose: if
         * this process goes away the thread must not keep it alive, and the
         * framework restart that follows is itself the release.
         */
        Thread({
            try {
                while (holding) {
                    val elapsed = EarlyRootEnv.monotonicNow() - holdStartMs
                    if (!BootAnimationFreeze.shouldKeepHolding(elapsed)) {
                        Log.i(TAG, "[DFR][BOOTANIM] watchdog releasing after" +
                            " elapsed_ms=$elapsed")
                        release(token, bootId, "watchdog")
                        return@Thread
                    }
                    Thread.sleep(BootAnimationFreeze.REWRITE_INTERVAL_MS)
                    if (holding && BootAnimationFreeze.HOLD != read()?.trim()) {
                        bootAskedToExit = true
                        write(BootAnimationFreeze.HOLD)
                    }
                }
            } catch (t: Throwable) {
                // A dead ticker must not leave the hold up silently.
                Log.e(TAG, "[DFR][BOOTANIM] ticker stopped: $t")
                release(token, bootId, "ticker failed")
            }
        }, "dfr-bootanim-hold").apply { isDaemon = true; start() }
        return token
    }

    /**
     * Stop holding.
     *
     * Writes 1 only when the boot asked for the exit while the hold was up; a
     * boot that never asked gets its property left at 0, where it had it. See
     * [BootAnimationFreeze.releaseValue] for the boot this distinction comes
     * from.
     *
     * @param holderToken the token [hold] returned to this caller. A caller
     *   that does not hold the current token is ignored, so one dispatch
     *   cannot end another's hold.
     */
    @Synchronized
    fun release(holderToken: Int, bootId: String, why: String) {
        if (!holding) return
        if (holderToken != token) {
            Log.i(TAG, "[DFR][BOOTANIM] release ignored ($why): token" +
                " $holderToken is not the holder")
            return
        }
        holding = false
        changeCallback?.let { removeChangeCallback(it) }
        changeCallback = null
        val value = BootAnimationFreeze.releaseValue(bootAskedToExit)
        val wrote = if (value == null) true else write(value)
        val elapsed = EarlyRootEnv.monotonicNow() - holdStartMs
        val detail = BootAnimationFreeze.record(
            if (wrote) "RELEASED" else "RELEASE_FAILED", elapsed, writes) +
            " boot_asked_exit=" + (if (bootAskedToExit) 1 else 0) +
            " wrote=" + (value ?: "nothing")
        Log.i(TAG, "[DFR][BOOTANIM] RELEASE ($why) $detail")
        AutoRootStore.traceSoftReboot(bootId, "BOOTANIM_RELEASE $why $detail")
    }

    private fun write(value: String): Boolean = try {
        val cls = Class.forName("android.os.SystemProperties")
        cls.getMethod("set", String::class.java, String::class.java)
            .invoke(null, BootAnimationFreeze.EXIT_PROP, value)
        writes++
        true
    } catch (t: Throwable) {
        Log.e(TAG, "[DFR][BOOTANIM] cannot write ${BootAnimationFreeze.EXIT_PROP}: $t")
        false
    }

    private fun read(): String? = try {
        val cls = Class.forName("android.os.SystemProperties")
        cls.getMethod("get", String::class.java)
            .invoke(null, BootAnimationFreeze.EXIT_PROP) as String?
    } catch (t: Throwable) {
        Log.e(TAG, "[DFR][BOOTANIM] cannot read ${BootAnimationFreeze.EXIT_PROP}: $t")
        null
    }

    private fun addChangeCallback(r: Runnable) {
        try {
            Class.forName("android.os.SystemProperties")
                .getMethod("addChangeCallback", Runnable::class.java)
                .invoke(null, r)
        } catch (t: Throwable) {
            // The backstop ticker still runs; it is simply the slower of the
            // two. Not a refusal: the hold is cosmetic.
            Log.e(TAG, "[DFR][BOOTANIM] no property-change callback: $t")
        }
    }

    private fun removeChangeCallback(r: Runnable) {
        try {
            Class.forName("android.os.SystemProperties")
                .getMethod("removeChangeCallback", Runnable::class.java)
                .invoke(null, r)
        } catch (t: Throwable) {
            Log.e(TAG, "[DFR][BOOTANIM] cannot remove the change callback: $t")
        }
    }

    private const val TAG = "DFReroot"
}
