package com.polygraphene.df.reroot

import android.util.Log

/**
 * The one place that writes [BootAnimationFreeze.EXIT_PROP].
 *
 * The policy, the verdict and the budget live in [BootAnimationFreeze], which is
 * host-testable. This class is only the platform: the hidden
 * `android.os.SystemProperties` API by reflection, one daemon thread, and the
 * release.
 *
 * `tools/profile_binding_audit.py` fails if any other shipped source names that
 * property, and if any shipped source names `ctl.bootanim` at all - the first is
 * the asymmetry AOSP policy grants this uid, the second is the half it does not.
 *
 * A singleton, because the hold is handed over mid-flight. It is taken in
 * [DfrEarlyRootDispatch] - the earliest code of ours that runs in a boot, and
 * the only place early enough to beat the animation's exit - and released by
 * whichever half still owns it: the dispatch when it refuses, the early-root
 * service when the chain does not reach the teardown, and the restarted
 * framework's WindowManagerService when it does. Two instances would mean two
 * tickers and two half-owners of one property.
 *
 * [hold] is idempotent and [release] is safe to call from any thread, any
 * number of times, including before [hold].
 */
object BootAnimationFreezeController {

    @Volatile
    private var holding = false

    @Volatile
    private var handedOff = false

    private var writes = 0
    private var holdStartMs = -1L
    private var ticker: Thread? = null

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
     * @return the verdict, one of [BootAnimationFreeze.HELD],
     *   [BootAnimationFreeze.NOT_HELD] or [BootAnimationFreeze.UNKNOWN]. A
     *   verdict other than HELD changes nothing about the run: the hold is a
     *   cosmetic property of the boot, never a gate, and must never refuse a
     *   chain that is otherwise permitted.
     */
    @Synchronized
    fun hold(bootId: String): String {
        if (holding) return BootAnimationFreeze.HELD
        holdStartMs = EarlyRootEnv.monotonicNow()
        val wrote = write(BootAnimationFreeze.HOLD)
        val verdict = BootAnimationFreeze.verdict(wrote, read())
        Log.i(TAG, "[DFR][BOOTANIM] HOLD=$verdict")
        AutoRootStore.traceSoftReboot(bootId, "BOOTANIM_HOLD $verdict")
        if (verdict != BootAnimationFreeze.HELD) return verdict
        holding = true
        /*
         * The rewrite loop exists because WMS's own write of 1 lands AFTER this
         * one. It is a daemon thread on purpose: if the process goes away the
         * thread must not keep it alive, and the framework restart that follows
         * is itself the release (see BootAnimationFreeze's class comment).
         */
        ticker = Thread({
            try {
                while (holding) {
                    val elapsed = EarlyRootEnv.monotonicNow() - holdStartMs
                    if (!BootAnimationFreeze.shouldKeepHolding(elapsed)) {
                        Log.i(TAG, "[DFR][BOOTANIM] watchdog releasing after" +
                            " elapsed_ms=$elapsed")
                        release(bootId, "watchdog")
                        return@Thread
                    }
                    Thread.sleep(BootAnimationFreeze.REWRITE_INTERVAL_MS)
                    if (holding) write(BootAnimationFreeze.HOLD)
                }
            } catch (t: Throwable) {
                // A dead ticker must not leave the hold up silently: release on
                // the way out, which is the fail-safe direction.
                Log.e(TAG, "[DFR][BOOTANIM] ticker stopped: $t")
                release(bootId, "ticker failed")
            }
        }, "dfr-bootanim-hold").apply { isDaemon = true; start() }
        return verdict
    }

    /**
     * Stop holding and let the animation exit.
     *
     * Writes 1, the same value WMS writes, so the boot proceeds exactly as it
     * would have. Safe when nothing was ever held.
     */
    @Synchronized
    fun release(bootId: String, why: String) {
        if (!holding) return
        holding = false
        val wrote = write(BootAnimationFreeze.RELEASE)
        val elapsed = EarlyRootEnv.monotonicNow() - holdStartMs
        val detail = BootAnimationFreeze.record(
            if (wrote) "RELEASED" else "RELEASE_FAILED", elapsed, writes)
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

    private const val TAG = "DFReroot"
}
