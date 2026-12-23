package com.polygraphene.df.reroot

import android.util.Log

/**
 * Can this process set `service.bootanim.exit` at all?
 *
 * One question, asked once, from the only domain whose answer matters.
 *
 * ## What is already settled, and how
 *
 * The property is the gate. `strings /system/bin/bootanimation` on this exact
 * firmware names `service.bootanim.exit` and `debug.sf.nobootanimation` and
 * nothing else of the kind; `surfaceflinger` carries the same name beside
 * `service.bootanim.progress` and `!mBootCompleted`. That came out of the
 * binaries' own bytes rather than out of a recollection of AOSP, because three
 * causal claims in this project were stated ahead of their evidence - two wrong
 * visible deadlines and a wrong attribution of a hidden 4 227 ms span - and all
 * three were settled by reading something instead of reasoning about it.
 *
 * ## What is not settled, and why only this process can settle it
 *
 * Whether `u:r:system_server:s0` may WRITE it. The device's property_contexts
 * answer a different question: they give the type - and give two of them for the
 * one name, `bootanim_system_prop` from the platform and `exported_system_prop`
 * from system_ext - while the allow rule lives in the compiled policy. A type's
 * name is not a permission, and "it is called `*_system_prop`" is the shape of
 * reasoning this repository exists to refuse.
 *
 * `setprop` from a root shell cannot stand in for it: that is `u:r:su:s0`. This
 * app declares `android:process="system"`, so this code runs inside
 * `system_server` - the domain the chain would act from, and the only one whose
 * answer transfers.
 *
 * ## Why running it cannot change anything
 *
 * [nativeSetSelf] re-reads the property inside itself and writes back exactly
 * those bytes. There is no parameter for a value, so handing it a different one
 * is not something a caller is able to do, and an absent or empty value is
 * refused rather than written as `""`. [EarlyRootPolicy.evaluateBootAnimProbe]
 * then refuses every state in which the animation could still be live, because
 * a no-op write is only a no-op while nothing else is racing the same property.
 *
 * **The return code is the evidence.** `property_service` rejects a denied set
 * and the caller gets a non-zero result, so `0` is positive evidence of
 * permission. The absence of an `avc: denied` is not evidence of anything - the
 * policy may `dontaudit` (AGENTS.md §2) - which is precisely why this is a
 * return code and not a logcat search.
 *
 * ## What it does not do
 *
 * It grants nothing. Holding boot completion is the direct input to the
 * watchdog that has rebooted this device twice with `bootchecker_timeout` and
 * no established cause (AGENTS.md §3.6.2), so using the gate stays an
 * operation needing an operation's evidence, and stays excluded until the owner
 * decides otherwise. Nothing in the chain reads this verdict; it is invoked
 * from the app's own UI and from nowhere else, so no boot path and no dispatch
 * path can reach it.
 */
object DfrBootAnimProbe {
    private const val TAG = "DFReroot"
    private const val SVC_BOOTANIM = "init.svc.bootanim"
    private const val SYS_BOOT_COMPLETED = "sys.boot_completed"

    @JvmStatic
    private external fun nativeSetSelf(name: String): Int

    @JvmStatic
    private external fun nativeGet(name: String): String?

    /**
     * Runs the probe and returns one line for the app's log pane.
     *
     * Never throws: a probe whose failure is worse than a missing reading is
     * not a probe (AGENTS.md §3.6.1), and an UnsatisfiedLinkError on a build
     * without the library must read as an unanswered question rather than take
     * the screen down.
     */
    @JvmStatic
    fun run(): String = try {
        val loaded = try {
            System.loadLibrary("dfrsu")
            true
        } catch (t: Throwable) {
            Log.e(TAG, "[DFR][BOOTANIM_PROBE] libdfrsu unavailable", t)
            false
        }
        if (!loaded) {
            "[?] BOOTANIM_PROBE_UNAVAILABLE: libdfrsu could not be loaded, so the " +
                "question is unanswered - which is not the same as answered no"
        } else {
            val bootCompleted = nativeGet(SYS_BOOT_COMPLETED)
            val svc = nativeGet(SVC_BOOTANIM)
            val current = nativeGet(EarlyRootPolicy.BOOTANIM_EXIT_PROP)
            val d = EarlyRootPolicy.evaluateBootAnimProbe(bootCompleted, svc, current)
            val observed = "${EarlyRootPolicy.BOOTANIM_EXIT_PROP}=${current ?: "UNREADABLE"}" +
                " $SYS_BOOT_COMPLETED=${bootCompleted ?: "UNREADABLE"}" +
                " $SVC_BOOTANIM=${svc ?: "UNREADABLE"}"
            if (!d.allow) {
                Log.i(TAG, "[DFR][BOOTANIM_PROBE] ${d.code} $observed")
                "[x] ${d.code}: ${d.reason}\n    $observed"
            } else {
                val rc = nativeSetSelf(EarlyRootPolicy.BOOTANIM_EXIT_PROP)
                /*
                 * 0 is the whole finding. Anything else is a refusal by
                 * property_service and is reported as the number it returned,
                 * not translated into a guess about which rule refused it.
                 */
                val verdict = if (rc == 0) {
                    "BOOTANIM_PROBE_WRITE_PERMITTED"
                } else {
                    "BOOTANIM_PROBE_WRITE_REFUSED"
                }
                Log.i(TAG, "[DFR][BOOTANIM_PROBE] $verdict rc=$rc $observed")
                "[*] $verdict rc=$rc\n    $observed\n" +
                    "    the value written is the value that was already there, so " +
                    "nothing changed either way.\n" +
                    "    rc=0 means this domain MAY set it. It does not mean using " +
                    "it is safe: holding boot\n" +
                    "    completion feeds the watchdog that rebooted this device " +
                    "twice (AGENTS.md 3.6.2)."
            }
        }
    } catch (t: Throwable) {
        Log.e(TAG, "[DFR][BOOTANIM_PROBE] probe failed", t)
        "[?] BOOTANIM_PROBE_FAILED: $t - the question is unanswered"
    }
}
