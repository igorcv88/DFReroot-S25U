package com.polygraphene.df.reroot;

/**
 * Keeping the boot animation that is ALREADY RUNNING alive across the teardown.
 *
 * <h2>What the device actually does, and why this replaced the first attempt</h2>
 *
 * The first attempt started a NEW animation from a root shell after the boot's
 * own animation had exited. Boot a0c89bba measured the result: the service
 * restarts at frame 0, so the owner saw the Samsung intro replay, and a bare
 * {@code stop} takes SurfaceFlinger down by name
 * ({@code system/core/toolbox/start.cpp} stops netd, surfaceflinger, audioserver
 * and the zygotes), so the new animation died 1 s in. That attempt is gone.
 *
 * What the owner reported next is the mechanism this class uses. On the rare
 * boots where post-root happened to finish BEFORE the boot's own animation
 * exited, the screen <em>froze</em> on the frame it was showing, stayed frozen
 * through the teardown, and the lock screen then appeared exactly once. Nothing
 * held it: when SurfaceFlinger stops composing, the panel keeps scanning out the
 * last frame it was given. So the frozen frame is whatever was last composed,
 * and the only variable that decides "one lock screen" versus the cycle the
 * owner saw is whether the teardown begins before the running animation exits.
 *
 * <h2>Why a property and not a shell</h2>
 *
 * AOSP policy, {@code system/sepolicy/private}:
 *
 * <pre>
 * service.bootanim.exit   u:object_r:bootanim_system_prop:s0 exact int
 * ctl.bootanim            u:object_r:ctl_bootanim_prop:s0
 * system_server.te:   set_prop(system_server, bootanim_system_prop)
 * surfaceflinger.te:  set_prop(surfaceflinger, ctl_bootanim_prop)
 * </pre>
 *
 * This app declares {@code android:process="system"}, so it may write
 * {@code service.bootanim.exit} itself - no root, no shell, no
 * {@code ctl.start}. It may NOT write {@code ctl.bootanim}: starting the
 * service is SurfaceFlinger's to do. That asymmetry is the whole design. This
 * app can keep an animation alive and cannot start one, and the removed attempt
 * needed root precisely because it did the half policy does not grant.
 *
 * <h2>Why the write repeats</h2>
 *
 * WindowManagerService sets the property to 1 once, latched on
 * {@code mBootAnimationStopped}, and that write lands AFTER this hold begins -
 * at about 15.9 s in the measured boots, against a dispatch at 14.8 s. A single
 * write of 0 would therefore be overwritten a second later. Samsung's
 * BootAnimation re-reads the property about every 840 ms, so a rewrite every
 * {@link #REWRITE_INTERVAL_MS} keeps the animation up with margin.
 *
 * <h2>What holding it costs, stated rather than discovered later</h2>
 *
 * WMS's {@code performEnableScreen} will not call
 * {@code ActivityManagerService.bootAnimationComplete()} while
 * {@code init.svc.bootanim} is still running, and that call is what reaches
 * {@code finishBooting()} - which sets {@code sys.boot_completed} AND
 * {@code dev.bootcomplete}. So while this hold is up, this boot has not
 * completed as far as the firmware is concerned, which is the region AGENTS.md
 * 3.6.2 describes and where this device has two unexplained
 * {@code rollback_staged_install(bootchecker_timeout)} reboots.
 *
 * Three things bound that, and none of them is an argument that it is safe:
 *
 * <ol>
 *   <li>the hold is bounded by {@link #WATCHDOG_BUDGET_MS} in the holding
 *       process itself;</li>
 *   <li>every path that does not hand off to the teardown releases it, and the
 *       release is the same root-free property write, so it cannot fail for
 *       want of a root shell the way the removed version's could;</li>
 *   <li>if the holder dies, the holder IS {@code system_server}, so its death
 *       restarts the framework and the new WMS writes 1 itself. There is no
 *       state where a dead holder leaves the animation up forever.</li>
 * </ol>
 *
 * The owner's own rare good boots already tore userspace down before this boot
 * completed, and none of them rolled back. That is precedent on this device,
 * not proof, and it is recorded in
 * {@code docs/S25U_DZIF_OWO_COMPATIBILITY.md} as such.
 */
public final class BootAnimationFreeze {

    /** The one property this app may write. Never {@code ctl.bootanim}. */
    public static final String EXIT_PROP = "service.bootanim.exit";

    /** Hold value: the animation keeps running while the property reads 0. */
    public static final String HOLD = "0";

    /** Release value: the same value WMS writes when it enables the screen. */
    public static final String RELEASE = "1";

    /**
     * How often the hold is rewritten, as a BACKSTOP only.
     *
     * <p>300 ms was the first value and boot 782db5bc measured it losing: the
     * hold read back as held at 14 740 ms and the animation read 1 and exited
     * 299 ms later. WindowManagerService writes 1 once and the animation
     * re-reads at up to {@code MAX_CHECK_EXIT_INTERVAL_US} = 50 ms, so any
     * rewrite period above that loses the race by construction.
     *
     * <p>The race is actually won by the property-change callback in
     * {@code BootAnimationFreezeController}, which rewrites within about a
     * millisecond of WMS's write. This interval is what covers a callback that
     * never fires, so it is below the animation's own check interval and not
     * merely below its logging cadence.
     */
    public static final long REWRITE_INTERVAL_MS = 25L;

    /**
     * The longest this process will hold the animation without being told to
     * release. It has to cover dispatch -> post-root -> exec, which measured
     * about 3.5 s, with margin for a slow {@code /data} mount; and it has to
     * stay well under whatever the firmware's boot watchdog allows, which is
     * not known. 40 s is the compromise, and it is a ceiling, not a target.
     */
    public static final long WATCHDOG_BUDGET_MS = 40_000L;

    /** The hold was written and read back as still holding. */
    public static final String HELD = "HELD";

    /** The write was refused, or read back as something other than the hold. */
    public static final String NOT_HELD = "NOT_HELD";

    /** Neither the write nor the read-back could be performed at all. */
    public static final String UNKNOWN = "UNKNOWN";

    private BootAnimationFreeze() {
    }

    /**
     * What to write when the hold ends, or null to write nothing.
     *
     * <p>This exists because of a harm boot 782db5bc produced. A second
     * dispatch in the restarted boot took the hold at 20 646 ms, refused 8 ms
     * later, and its release wrote 1 - and the animation read that 1 and
     * exited at 20 659 ms, with the restarted boot's animation cut from the
     * ~15 s it ran in boot a0c89bba to 8.7 s. WindowManagerService had not
     * written 1 at all: the hold's read-back was 0. So the release ENDED an
     * animation the boot still wanted on screen.
     *
     * <p>So a release restores, it does not decide. If the boot asked for the
     * exit while the hold was up - which is observable, because clearing that
     * write is the hold's whole job - the release hands the exit back by
     * writing 1. If it never did, the property is left at 0, which is exactly
     * where the boot had it, and WMS's own write ends the animation when the
     * boot is ready.
     *
     * @param bootAskedToExit whether a write of 1 was observed and cleared
     *                        while the hold was up
     */
    public static String releaseValue(boolean bootAskedToExit) {
        return bootAskedToExit ? RELEASE : null;
    }

    /**
     * The verdict for one hold attempt.
     *
     * <p>Fail-closed in the direction that matters here: the only input that
     * produces {@link #HELD} is a successful write whose read-back is the hold
     * value. A write that "succeeded" but reads back as 1 is {@link #NOT_HELD},
     * because SELinux denials on a property write do not always surface as an
     * exception - {@code SystemProperties.set} can return normally while init
     * drops the write.
     *
     * @param wrote    whether the property write returned without throwing
     * @param readBack what the property read back as, or null if unreadable
     */
    public static String verdict(boolean wrote, String readBack) {
        if (!wrote) {
            return readBack == null ? UNKNOWN : NOT_HELD;
        }
        if (readBack == null) {
            return UNKNOWN;
        }
        return HOLD.equals(readBack.trim()) ? HELD : NOT_HELD;
    }

    /**
     * Whether the ticker should write again.
     *
     * <p>Separated from the thread so the budget is testable without one. A
     * negative elapsed reading stops the hold: an unreadable clock cannot bound
     * it, and an unbounded hold is the one outcome worse than no hold.
     */
    public static boolean shouldKeepHolding(long elapsedSinceHoldMs) {
        return elapsedSinceHoldMs >= 0 && elapsedSinceHoldMs < WATCHDOG_BUDGET_MS;
    }

    /** The trace detail, so one line says what was done and what came back. */
    public static String record(String verdict, long elapsedMs, int writes) {
        return "verdict=" + verdict + " elapsed_ms=" + elapsedMs + " writes=" + writes;
    }
}
