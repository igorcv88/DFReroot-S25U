package com.polygraphene.df.reroot;

/**
 * Keep the boot animation on screen across the soft-reboot teardown.
 *
 * ## The measurement this exists for
 *
 * Three early runs, elapsed ms in the boot that armed them:
 *
 * | boot | job entered | sf_stop_bootanim | soft reboot dispatched |
 * |---|---|---|---|
 * | e8146b67 | 17 139 | 18 627 | 19 728 |
 * | 93e2e678 | 16 945 | 18 391 | 19 246 |
 * | 36e94b66 | 46 398 | 47 982 | 48 547 |
 *
 * The scheduler hands the job over 1.4-1.6 s before the animation ends, and the
 * chain needs about 3.6 s from there (2.1-2.6 s to the dispatch, ~1.4 s more to
 * the teardown, then the restart). No reordering closes a 2 s gap, so the owner's
 * second objective - the whole chain behind the animation - cannot be met by
 * making the chain faster. It is met by making the animation last longer.
 *
 * In all three boots the native step had ALREADY RETURNED before the animation
 * ended, so root exists inside the window. That is what makes this possible at
 * all: the hold is issued from a root shell the chain itself created.
 *
 * ## The mechanism
 *
 * `bootanimation` is an init service (`class core animation`, `oneshot`,
 * `disabled`) that polls `service.bootanim.exit` at most every 50 ms and exits
 * when it reads non-zero (BootAnimation.cpp, EXIT_PROP_NAME / checkExit).
 * SurfaceFlinger sets that property when the framework finishes booting.
 *
 * So the hold is: clear the property, then ask init to start the service. If the
 * animation is still alive the start is a no-op and clearing the flag is what
 * keeps it alive; if it has already exited, the service runs again and paints
 * over whatever is on screen. Both paths converge, which is why no race has to
 * be won.
 *
 * The RELEASE is the restarted framework's own, and WHERE it happens is the
 * whole safety argument of this file. Read out of AOSP source rather than
 * assumed, because the owner's review asked the third question this change
 * needed and an earlier draft had not answered it: what does Samsung's
 * bootchecker do while the animation is held?
 *
 * ## What blocking the animation would cost, and why this does not
 *
 * `WindowManagerService.performEnableScreen()` runs in this order:
 *
 * <pre>
 *   if (!mBootAnimationStopped) {
 *       SystemProperties.set("service.bootanim.exit", "1");   // (1)
 *       mBootAnimationStopped = true;
 *   }
 *   if (!mForceDisplayEnabled &amp;&amp; !checkBootAnimationCompleteLocked()) return; // (2)
 *   ...
 *   mActivityManager.bootAnimationComplete();                  // (3)
 * </pre>
 *
 * and `checkBootAnimationCompleteLocked()` returns false while
 * `init.svc.bootanim` reads `running`, re-posting itself every 50 ms.
 * `bootAnimationComplete()` is what reaches
 * `ActivityManagerService.finishBooting()`, which contains:
 *
 * <pre>
 *   SystemProperties.set("sys.boot_completed", "1");
 *   SystemProperties.set("dev.bootcomplete", "1");
 * </pre>
 *
 * So a running boot animation DOES hold back `dev.bootcomplete`, and
 * AGENTS.md 3.6.2 records that Samsung's rule restoring
 * `dev.platform_bootcomplete` is keyed on exactly that property, in exactly the
 * region of two unexplained `reboot,rollback_staged_install(bootchecker_timeout)`
 * reboots. A hold that outlived the restarted framework's own boot would sit on
 * that mechanism, which is not a cosmetic change.
 *
 * It does not, and line (1) is the reason: the restarted framework sets the exit
 * property ITSELF, before it checks whether the animation stopped. Its
 * `system_server` is a new process with `mBootAnimationStopped == false`, so the
 * first pass of `performEnableScreen` in the restarted boot clears this hold
 * unconditionally. What remains between that write and `finishBooting()` is the
 * service's own exit latency - one 50 ms poll in BootAnimation.cpp's
 * `checkExit()` plus process teardown - and that latency is paid by every
 * ordinary boot on this device already.
 *
 * The hold therefore ends when the restarted framework is ready to enable the
 * screen, which is the moment the owner asked for, and nothing in this app has
 * to time the end of the teardown. That is AGENTS.md 3.6.2's rule: the
 * postcondition of an operation that re-creates userspace belongs to the
 * firmware, and the process that asked for it is the one being killed.
 *
 * ## The case the watchdog is actually for
 *
 * If the teardown never happens, the OLD framework is still up with
 * `mDisplayEnabled == true`, so `performEnableScreen` returns at its first line
 * and NOTHING will clear the flag again. That boot also never restarted zygote,
 * so bootchecker has nothing pending and the watchdog's only job is to give the
 * screen back. This is why the watchdog exists and why it does not need to be
 * shorter than a boot-health timeout nobody here has measured.
 *
 * What this file does NOT establish: that a restarted framework which never
 * reaches `performEnableScreen` is survivable. It is not, with or without this
 * hold - a framework that never declares boot complete is the rollback
 * condition itself - and the only thing the hold adds there is that the failure
 * is hidden behind an animation for {@link #WATCHDOG_SECONDS} instead of behind
 * a lock screen. The trace says which happened.
 *
 * ## Why it can never strand the device
 *
 * A held animation with no release is a device its owner cannot use until a hard
 * reboot, which is a worse failure than the lock screen this removes. Three
 * properties keep that off the device, and all three are load-bearing:
 *
 *  1. **The watchdog is armed BEFORE the hold**, in the same shell, and it is a
 *     `setsid` child so the teardown that kills the framework does not kill it.
 *     It clears the property unconditionally after {@link #WATCHDOG_SECONDS}.
 *     Arming it after the hold would leave a window where the animation is up
 *     and nothing is scheduled to take it down.
 *  2. **No verdict here refuses anything.** The hold is issued after root is
 *     proven and before the claim; a shell that cannot set the property, an
 *     SELinux denial on `ctl.start`, a missing service - each is recorded and
 *     the chain proceeds exactly as it did before this file existed.
 *  3. **A caller that learns the teardown did NOT happen releases at once**
 *     ({@link #releaseCommand()}), rather than leaving the owner to wait out the
 *     watchdog.
 */
public final class BootAnimationHold {

    private BootAnimationHold() {}

    /** The property BootAnimation.cpp polls; non-zero means exit. */
    public static final String EXIT_PROP = "service.bootanim.exit";

    /**
     * The watchdog's ceiling, in seconds.
     *
     * It has to outlast the longest restart this device has produced and still
     * be short enough that a stranded animation is an annoyance rather than a
     * reason to hold the power button. The restarted framework reached
     * LOCKED_BOOT_COMPLETED 1 215 ms after the teardown in boot 36e94b66 and
     * BOOT_COMPLETED 36 s later, with the release itself coming from
     * SurfaceFlinger at the first of those. 45 s is therefore several times the
     * observed need and well under a minute of blank screen in the worst case.
     */
    public static final int WATCHDOG_SECONDS = 45;

    /** Tag of the line reporting the init service's state. */
    public static final String SVC_PREFIX = "DFR_BOOTANIM_SVC=";
    /** Tag of the line reporting the exit property after the hold. */
    public static final String EXIT_PREFIX = "DFR_BOOTANIM_EXIT=";

    /** The service is running and the exit flag is clear. */
    public static final String HELD = "HELD";
    /** The shell ran and the animation is not held; the chain is unaffected. */
    public static final String NOT_HELD = "NOT_HELD";
    /** The shell did not run, or said nothing this build can read. */
    public static final String UNKNOWN = "UNKNOWN";

    /**
     * Arm the watchdog, clear the exit flag, start the service, report back.
     *
     * One shell, in this order, because the order is the safety argument. The
     * watchdog's own `setprop` is the only thing in this app that can end a hold
     * without the restarted framework, so it is started first and detached from
     * the session, and its output is discarded so the shell is not kept open by
     * an unread pipe.
     *
     * `setprop ctl.start` rather than the `start` shell command: the command is
     * not present in every image, the property is the interface init actually
     * reads, and a denial on it is visible in the reported service state.
     */
    public static String holdCommand() {
        return "setsid sh -c 'sleep " + WATCHDOG_SECONDS + "; setprop " + EXIT_PROP
                + " 1' </dev/null >/dev/null 2>&1 &\n"
                + "setprop " + EXIT_PROP + " 0\n"
                + "setprop ctl.start bootanim\n"
                // The service state is asynchronous: init forks, execs and only
                // then publishes `running`. A reading taken immediately would
                // report `stopped` for a hold that worked.
                + "sleep 0.4\n"
                + "echo " + SVC_PREFIX + "$(getprop init.svc.bootanim)\n"
                + "echo " + EXIT_PREFIX + "$(getprop " + EXIT_PROP + ")\n";
    }

    /**
     * End a hold whose teardown did not happen.
     *
     * Deliberately NOT the inverse of the hold: it does not stop the service,
     * because the thing that reads the flag is the service itself and letting it
     * exit on its own is the same path the firmware uses. Stopping it through
     * init would additionally need a `ctl.stop` the hold never proved it has.
     */
    public static String releaseCommand() {
        return "setprop " + EXIT_PROP + " 1\n";
    }

    /**
     * Read the hold's own report. {@code ran} is the shell's verdict.
     *
     * UNKNOWN whenever either line is missing: a hold that cannot say what it
     * did is not a hold that worked, and the difference matters to the next
     * physical boot, which is the only place this can be observed (AGENTS.md
     * 3.7).
     */
    public static String verdict(boolean ran, String output) {
        if (!ran || output == null) return UNKNOWN;
        String svc = valueOf(output, SVC_PREFIX);
        String exit = valueOf(output, EXIT_PREFIX);
        if (svc == null || exit == null) return UNKNOWN;
        if ("running".equals(svc) && "0".equals(exit)) return HELD;
        return NOT_HELD;
    }

    /** The value tagged {@code prefix}, or null when the tag is absent. */
    private static String valueOf(String output, String prefix) {
        for (String raw : output.split("\n", -1)) {
            String line = raw.trim();
            if (line.startsWith(prefix)) {
                String value = line.substring(prefix.length()).trim();
                // An empty getprop answer is "the property is unset", which says
                // nothing about the hold; it is not a value.
                return value.isEmpty() ? null : value;
            }
        }
        return null;
    }
}
