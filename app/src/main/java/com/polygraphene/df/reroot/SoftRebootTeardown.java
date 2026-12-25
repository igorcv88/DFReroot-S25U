package com.polygraphene.df.reroot;

import java.util.Set;

/**
 * Which teardown the soft reboot asks the pinned daemon for.
 *
 * <p>There are two, and the conventional one is not a legacy path to be
 * retired. {@code soft-reboot} runs a bare {@code stop}, which
 * {@code ControlDefaultServices()} expands to netd, surfaceflinger,
 * audioserver and the zygotes - so SurfaceFlinger goes down, the screen
 * blacks and the boot animation replays from frame 0.
 * {@code soft-reboot-keep-sf} stops only the zygotes and cycles the services
 * zygote's own {@code onrestart} block names, leaving SurfaceFlinger alive.
 *
 * <p>The restricted form is the one the visual goal needs and the one with no
 * physical evidence behind it. The conventional form is what has rooted this
 * device, repeatedly, and it stays reachable for exactly the case the owner
 * named: a module set the restricted teardown cannot serve.
 *
 * <p><b>Why an allowlist of daemon digests, and not a setting.</b> A daemon
 * built before the subcommand existed does not implement
 * {@code soft-reboot-keep-sf}. Asking it for one is not a no-op: clap refuses
 * the argument, the daemon exits, and the chain has announced a teardown that
 * never happened - in the early window, with the framework still expected to
 * be replaced. So the restricted form requires POSITIVE evidence that this
 * exact pinned daemon carries it, and absence selects the conventional form.
 * That is AGENTS.md 2, and it is the same mechanism as
 * {@code EarlyRootPolicy.EARLY_LOAD_AUTHORIZED_ARTEFACTS}: in-source,
 * immutable, exact-match, one deliberate owner decision per entry.
 *
 * <p><b>And there is no fallback inside a boot.</b> A daemon that was asked
 * for the restricted teardown and returned non-zero cannot be distinguished,
 * from here, between "refused the argument before doing anything" and "tore
 * part of userspace down and then failed". Retrying the conventional teardown
 * on the second reading would stop services a half-finished teardown had
 * already stopped. The allowlist prevents the mis-selection; a retry would
 * only paper over it.
 */
public final class SoftRebootTeardown {

    private SoftRebootTeardown() {
    }

    /** The subcommand of the conventional teardown. Unchanged upstream. */
    public static final String CONVENTIONAL = "soft-reboot";

    /** The subcommand of the teardown restricted to the zygotes. */
    public static final String RESTRICTED = "soft-reboot-keep-sf";

    public static final String VERDICT_RESTRICTED = "RESTRICTED_KEEP_SF";
    public static final String VERDICT_CONVENTIONAL = "CONVENTIONAL";
    /** The pinned daemon is not known to implement the restricted teardown. */
    public static final String VERDICT_DAEMON_NOT_CAPABLE = "DAEMON_NOT_KEEP_SF_CAPABLE";
    /** No daemon is pinned for this firmware, so nothing can be said. */
    public static final String VERDICT_NO_PINNED_DAEMON = "NO_PINNED_DAEMON";

    /*
     * The SHA-256 of every pinned daemon the owner has confirmed implements
     * `soft-reboot-keep-sf`. Empty until a corrected daemon exists.
     *
     * The first keepsf build, f3e76055..., and the first promoted one,
     * 1f506729..., are deliberately NOT here. Both were built before the
     * service list was corrected against the device's own
     * init.zygote64.rc: they cycle six of the seven services init cycles,
     * omitting perfmond, and reproduce none of the three onrestart commands
     * that are not restarts - including the zygote_kwl wakelock init holds
     * across a zygote restart. A daemon that tears userspace down less
     * completely than init does is not a daemon to authorise.
     */
    private static final Set<String> KEEP_SF_CAPABLE_DAEMONS = Set.of(
            // RMGLabs-Payloads run 51848124660, built with staging_profile
            // dfreroot, dfr_transient, secure_late_load, managerless_app_grants
            // and restricted_teardown. Its embedded module is
            // 4b8965cd...4fe8731c, byte-identical to the module inside the
            // d717d192 daemon that has a physical early-load PASS - proven by
            // extracting the deflate stream from both binaries, since the
            // repository pins the daemon and has never recorded its module.
            //
            // Being listed here means the daemon IMPLEMENTS the zygote-only
            // teardown, which is a fact about its bytes. It is not evidence
            // that the teardown works, and no boot has been taken with it.
            "19599ff7adb63f123017fce67e979e49c57a682d0c2242d96bb5359438558ebb");

    /**
     * The subcommand to pass, given the digest of the daemon actually pinned
     * for this firmware.
     *
     * @param pinnedKsudSha256 lowercase hex, or null/empty when no daemon is
     *                         pinned for this device
     */
    public static String subcommand(String pinnedKsudSha256) {
        /*
         * VERDICT_RESTRICTED, not RESTRICTED. The first version of this line
         * compared the verdict against the SUBCOMMAND string, so it was never
         * equal and the restricted teardown could never be selected - and an
         * empty allowlist made that indistinguishable from "nothing is
         * authorised yet". Found when the first entry was added.
         */
        return VERDICT_RESTRICTED.equals(verdict(pinnedKsudSha256))
                ? RESTRICTED : CONVENTIONAL;
    }

    /**
     * Why that subcommand, as a value a log reader can act on. Kept apart from
     * {@link #subcommand} because "the restricted teardown was not asked for"
     * and "it was asked for and the daemon could not serve it" send the next
     * physical run to different places (AGENTS.md 3.7).
     */
    public static String verdict(String pinnedKsudSha256) {
        if (pinnedKsudSha256 == null || pinnedKsudSha256.isEmpty()) {
            return VERDICT_NO_PINNED_DAEMON;
        }
        if (KEEP_SF_CAPABLE_DAEMONS.contains(pinnedKsudSha256)) {
            return VERDICT_RESTRICTED;
        }
        return VERDICT_DAEMON_NOT_CAPABLE;
    }

    /** The verdict is RESTRICTED only when the subcommand is too. */
    public static String describe(String pinnedKsudSha256) {
        String v = verdict(pinnedKsudSha256);
        return "teardown=" + subcommand(pinnedKsudSha256) + " verdict=" + v;
    }
}
