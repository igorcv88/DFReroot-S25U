package com.polygraphene.df.reroot;

import java.util.ArrayList;
import java.util.List;

/**
 * When each step of the soft-reboot dispatch happened.
 *
 * ## Why this is not the trace
 *
 * {@code AutoRootStore.traceSoftReboot} is single-slot: every call replaces the
 * previous phase, and a failed write there REFUSES the step it precedes
 * (AGENTS.md 3.6.1). Both properties are deliberate and neither may be given up,
 * so after a dispatch only `phase=EXEC_RETURNED` survives - which is why the
 * dispatch-to-restart interval, the one the boot-animation hold is meant to
 * cover, was the single interval with no decomposition behind it.
 *
 * This record is the decomposition and it is TELEMETRY. It refuses nothing, it
 * is written on a best-effort basis, and no policy reads it. A measurement that
 * can refuse an operation is not a measurement.
 *
 * ## The ordering that makes it useful
 *
 * Stamps are accumulated in memory and written twice: once before the exec, and
 * once if the exec returns. The first write is the load-bearing one - a
 * successful teardown kills this process, so a record written only afterwards
 * would exist for precisely the runs that failed.
 *
 * The clock is {@code SystemClock.elapsedRealtime()}, the same clock the trace,
 * the early-root journal and `/proc/enhanced_boot_stat`'s ktime column use, so a
 * line here is directly comparable with `sf_stop_bootanim` and with the chain's
 * own steps without any conversion.
 */
public final class SoftRebootTiming {

    /** One step's name and when it happened, in boot-elapsed milliseconds. */
    private final List<String> steps = new ArrayList<>();
    private final String bootId;

    public SoftRebootTiming(String bootId) {
        this.bootId = bootId == null ? "" : bootId;
    }

    /**
     * Note that {@code step} happened at {@code elapsedMs}.
     *
     * A negative stamp is kept rather than dropped: the clock being unreadable
     * at one boundary is itself a reading, and dropping it would silently
     * shorten the interval around it (AGENTS.md 3.7).
     */
    public void at(String step, long elapsedMs) {
        if (step == null || step.isEmpty()) return;
        steps.add(step + "=" + elapsedMs);
    }

    /** How many steps have been recorded. */
    public int size() {
        return steps.size();
    }

    /**
     * The record as written.
     *
     * {@code complete} says whether the dispatch got as far as the exec
     * returning. The pre-exec write says `complete=0`, and a record left at 0
     * after a boot means the process did not survive its own exec - which, for
     * this operation, is the successful case.
     */
    public String format(boolean complete) {
        StringBuilder out = new StringBuilder();
        out.append("boot_id=").append(bootId).append('\n');
        out.append("complete=").append(complete ? 1 : 0).append('\n');
        for (String step : steps) {
            out.append(step).append('\n');
        }
        return out.toString();
    }
}
