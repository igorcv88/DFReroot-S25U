import com.polygraphene.df.reroot.BootAnimationFreeze;

/**
 * The hold's policy, with no device.
 *
 * The property write itself is platform and lives in the Kotlin controller;
 * what is asserted here is everything that decides whether the hold is believed
 * and when it stops - the two things that, got wrong, leave a device sitting in
 * a boot animation with its boot never completing.
 */
public final class BootAnimationFreezeTest {

    private static int passed;
    private static int failed;

    public static void main(String[] args) {
        verdicts();
        budget();
        constants();
        releaseValue();
        record();
        System.out.println("BootAnimationFreezeTest: " + passed + "/"
                + (passed + failed) + " passed");
        if (failed > 0) System.exit(1);
    }

    private static void verdicts() {
        // The only HELD: the write returned and the read-back is still the hold.
        eq(BootAnimationFreeze.HELD, BootAnimationFreeze.verdict(true, "0"),
                "wrote and reads back 0");
        eq(BootAnimationFreeze.HELD, BootAnimationFreeze.verdict(true, " 0 "),
                "whitespace around the read-back is not a different value");
        // A write that returned while init dropped it. SELinux denials on a
        // property write do not always throw, which is the whole reason the
        // read-back exists.
        eq(BootAnimationFreeze.NOT_HELD, BootAnimationFreeze.verdict(true, "1"),
                "wrote but reads back 1");
        eq(BootAnimationFreeze.NOT_HELD, BootAnimationFreeze.verdict(true, ""),
                "wrote but reads back empty");
        eq(BootAnimationFreeze.NOT_HELD, BootAnimationFreeze.verdict(false, "0"),
                "write refused, whatever it reads back");
        // Nothing could be established either way.
        eq(BootAnimationFreeze.UNKNOWN, BootAnimationFreeze.verdict(true, null),
                "wrote but cannot read back");
        eq(BootAnimationFreeze.UNKNOWN, BootAnimationFreeze.verdict(false, null),
                "neither write nor read");
    }

    private static void budget() {
        yes(BootAnimationFreeze.shouldKeepHolding(0), "a fresh hold keeps going");
        yes(BootAnimationFreeze.shouldKeepHolding(
                BootAnimationFreeze.WATCHDOG_BUDGET_MS - 1), "just inside the budget");
        no(BootAnimationFreeze.shouldKeepHolding(
                BootAnimationFreeze.WATCHDOG_BUDGET_MS), "the budget is a ceiling");
        no(BootAnimationFreeze.shouldKeepHolding(
                BootAnimationFreeze.WATCHDOG_BUDGET_MS * 10), "past it");
        // An unreadable clock cannot bound the hold, and an unbounded hold is
        // the one outcome worse than no hold at all.
        no(BootAnimationFreeze.shouldKeepHolding(-1), "a negative clock stops it");
    }

    private static void constants() {
        eq("service.bootanim.exit", BootAnimationFreeze.EXIT_PROP,
                "the property this uid may write");
        eq("0", BootAnimationFreeze.HOLD, "0 keeps the animation running");
        eq("1", BootAnimationFreeze.RELEASE, "1 is what WMS writes");
        // Below Samsung's observed ~840 ms read cadence, with room for a missed
        // tick: a slower rewrite loses the race against WMS's own write of 1.
        // 300 ms was the first value and boot 782db5bc measured it losing by
        // 299 ms. AOSP's BootAnimation re-reads at up to
        // MAX_CHECK_EXIT_INTERVAL_US = 50 ms, so the backstop has to be below
        // the animation's CHECK interval, not below its logging cadence.
        yes(BootAnimationFreeze.REWRITE_INTERVAL_MS > 0
                && BootAnimationFreeze.REWRITE_INTERVAL_MS < 50,
                "the backstop rewrite beats the animation's check interval");
        // Has to cover dispatch -> post-root -> exec (~3.5 s measured) and stay
        // far from any plausible firmware boot watchdog.
        yes(BootAnimationFreeze.WATCHDOG_BUDGET_MS >= 10_000L
                && BootAnimationFreeze.WATCHDOG_BUDGET_MS <= 60_000L,
                "the budget covers the chain and stays bounded");
    }

    private static void releaseValue() {
        // The boot asked for the exit while the hold was up: hand it back.
        eq(BootAnimationFreeze.RELEASE, BootAnimationFreeze.releaseValue(true),
                "a cleared write of 1 is handed back on release");
        // It never asked. Boot 782db5bc: a refusing dispatch wrote 1 here and
        // cut the restarted boot's own animation from ~15 s to 8.7 s, with
        // WindowManagerService never having asked for the exit. A release
        // restores; it does not decide.
        if (BootAnimationFreeze.releaseValue(false) != null) {
            failed++;
            System.out.println("  FAIL - a release must write nothing when the"
                    + " boot never asked for the exit");
        } else {
            passed++;
        }
    }

    private static void record() {
        eq("verdict=HELD elapsed_ms=120 writes=3",
                BootAnimationFreeze.record("HELD", 120, 3), "the trace detail");
    }

    private static void eq(String want, String got, String what) {
        if (want.equals(got)) {
            passed++;
        } else {
            failed++;
            System.out.println("  FAIL - " + what + ": want " + want + ", got " + got);
        }
    }

    private static void yes(boolean v, String what) {
        if (v) passed++; else { failed++; System.out.println("  FAIL - " + what); }
    }

    private static void no(boolean v, String what) {
        yes(!v, what);
    }
}
