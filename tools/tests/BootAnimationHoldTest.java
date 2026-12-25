import com.polygraphene.df.reroot.BootAnimationHold;
import com.polygraphene.df.reroot.SoftRebootTiming;
/**
 * The boot-animation hold and the soft-reboot phase record.
 *
 * Neither can be exercised on a device without spending a reboot, and the hold
 * in particular has one failure mode worth more than its benefit - an animation
 * that never comes down - so every property that keeps that off the device is
 * asserted here: the watchdog is armed before the hold, the release does not
 * depend on the hold's own shell, and no verdict is a refusal.
 */
public final class BootAnimationHoldTest {
    private static int passed;
    private static int failed;

    private static void check(boolean ok, String what) {
        if (ok) { passed++; System.out.println("  ok   - " + what); }
        else { failed++; System.out.println("  FAIL - " + what); }
    }

    public static void main(String[] args) {
        holdCommandShape();
        verdicts();
        timingRecord();
        System.out.println("BootAnimationHoldTest: " + passed + "/" + (passed + failed)
                + " passed");
        if (failed > 0) System.exit(1);
    }

    private static void holdCommandShape() {
        String cmd = BootAnimationHold.holdCommand();
        int watchdog = cmd.indexOf("setsid");
        int clear = cmd.indexOf("setprop " + BootAnimationHold.EXIT_PROP + " 0");
        int start = cmd.indexOf("ctl.start bootanim");
        check(watchdog >= 0 && clear >= 0 && start >= 0,
                "the hold arms a watchdog, clears the exit flag and starts the service");
        check(watchdog < clear && clear < start,
                "the watchdog is armed BEFORE the hold: arming it afterwards leaves a"
                        + " window where the animation is up and nothing will take it down");
        check(cmd.contains("sleep " + BootAnimationHold.WATCHDOG_SECONDS + ";"),
                "the watchdog releases after WATCHDOG_SECONDS");
        check(cmd.contains("</dev/null") && cmd.contains(">/dev/null"),
                "its streams are detached, so an unread pipe cannot hold the shell open");
        check(cmd.contains("setprop " + BootAnimationHold.EXIT_PROP + " 1"),
                "and what it does is clear the hold, not kill the service");
        check(cmd.indexOf("getprop init.svc.bootanim") > start,
                "the service state is read after the start, not before");
        check(cmd.contains("sleep 0.4"),
                "with a pause first: init publishes `running` asynchronously, so an"
                        + " immediate read reports stopped for a hold that worked");

        String rel = BootAnimationHold.releaseCommand();
        check(rel.contains("setprop " + BootAnimationHold.EXIT_PROP + " 1"),
                "the release clears the flag the animation polls");
        check(!rel.contains("ctl.stop"),
                "and does not need a ctl.stop the hold never proved it has");
        check(BootAnimationHold.WATCHDOG_SECONDS > 0
                        && BootAnimationHold.WATCHDOG_SECONDS <= 120,
                "the watchdog is bounded: an unbounded hold is a device its owner"
                        + " cannot use until a hard reboot");
    }

    private static void verdicts() {
        String held = BootAnimationHold.SVC_PREFIX + "running\n"
                + BootAnimationHold.EXIT_PREFIX + "0\n";
        check(BootAnimationHold.HELD.equals(BootAnimationHold.verdict(true, held)),
                "running service with a clear flag is HELD");
        check(BootAnimationHold.NOT_HELD.equals(BootAnimationHold.verdict(true,
                        BootAnimationHold.SVC_PREFIX + "stopped\n"
                                + BootAnimationHold.EXIT_PREFIX + "0\n")),
                "a stopped service is NOT_HELD: init refused the start");
        check(BootAnimationHold.NOT_HELD.equals(BootAnimationHold.verdict(true,
                        BootAnimationHold.SVC_PREFIX + "running\n"
                                + BootAnimationHold.EXIT_PREFIX + "1\n")),
                "a running service with the flag set is NOT_HELD: the write was denied"
                        + " and the animation is about to exit on its own");
        check(BootAnimationHold.UNKNOWN.equals(BootAnimationHold.verdict(false, held)),
                "a shell that did not run says nothing, whatever it printed");
        check(BootAnimationHold.UNKNOWN.equals(BootAnimationHold.verdict(true, null)),
                "no output is UNKNOWN, never HELD");
        check(BootAnimationHold.UNKNOWN.equals(BootAnimationHold.verdict(true,
                        BootAnimationHold.SVC_PREFIX + "running\n")),
                "one line of two is UNKNOWN: a hold that cannot say what it did is not"
                        + " a hold that worked (AGENTS.md 3.7)");
        check(BootAnimationHold.UNKNOWN.equals(BootAnimationHold.verdict(true,
                        BootAnimationHold.SVC_PREFIX + "\n"
                                + BootAnimationHold.EXIT_PREFIX + "0\n")),
                "an empty getprop answer is an unset property, not a value");
        check(BootAnimationHold.HELD.equals(BootAnimationHold.verdict(true,
                        "noise\n" + BootAnimationHold.SVC_PREFIX + "running\r\n"
                                + BootAnimationHold.EXIT_PREFIX + "0\nmore noise\n")),
                "surrounding shell noise and trailing whitespace do not hide a verdict");
    }

    private static void timingRecord() {
        SoftRebootTiming t = new SoftRebootTiming("boot-1");
        t.at("received_ms", 100);
        t.at("exec_start_ms", 1500);
        String pre = t.format(false);
        check(pre.contains("boot_id=boot-1\n"), "the phase record names its boot");
        check(pre.contains("complete=0\n"),
                "the pre-exec half says so: a record left at 0 means the process did"
                        + " not survive its own exec, which for this operation is success");
        check(pre.contains("received_ms=100\n") && pre.contains("exec_start_ms=1500\n"),
                "and carries each stamp");
        check(t.format(true).contains("complete=1\n"), "the post half says complete");

        SoftRebootTiming u = new SoftRebootTiming(null);
        u.at("sent_ms", -1);
        check(u.format(false).contains("sent_ms=-1\n"),
                "an unreadable clock is kept as -1, not dropped: dropping it would"
                        + " silently shorten the interval around it");
        u.at("", 5);
        u.at(null, 5);
        check(u.size() == 1, "a nameless stamp is not a stamp");
        check(u.format(false).startsWith("boot_id=\n"),
                "a missing boot id still produces a parsable record");
    }
}
