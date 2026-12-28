import com.polygraphene.df.reroot.SoftRebootTiming;
/**
 * The soft-reboot phase record.
 *
 * It cannot be exercised on a device without spending a reboot, and it is the
 * only instrument that decomposes the dispatch: the trace beside it is
 * single-slot, so after a teardown only its last phase survives.
 */
public final class SoftRebootTimingTest {
    private static int passed;
    private static int failed;

    private static void check(boolean ok, String what) {
        if (ok) { passed++; System.out.println("  ok   - " + what); }
        else { failed++; System.out.println("  FAIL - " + what); }
    }

    public static void main(String[] args) {
        timingRecord();
        System.out.println("SoftRebootTimingTest: " + passed + "/" + (passed + failed)
                + " passed");
        if (failed > 0) System.exit(1);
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
