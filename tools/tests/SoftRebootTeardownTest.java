import com.polygraphene.df.reroot.SoftRebootTeardown;

/**
 * Negative cases for the teardown selection. A gate that cannot fail is not a
 * gate, so every element gets one: an unknown digest, an absent digest, an
 * empty digest, a near-miss, and the allowlist's own emptiness.
 */
public class SoftRebootTeardownTest {

    private static int failures = 0;
    private static int checks = 0;

    private static void check(String name, boolean cond) {
        checks++;
        if (!cond) {
            failures++;
            System.err.println("[x] " + name);
        }
    }

    private static void eq(String name, String expected, String actual) {
        check(name + " (expected " + expected + ", got " + actual + ")",
                expected.equals(actual));
    }

    public static void main(String[] args) throws Exception {
        String listed = firstListedDaemon();

        /*
         * The allowlist is empty until a corrected daemon exists, so EVERY
         * digest must select the conventional teardown. This assertion is the
         * one that goes stale on purpose: the day an entry is added, it fails
         * and whoever added it writes the positive case beneath it.
         */
        check("allowlist is empty or the positive case below was written",
                listed == null);

        // An unknown digest selects the conventional teardown, not the
        // restricted one. Absence of evidence is not permission.
        eq("unknown digest -> conventional",
                SoftRebootTeardown.CONVENTIONAL,
                SoftRebootTeardown.subcommand(
                        "0000000000000000000000000000000000000000000000000000000000000000"));
        eq("unknown digest verdict",
                "DAEMON_NOT_KEEP_SF_CAPABLE",
                SoftRebootTeardown.verdict(
                        "0000000000000000000000000000000000000000000000000000000000000000"));

        // The two keepsf daemons built before the service list was corrected
        // must NOT be capable. They omit perfmond and all three non-restart
        // onrestart commands.
        eq("first keepsf build is not capable",
                "DAEMON_NOT_KEEP_SF_CAPABLE",
                SoftRebootTeardown.verdict(
                        "f3e76055d7fef993c98afecf3ed12cd21e591f14ae1e2ca30345c1aac9d95a9a"));
        eq("first promoted keepsf build is not capable",
                "DAEMON_NOT_KEEP_SF_CAPABLE",
                SoftRebootTeardown.verdict(
                        "1f506729dd4922afe0ad8c41eeaff2dd8325e6e80f3419090ff34974a8fdb5e7"));

        // No daemon pinned for this firmware is its own reading, not a
        // capability answer (AGENTS.md 3.7).
        eq("null digest verdict", "NO_PINNED_DAEMON",
                SoftRebootTeardown.verdict(null));
        eq("empty digest verdict", "NO_PINNED_DAEMON",
                SoftRebootTeardown.verdict(""));
        eq("null digest -> conventional", SoftRebootTeardown.CONVENTIONAL,
                SoftRebootTeardown.subcommand(null));
        eq("empty digest -> conventional", SoftRebootTeardown.CONVENTIONAL,
                SoftRebootTeardown.subcommand(""));

        // The subcommand strings are the ksud CLI's, and a typo in either is
        // an argument the daemon refuses.
        eq("conventional subcommand spelling", "soft-reboot",
                SoftRebootTeardown.CONVENTIONAL);
        eq("restricted subcommand spelling", "soft-reboot-keep-sf",
                SoftRebootTeardown.RESTRICTED);

        // describe() must never say RESTRICTED while subcommand() says
        // otherwise: one reading, two fields, no disagreement.
        String d = SoftRebootTeardown.describe(
                "0000000000000000000000000000000000000000000000000000000000000000");
        check("describe carries both fields",
                d.contains("teardown=soft-reboot") && d.contains("verdict="));
        check("describe does not claim RESTRICTED for an unknown digest",
                !d.contains("verdict=RESTRICTED_KEEP_SF"));

        // Case sensitivity: a digest differing only in case is a different
        // string and must not match (AGENTS.md 3.1, same rule).
        if (listed != null) {
            eq("upper-case digest does not match",
                    "DAEMON_NOT_KEEP_SF_CAPABLE",
                    SoftRebootTeardown.verdict(listed.toUpperCase()));
            eq("listed digest selects the restricted teardown",
                    SoftRebootTeardown.RESTRICTED,
                    SoftRebootTeardown.subcommand(listed));
        }

        // A verdict is never a subcommand. Conflating them is what made
        // subcommand() unable to ever select the restricted teardown, and the
        // allowlist being empty hid it: an inert feature and an unauthorised
        // one look identical until something is authorised.
        check("the verdict constant is not the subcommand constant",
                !SoftRebootTeardown.RESTRICTED.equals(
                        SoftRebootTeardown.VERDICT_RESTRICTED));

        System.out.println("SoftRebootTeardown: " + checks + " checks, "
                + failures + " failures");
        if (failures > 0) {
            System.exit(1);
        }
    }

    /** The first allowlisted digest, or null when the allowlist is empty. */
    @SuppressWarnings("unchecked")
    private static String firstListedDaemon() throws Exception {
        java.lang.reflect.Field f =
                SoftRebootTeardown.class.getDeclaredField("KEEP_SF_CAPABLE_DAEMONS");
        f.setAccessible(true);
        java.util.Set<String> set = (java.util.Set<String>) f.get(null);
        return set.isEmpty() ? null : set.iterator().next();
    }
}
