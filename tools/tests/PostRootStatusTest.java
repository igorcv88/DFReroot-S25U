import com.polygraphene.df.reroot.PostRootStatus;

public final class PostRootStatusTest {
    private static int checks;

    private static void expect(boolean condition, String label) {
        checks++;
        if (!condition) throw new AssertionError(label);
    }

    private static String record(String bootId) {
        return "state=POST_ROOT_COMPLETE\n"
                + "boot_id=" + bootId + "\n"
                + "ksu_version=32601\n"
                + "uapi_version=2\n"
                + "runtime_mode=late-load\n"
                + "selinux=1\n";
    }

    private static void refused(String value, String bootId, int liveSelinux, String label) {
        expect(!PostRootStatus.evaluate(value, bootId, liveSelinux).complete, label);
    }

    public static void main(String[] args) {
        String boot = "0643a5e2-9a44-4bb9-b7a4-31a3b255e3ac";
        expect(PostRootStatus.evaluate(record(boot), boot, 1).complete, "exact record passes");
        refused(record("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"), boot, 1,
                "stale boot_id is refused");
        refused("state POST_ROOT_COMPLETE\n", boot, 1, "malformed status is refused");
        refused(record(boot).replace("POST_ROOT_COMPLETE", "BOOTSTRAP_HANDOFF"), boot, 1,
                "non-complete state is refused");
        refused(record(boot).replace("selinux=1", "selinux=0"), boot, 1,
                "recorded SELinux != 1 is refused");
        refused(record(boot), boot, 0, "live SELinux != 1 is refused");
        refused(record(boot).replace("ksu_version=32601", "ksu_version=0"), boot, 1,
                "invalid KernelSU version is refused");
        refused(record(boot).replace("uapi_version=2", "uapi_version=0"), boot, 1,
                "invalid UAPI version is refused");
        refused(record(boot).replace("runtime_mode=late-load", "runtime_mode=lkm"), boot, 1,
                "invalid runtime mode is refused");
        refused(record(boot) + "selinux=1\n", boot, 1, "duplicate key is refused");
        refused(record(boot) + "extra=value\n", boot, 1, "unknown key is refused");
        refused(null, boot, 1, "absent record is refused");

        /*
         * transport_fix: optional to PARSE, required to ACT.
         *
         * The previous pair writes no such line and still roots this device
         * correctly, so a record without it must stay complete - requiring it
         * here would refuse a good post-root state and break the chain on every
         * device that has not rebuilt. What it gates is one question, asked by
         * transportFixAllowed(), and there the default is no.
         */
        String fixed = record(boot) + "transport_fix="
                + PostRootStatus.EXPECTED_TRANSPORT_FIX + "\n";
        expect(PostRootStatus.evaluate(fixed, boot, 1).complete,
                "a record carrying the fix marker still parses as complete");
        expect(PostRootStatus.EXPECTED_TRANSPORT_FIX.equals(
                        PostRootStatus.evaluate(fixed, boot, 1).transportFix),
                "the marker is reported back to the caller");
        expect(PostRootStatus.evaluate(record(boot), boot, 1).complete
                        && PostRootStatus.evaluate(record(boot), boot, 1).transportFix == null,
                "a record from the previous pair is complete with no marker");

        expect(PostRootStatus.transportFixAllowed(PostRootStatus.evaluate(fixed, boot, 1)),
                "the supercall is allowed only with the exact marker");
        expect(!PostRootStatus.transportFixAllowed(
                        PostRootStatus.evaluate(record(boot), boot, 1)),
                "no marker means no supercall");
        expect(!PostRootStatus.transportFixAllowed(PostRootStatus.evaluate(
                        record(boot) + "transport_fix=kdp-cred-0\n", boot, 1)),
                "an unknown marker means no supercall");
        expect(!PostRootStatus.transportFixAllowed(PostRootStatus.evaluate(
                        fixed, "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", 1)),
                "the marker from another boot means no supercall");
        expect(!PostRootStatus.transportFixAllowed(
                        PostRootStatus.evaluate(fixed, boot, 0)),
                "a marker with SELinux not enforcing means no supercall");
        expect(!PostRootStatus.transportFixAllowed(null),
                "a null verdict means no transport/grant permission");
        refused(record(boot) + "transport_fix=a\ntransport_fix=b\n", boot, 1,
                "a duplicated marker is refused outright");

        /*
         * The record exists and could not be read. The caller holds a sentinel,
         * not a record; evaluate() would name the sentinel ("malformed status
         * line: dfr_record_unreadable") instead of the I/O failure, so there is a
         * verdict for it. It must refuse, must carry no marker, and must say what
         * actually happened.
         */
        PostRootStatus.Verdict unreadable = PostRootStatus.unreadable();
        expect(!unreadable.complete, "an unreadable record is refused");
        expect(unreadable.transportFix == null,
                "an unreadable record carries no transport fix");
        expect(!PostRootStatus.transportFixAllowed(unreadable),
                "an unreadable record means no supercall");
        expect(unreadable.reason.contains("could not be read"),
                "the unreadable verdict names the read failure, not an absent file");
        expect(!unreadable.reason.equals(
                        PostRootStatus.evaluate(null, boot, 1).reason),
                "unreadable and absent are distinct reasons");

        /*
         * The timing keys. They must be accepted, must not be required, and
         * must not change a single verdict - a record with them and the same
         * record without them are the same answer. Also tested: an unknown key
         * that merely LOOKS like one is still refused, because tolerating a
         * prefix would make a typo in ksud silently invisible.
         */
        String timed = record(boot)
                + "pre_closeout_ms=1180\nenforce_ms=142\ntotal_ms=1322\n"
                + "kallsyms_ms=301\ninit_module_ms=138\n";
        expect(PostRootStatus.evaluate(timed, boot, 1).complete,
                "a record carrying the timing keys passes");
        expect(PostRootStatus.evaluate(record(boot), boot, 1).complete,
                "a record WITHOUT them still passes - they are never required");
        expect(PostRootStatus.evaluate(timed, boot, 1).complete
                        == PostRootStatus.evaluate(record(boot), boot, 1).complete,
                "the timing keys change no verdict");
        expect(PostRootStatus.transportFixAllowed(PostRootStatus.evaluate(timed, boot, 1))
                        == PostRootStatus.transportFixAllowed(
                                PostRootStatus.evaluate(record(boot), boot, 1)),
                "the timing keys change no transport-fix decision");
        refused(timed.replace("selinux=1", "selinux=0"), boot, 1,
                "a timed record still refuses on recorded SELinux != 1");
        refused(record(boot) + "mount_ms=1180\n", boot, 1,
                "a near-miss key name is still refused, so a ksud typo is loud");
        refused(record(boot) + "total_ms=1322\ntotal_ms=1322\n", boot, 1,
                "a duplicated timing key is refused like any other duplicate");
        /*
         * The split added on 2026-12-24. Boot 81578ec8 put 439 ms between
         * ksuinit opening /dev/kmsg and "kernelsu.ko loaded successfully!" -
         * the largest step of a 1 546 ms post-root phase. Reading ksuinit then
         * showed that window is init_module alone: the kallsyms pass completes
         * before open_kmsg_at_end(), the function that logs that line. These
         * keys therefore confirm on the device what the source says, which is
         * not the same evidence.
         *
         * Each is asserted ALONE as well as together, because ksud will gain
         * them in one commit and could emit one and not the other if a store
         * is missed; a pair tested only as a pair would pass that.
         */
        expect(PostRootStatus.evaluate(
                        record(boot) + "kallsyms_ms=301\n", boot, 1).complete,
                "kallsyms_ms alone is tolerated");
        expect(PostRootStatus.evaluate(
                        record(boot) + "init_module_ms=138\n", boot, 1).complete,
                "init_module_ms alone is tolerated");
        refused(record(boot) + "kallsyms_time_ms=301\n", boot, 1,
                "a near-miss on the new keys is refused too, so a ksud typo in "
                        + "THESE is as loud as a typo in the first three");
        refused(record(boot) + "init_module_ms=138\ninit_module_ms=138\n", boot, 1,
                "a duplicated new timing key is refused like any other duplicate");
        expect(PostRootStatus.TIMING_KEYS.size() == 5,
                "the timing contract is exactly the five keys ksud will write");

        System.out.println("PostRootStatusTest: " + checks + "/" + checks + " passed");
    }
}
