import com.polygraphene.df.reroot.AutoRootPolicy;
import com.polygraphene.df.reroot.EarlyBootProbePolicy;
import com.polygraphene.df.reroot.EarlyRootPolicy;

/**
 * Host regression suite for the Early Integrated Root policy.
 *
 * Every case here is one the device cannot be asked to reproduce on demand, and
 * most of them cost a full reboot to reach even once: a callback that fires in
 * the boot it was armed in, a persisted job restored minutes after the early
 * window closed, an app update between the arming and the boot, a journal left
 * behind by a run that died after transaction 5, a `/dev/df*` probe that answers
 * EACCES rather than ENOENT. The policy is pure precisely so these stay
 * testable, and a gate that cannot fail is not a gate - so each element gets its
 * own negative case.
 */
public class EarlyRootPolicyTest {

    private static int pass = 0;
    private static int fail = 0;

    private static final int CODE = 8;
    private static final String NAME = "2.0.15-zzic";
    private static final String KSUD =
            "d0cb516da0047b1b918f84adf8ce7a389c6285de9282cd6301514a40849af7fc";
    private static final String FP =
            "samsung/zzic/pa3q:17/BP4A.250505.005/S938BXXUCZZIC:user/release-keys";
    private static final String QUAL_BOOT = "0643a5e2-9a44-4bb9-b7a4-31a3b255e3ac";
    private static final String ARMED_BOOT = "aaaaaaaa-1111-2222-3333-444444444444";
    private static final String BOOT = "bbbbbbbb-5555-6666-7777-888888888888";
    private static final String NS = EarlyRootPolicy.EXPECTED_NAMESPACE;

    private static void check(boolean ok, String what) {
        if (ok) {
            pass++;
            System.out.println("  ok   - " + what);
        } else {
            fail++;
            System.out.println("  FAIL - " + what);
        }
    }

    private static String qualification() {
        return AutoRootPolicy.formatQualification(CODE, NAME, KSUD, FP, QUAL_BOOT,
                1759000000000L, false, QUAL_BOOT);
    }

    private static final String GEN = "7a1c3e5f90b2d4681357abcdef024680";
    private static final String STALE_GEN = "0011223344556677889900aabbccddee";

    private static String arm() {
        return arm(GEN);
    }

    private static String arm(String generation) {
        return EarlyRootPolicy.formatArm(ARMED_BOOT, EarlyRootPolicy.EXPECTED_JOB_ID,
                NS, 15_000L, 1, CODE, NAME, KSUD, FP, 300_000L, 1759000000000L,
                generation);
    }

    /** The same arming with the owner's soft-reboot box ticked. */
    private static String armSoft(boolean softReboot) {
        return EarlyRootPolicy.formatArm(ARMED_BOOT, EarlyRootPolicy.EXPECTED_JOB_ID,
                NS, 15_000L, 1, CODE, NAME, KSUD, FP, 300_000L, 1759000000000L,
                GEN, EarlyRootPolicy.THERMAL_STATUS_UNAVAILABLE, Float.NaN,
                softReboot);
    }

    /** Every element satisfied; each test below spoils exactly one. */
    private static EarlyRootPolicy.Inputs ready() {
        EarlyRootPolicy.Inputs in = new EarlyRootPolicy.Inputs();
        in.armRecord = arm();
        in.journalRecord = null;
        in.qualificationRecord = qualification();
        in.currentBootId = BOOT;
        in.callbackJobId = EarlyRootPolicy.EXPECTED_JOB_ID;
        in.callbackNamespace = NS;
        in.callbackGeneration = GEN;
        in.expectedNamespace = NS;
        in.readinessState = EarlyBootProbePolicy.NETWORKSTACK_READY;
        in.callbackElapsedMs = 15_300L;   // the captured boots: 14.6-17.1 s
        in.bootCompletedState = EarlyRootPolicy.BOOT_NOT_COMPLETED;
        in.markerState = AutoRootPolicy.MARKER_ABSENT;
        in.liveSelinux = 1;
        in.versionCode = CODE;
        in.versionName = NAME;
        in.ksudSha256 = KSUD;
        in.deviceFingerprint = FP;
        /*
         * The two new elements every dispatch has to name, and the two new
         * records it is weighed against. A fixture that left them unset would
         * refuse on TRIGGER_UNRECOGNISED and nothing below would test anything -
         * which is the failure mode of defaults, so they are set explicitly here
         * and spoiled one at a time in the cases that own them.
         */
        in.trigger = EarlyRootPolicy.TRIGGER_JOB;
        in.role = EarlyRootPolicy.ROLE_DISPATCH;
        in.bootanimState = EarlyRootPolicy.BOOTANIM_RUNNING;
        in.cycleRecord = null;      // nothing has bound this arming yet
        return in;
    }

    /** A cycle record bound to this boot, for this arming, unclaimed. */
    private static String boundCycle() {
        return EarlyRootPolicy.formatCycle(EarlyRootPolicy.CYCLE_BOUND, GEN, BOOT,
                EarlyRootPolicy.TRIGGER_NONE, 15_100L, -1L);
    }

    /** A cycle record claimed by one trigger, in this boot, for this arming. */
    private static String claimedCycle(String trigger, String bootId) {
        return EarlyRootPolicy.formatCycle(EarlyRootPolicy.CYCLE_CLAIMED, GEN,
                bootId, trigger, 15_100L, 15_400L);
    }

    /** The service's side: a claimed run re-deriving the whole gate. */
    private static EarlyRootPolicy.Inputs claimedRun() {
        EarlyRootPolicy.Inputs in = ready();
        in.role = EarlyRootPolicy.ROLE_CLAIMED_RUN;
        in.cycleRecord = claimedCycle(EarlyRootPolicy.TRIGGER_JOB, BOOT);
        return in;
    }

    private static EarlyRootPolicy.Inputs bootCompleted() {
        EarlyRootPolicy.Inputs in = ready();
        in.bootCompletedState = EarlyRootPolicy.BOOT_COMPLETED;
        return in;
    }

    /**
     * The element under test is not an objection.
     *
     * It used to assert `d.allow`, and that stopped being the right assertion
     * when the DZIF panic suspended the early window: this suite's default ZZIC
     * fixture is not on the exact-pair allowlist and ends on
     * ARTEFACT_NOT_AUTHORIZED. Weakening these to "refuses with something" would
     * have thrown away what they test, and asserting `allow` would have required
     * un-suspending the window from a test.
     *
     * So the assertion is the element's actual meaning: EITHER the run is
     * permitted, OR the only thing standing in its way is the artefact
     * suspension. Any other code means this element refused, which is the
     * regression these cases exist to catch - and the assertion keeps holding
     * unchanged when another explicitly authorized pair is added.
     */
    private static void allowed(EarlyRootPolicy.Inputs in, String what) {
        EarlyRootPolicy.Decision d = EarlyRootPolicy.evaluate(in);
        check(d.allow || EarlyRootPolicy.ARTEFACT_NOT_AUTHORIZED.equals(d.code),
                what + " (code=" + d.code + " reason=" + d.reason + ")");
    }

    /**
     * The immutable half allows, i.e. this arming is this boot's to consume.
     *
     * The assertion the cycle-record invariant actually rests on. A transient
     * refusal that reaches {@code evaluateArmBinding} means the dispatcher never
     * binds the arming in the boot that refused, the arm record stays live, and
     * the next boot's broadcast runs unarmed - a one-shot control that is
     * really a standing switch.
     */
    private static void binds(EarlyRootPolicy.Inputs in, String what) {
        EarlyRootPolicy.Decision d = EarlyRootPolicy.evaluateArmBinding(in);
        check(d.allow, what + " (code=" + d.code + " reason=" + d.reason + ")");
    }

    private static void refusedBinding(EarlyRootPolicy.Inputs in, String code,
                                       String what) {
        EarlyRootPolicy.Decision d = EarlyRootPolicy.evaluateArmBinding(in);
        check(!d.allow && code.equals(d.code),
                what + " (code=" + d.code + " reason=" + d.reason + ")");
    }

    private static void refused(EarlyRootPolicy.Inputs in, String code, String what) {
        EarlyRootPolicy.Decision d = EarlyRootPolicy.evaluate(in);
        check(!d.allow && code.equals(d.code),
                what + " (code=" + d.code + " reason=" + d.reason + ")");
    }

    public static void main(String[] args) {
        System.out.println("[T] EarlyRootPolicy");

        // --- the arm record --------------------------------------------------
        String record = arm();
        EarlyRootPolicy.Arm parsed = EarlyRootPolicy.parseArm(record);
        check(parsed != null && parsed.jobId == EarlyRootPolicy.EXPECTED_JOB_ID
                        && parsed.armedBootId.equals(ARMED_BOOT)
                        && parsed.versionCode == CODE,
                "a complete arm record parses with its build identity");
        check(EarlyRootPolicy.parseArm(record + "unknown=1\n") == null,
                "an unknown arm key refuses");
        check(EarlyRootPolicy.parseArm(record + "job_id=7\n") == null,
                "a duplicate arm key refuses");
        check(EarlyRootPolicy.parseArm(
                        record.replace("ksud_sha256=" + KSUD + "\n", "")) == null,
                "a missing arm key refuses");
        check(EarlyRootPolicy.parseArm(
                        record.replace("schedule_result=1", "schedule_result=0")) == null,
                "a failed schedule result cannot become an arming");
        check(EarlyRootPolicy.parseArm(
                        record.replace("minimum_latency_ms=15000",
                                "minimum_latency_ms=0")) == null,
                "a zero latency is not an arming of a delayed job");
        check(EarlyRootPolicy.parseArm(
                        record.replace("armed_elapsed_ms=300000",
                                "armed_elapsed_ms=-1")) == null,
                "an arm record whose clock failed cannot place itself in its boot");
        check(EarlyRootPolicy.parseArm(
                        record.replace("job_id=" + EarlyRootPolicy.EXPECTED_JOB_ID,
                                "job_id=12345")) == null,
                "an arm record naming another job id refuses");
        check(EarlyRootPolicy.parseArm(
                        record.replace("namespace=" + NS, "namespace=someone-else"))
                        == null,
                "a third namespace both fields could agree on still refuses");
        check(EarlyRootPolicy.parseArm(
                        record.replace("state=" + EarlyRootPolicy.STATE_ARMED,
                                "state=SOMETHING")) == null,
                "an arm record in another state refuses");
        check(EarlyRootPolicy.parseArm(AutoRootPolicy.RECORD_UNREADABLE) == null,
                "an unreadable arm record never parses");
        check(EarlyRootPolicy.parseArm(null) == null && EarlyRootPolicy.parseArm("") == null,
                "an absent arm record never parses");

        // --- the journal -----------------------------------------------------
        String journal = EarlyRootPolicy.formatJournal(BOOT,
                AutoRootPolicy.PHASE_STARTED, 1, true);
        EarlyRootPolicy.Journal j = EarlyRootPolicy.parseJournal(journal);
        check(j != null && j.nativeStarted && j.attempts == 1
                        && AutoRootPolicy.PHASE_STARTED.equals(j.phase),
                "a complete journal parses");
        check(EarlyRootPolicy.parseJournal(journal + "extra=1\n") == null,
                "an unknown journal key refuses");
        check(EarlyRootPolicy.parseJournal(
                        journal.replace("phase=" + AutoRootPolicy.PHASE_STARTED,
                                "phase=HALFWAY")) == null,
                "a journal phase this build does not know refuses rather than"
                        + " falling through");
        check(EarlyRootPolicy.parseJournal(
                        journal.replace("native_started=1", "native_started=2")) == null,
                "a native_started that is neither 0 nor 1 refuses");
        check(EarlyRootPolicy.parseJournal(
                        journal.replace("attempts=1", "attempts=-1")) == null,
                "a negative attempt count refuses");
        check(EarlyRootPolicy.parseJournal(AutoRootPolicy.RECORD_UNREADABLE) == null,
                "an unreadable journal never parses");

        // --- the durable trace ----------------------------------------------
        String line = EarlyRootPolicy.formatTraceStep(
                EarlyRootPolicy.STEP_BEFORE_NATIVE, BOOT, 15_800L,
                "sys_boot_completed=UNKNOWN", "transaction 5 about to be issued");
        EarlyRootPolicy.TraceStep step = EarlyRootPolicy.parseTraceLine(line);
        check(step != null && EarlyRootPolicy.STEP_BEFORE_NATIVE.equals(step.step)
                        && step.elapsedMs == 15_800L && BOOT.equals(step.bootId),
                "a trace step round-trips through its own parser");
        check(EarlyRootPolicy.parseTraceLine(
                        EarlyRootPolicy.formatTraceStep("EARLY_ROOT_INVENTED", BOOT,
                                1L, "x", "y")) == null,
                "a step outside the closed vocabulary refuses, so a typo cannot"
                        + " become a line nobody can account for");
        check(EarlyRootPolicy.parseTraceLine(
                        EarlyRootPolicy.formatTraceStep(
                                EarlyRootPolicy.STEP_JOB_ENTERED, BOOT, -1L, "x", "y"))
                        == null,
                "a step whose clock could not be read orders nothing and refuses");
        check(EarlyRootPolicy.parseTraceLine("a\tb\tc") == null,
                "a truncated trace line refuses");
        // The staging step says STAGING, not STAGED: the coordinator reports
        // that phase before staging is attempted and before its digest check,
        // so the old name was false in exactly the failing runs.
        check(EarlyRootPolicy.STEP_KSUD_STAGING.endsWith("STAGING")
                        && EarlyRootPolicy.parseTraceLine(
                                EarlyRootPolicy.formatTraceStep(
                                        EarlyRootPolicy.STEP_KSUD_STAGING, BOOT, 5L,
                                        "x", "y")) != null,
                "the ksud step is a pre-record and is in the vocabulary");
        check(EarlyRootPolicy.parseTraceLine(
                        EarlyRootPolicy.formatTraceStep(
                                "EARLY_ROOT_KSUD_STAGED", BOOT, 5L, "x", "y")) == null,
                "the old STAGED spelling is gone from the vocabulary, so a stale"
                        + " writer cannot resurrect the false claim");
        check(!EarlyRootPolicy.STEP_STAGEHOP_SENDING.equals(
                        EarlyRootPolicy.STEP_STAGEHOP_SENT)
                        && EarlyRootPolicy.parseTraceLine(
                                EarlyRootPolicy.formatTraceStep(
                                        EarlyRootPolicy.STEP_STAGEHOP_SENDING, BOOT,
                                        6L, "x", "y")) != null,
                "the hop has a pre-record step distinct from its post-record one:"
                        + " WAIT_CONTROLLER is only reported after the hop returned");
        check(EarlyRootPolicy.parseTraceLine(
                        EarlyRootPolicy.STEP_JOB_ENTERED + "\t" + BOOT
                                + "\tnotanumber\tx\ty") == null,
                "a trace line with a non-numeric timestamp refuses");
        check(EarlyRootPolicy.parseTraceLine(
                        EarlyRootPolicy.STEP_JOB_ENTERED + "\t\t5\tx\ty") == null,
                "a trace line with no boot id refuses");
        // The writer sanitises, so a detail holding a tab cannot add a field and
        // make the next line's parse succeed against the wrong columns.
        EarlyRootPolicy.TraceStep sanitised = EarlyRootPolicy.parseTraceLine(
                EarlyRootPolicy.formatTraceStep(EarlyRootPolicy.STEP_FAILED, BOOT,
                        9L, "x", "a\tb\nc"));
        check(sanitised != null && sanitised.detail.equals("a b c"),
                "tabs and newlines in a detail are sanitised, not allowed to"
                        + " re-shape the record");

        String trace = line
                + EarlyRootPolicy.formatTraceStep(EarlyRootPolicy.STEP_FAILED, BOOT,
                        16_000L, "x", "y");
        check(EarlyRootPolicy.traceStepCount(trace) == 2,
                "the step count counts accountable lines");
        check(EarlyRootPolicy.traceStepCount(trace + "garbage\n") == 2,
                "an unaccountable line is not counted");
        check(EarlyRootPolicy.traceBelongsToBoot(trace, BOOT),
                "a trace opening on this boot belongs to it");
        check(!EarlyRootPolicy.traceBelongsToBoot(trace, ARMED_BOOT),
                "a trace opening on another boot does not belong to this one");
        check(!EarlyRootPolicy.traceBelongsToBoot(
                        EarlyRootPolicy.formatTraceStep(EarlyRootPolicy.STEP_JOB_ENTERED,
                                ARMED_BOOT, 1L, "x", "y") + line, BOOT),
                "ownership follows the FIRST accountable line, so a record cannot"
                        + " span two boots by appending to it");
        check(!EarlyRootPolicy.traceBelongsToBoot("garbage\n", BOOT),
                "a trace with no accountable line belongs to no boot");
        check(!EarlyRootPolicy.traceBelongsToBoot(
                        AutoRootPolicy.RECORD_UNREADABLE, BOOT),
                "an unreadable trace is never claimed by this boot");
        // Transaction 6's boundary is in the vocabulary, and it is NOT the local
        // gate's step. A trace that could only say CONTROLLER_RECEIVED would
        // read the same for "the remote domain refused, nothing written" and
        // "the process died before transaction 5" (3.7).
        check(EarlyRootPolicy.parseTraceLine(
                        EarlyRootPolicy.formatTraceStep(
                                EarlyRootPolicy.STEP_REMOTE_PREFLIGHT_PASS, BOOT,
                                20L, "x", "remote result=0")) != null,
                "the remote preflight boundary is an accountable step, so writing"
                        + " it does not refuse the step it announces");
        check(!EarlyRootPolicy.STEP_REMOTE_PREFLIGHT_PASS.equals(
                        EarlyRootPolicy.STEP_PREFLIGHT_PASS),
                "the remote preflight is a different fact from this process's own"
                        + " local gate, and carries a different step");
        check(EarlyRootPolicy.parseTraceLine(
                        EarlyRootPolicy.formatTraceStep("EARLY_ROOT_PREFLIGHT_OK",
                                BOOT, 20L, "x", "y")) == null,
                "a step name outside the closed vocabulary is unaccountable, so a"
                        + " typo refuses instead of logging a line nobody can place");

        StringBuilder full = new StringBuilder();
        for (int i = 0; i < EarlyRootPolicy.MAX_TRACE_STEPS; i++) {
            full.append(EarlyRootPolicy.formatTraceStep(
                    EarlyRootPolicy.STEP_JOB_ENTERED, BOOT, i, "x", "y"));
        }
        check(EarlyRootPolicy.traceHasRoom(trace)
                        && !EarlyRootPolicy.traceHasRoom(full.toString()),
                "the per-boot trace is bounded; something re-entering cannot grow"
                        + " it without limit");

        // --- the gate, element by element ------------------------------------
        allowed(ready(), "every element satisfied allows one early attempt");

        EarlyRootPolicy.Inputs in = ready();
        in.currentBootId = "";
        refused(in, EarlyRootPolicy.NO_BOOT_ID,
                "a boot that cannot be named refuses: same-boot evidence would be"
                        + " impossible");

        in = ready();
        in.armRecord = null;
        refused(in, EarlyRootPolicy.ARM_NO_RECORD,
                "an unarmed device refuses, and absence is not agreement");

        in = ready();
        in.armRecord = AutoRootPolicy.RECORD_UNREADABLE;
        refused(in, EarlyRootPolicy.ARM_UNREADABLE,
                "an arm record that exists and cannot be read refuses as its own"
                        + " fact, not as 'not armed'");

        in = ready();
        in.armRecord = arm() + "junk\n";
        refused(in, EarlyRootPolicy.ARM_MALFORMED, "a malformed arm record refuses");

        in = ready();
        in.currentBootId = ARMED_BOOT;
        refused(in, EarlyRootPolicy.ARM_SAME_BOOT,
                "a callback in the arming boot refuses: a framework restart keeps"
                        + " boot_id and is not a full reboot");

        in = ready();
        in.callbackJobId = 999;
        refused(in, EarlyRootPolicy.BINDING_MISMATCH,
                "a callback for another job id refuses; uid 1000 is shared");

        in = ready();
        in.callbackNamespace = EarlyRootPolicy.DEFAULT_UID_NAMESPACE;
        refused(in, EarlyRootPolicy.BINDING_MISMATCH,
                "a callback in another namespace refuses even when our record is"
                        + " self-consistent");

        in = ready();
        in.expectedNamespace = EarlyRootPolicy.DEFAULT_UID_NAMESPACE;
        refused(in, EarlyRootPolicy.BINDING_MISMATCH,
                "an arming made under a different platform namespace refuses after"
                        + " an OS upgrade changes what this runtime would arm");

        in = ready();
        in.versionCode = CODE + 1;
        refused(in, EarlyRootPolicy.BUILD_MISMATCH,
                "an app update between the arming and the boot refuses");

        in = ready();
        in.versionName = NAME + "-x";
        refused(in, EarlyRootPolicy.BUILD_MISMATCH, "a version-name change refuses");

        in = ready();
        in.ksudSha256 = KSUD.replace('d', 'e');
        refused(in, EarlyRootPolicy.BUILD_MISMATCH,
                "a repinned daemon refuses even when the app version did not move");

        in = ready();
        in.deviceFingerprint = FP + "/other";
        refused(in, EarlyRootPolicy.BUILD_MISMATCH, "a firmware update refuses");

        in = ready();
        in.qualificationRecord = null;
        refused(in, EarlyRootPolicy.NOT_QUALIFIED,
                "a build whose chain has never completed manually refuses; the early"
                        + " window is not where that is discovered");

        in = ready();
        in.qualificationRecord = AutoRootPolicy.formatQualification(CODE + 1, NAME,
                KSUD, FP, QUAL_BOOT, 1759000000000L, true, QUAL_BOOT);
        refused(in, EarlyRootPolicy.NOT_QUALIFIED,
                "a qualification recorded for another build does not qualify this one");

        in = ready();
        in.qualificationRecord = AutoRootPolicy.formatQualification(CODE, NAME, KSUD,
                FP, QUAL_BOOT, 1759000000000L, true, QUAL_BOOT);
        allowed(in, "Auto Root's opt_in flag is not consulted: arming is Early"
                + " Root's own opt-in, so opt_in=1 changes nothing");

        in = ready();
        in.callbackElapsedMs = -1;
        refused(in, EarlyRootPolicy.CLOCK_UNAVAILABLE,
                "a callback that cannot be placed in the early window refuses");

        in = ready();
        in.callbackElapsedMs = EarlyRootPolicy.EARLY_WINDOW_MS + 1;
        refused(in, EarlyRootPolicy.PAST_WINDOW,
                "a persisted job restored past the early window refuses instead of"
                        + " becoming a second Auto Root");

        in = ready();
        in.callbackElapsedMs = EarlyRootPolicy.EARLY_WINDOW_MS;
        allowed(in, "the window boundary itself is inside it");

        // --- the arming is one operation, and the token is what says so ------
        // schedule() and the durable arm record cannot be atomic. The reachable
        // state: the process dies after the new job is persisted and before the
        // new record replaces the old one, so the next boot finds a NEW job
        // beside an OLD authorisation. Every other field still agrees, because
        // none of them identify the arming - and the stale record names an
        // earlier boot, so ARM_SAME_BOOT does not fire either.
        in = ready();
        in.armRecord = arm(STALE_GEN);
        refused(in, EarlyRootPolicy.GENERATION_MISMATCH,
                "a job that outlived the authorisation it was scheduled with refuses:"
                        + " job id, namespace, version, ksud digest and fingerprint"
                        + " all still agree, so nothing else could have caught it");
        in = ready();
        in.callbackGeneration = "";
        refused(in, EarlyRootPolicy.GENERATION_MISSING,
                "a callback whose extras carry no generation refuses; it may be a job"
                        + " restored from a build that minted none");
        in = ready();
        in.callbackGeneration = null;
        refused(in, EarlyRootPolicy.GENERATION_MISSING,
                "and an unreadable extras bundle is the same refusal, not a skipped"
                        + " comparison");
        check(EarlyRootPolicy.parseArm(EarlyRootPolicy.formatArm(ARMED_BOOT,
                        EarlyRootPolicy.EXPECTED_JOB_ID, NS, 15_000L, 1, CODE, NAME,
                        KSUD, FP, 300_000L, 1759000000000L, "")) == null,
                "an arm record with a blank generation does not parse as an arming;"
                        + " a record that cannot name its operation is the ambiguity"
                        + " the token removes");
        check(EarlyRootPolicy.parseArm(
                        "state=" + EarlyRootPolicy.STATE_ARMED + "\n"
                        + "armed_boot_id=" + ARMED_BOOT + "\n"
                        + "job_id=" + EarlyRootPolicy.EXPECTED_JOB_ID + "\n"
                        + "namespace=" + NS + "\n"
                        + "minimum_latency_ms=15000\n"
                        + "schedule_result=1\n"
                        + "version_code=" + CODE + "\n"
                        + "version_name=" + NAME + "\n"
                        + "ksud_sha256=" + KSUD + "\n"
                        + "device_fingerprint=" + FP + "\n"
                        + "armed_elapsed_ms=300000\n"
                        + "armed_wallclock_ms=1759000000000\n") == null,
                "an arm record in the OLD format, with no generation key at all,"
                        + " refuses rather than being accepted on fields that do not"
                        + " identify the arming");
        in = ready();
        in.armRecord = arm(GEN);
        in.callbackGeneration = GEN;
        allowed(in, "the two halves of one arming agree and the run is permitted");

        // The window bounds the clock; it does not bound the boot. Without a
        // state of its own, a callback the scheduler restored at 43 s in a boot
        // that completed at 30 s passes every condition and is recorded as
        // evidence for an ordering it violated.
        in = ready();
        in.callbackElapsedMs = 43_000L;
        in.bootCompletedState = EarlyRootPolicy.BOOT_COMPLETED;
        refused(in, EarlyRootPolicy.BOOT_ALREADY_COMPLETED,
                "a callback inside the 120 s window but AFTER boot completion refuses:"
                        + " the late path is already proven and this one's whole"
                        + " purpose is the ordering");
        in = ready();
        in.callbackElapsedMs = 1_000L;
        in.bootCompletedState = EarlyRootPolicy.BOOT_COMPLETED;
        refused(in, EarlyRootPolicy.BOOT_ALREADY_COMPLETED,
                "and an early clock does not excuse it; the two facts are checked"
                        + " separately because they are separate facts");
        in = ready();
        in.bootCompletedState = EarlyBootProbePolicy.UNKNOWN;
        refused(in, EarlyRootPolicy.BOOT_STATE_UNKNOWN,
                "a boot state nobody could read refuses; an ordering claim with one"
                        + " end missing proves nothing");
        in = ready();
        in.bootCompletedState = null;
        refused(in, EarlyRootPolicy.BOOT_STATE_UNKNOWN,
                "an absent boot state refuses rather than reading as not-completed");
        in = ready();
        in.bootCompletedState = "0";
        refused(in, EarlyRootPolicy.BOOT_STATE_UNKNOWN,
                "a value outside the vocabulary refuses instead of being guessed at,"
                        + " even one that looks like the right answer");
        in = ready();
        in.bootCompletedState = EarlyRootPolicy.BOOT_NOT_COMPLETED;
        allowed(in, "an UNSET sys.boot_completed is the normal early state and must"
                + " read NOT_COMPLETED, never UNKNOWN: mapping unset to UNKNOWN would"
                + " refuse every genuine early run");
        check(!EarlyRootPolicy.BOOT_NOT_COMPLETED.equals(EarlyBootProbePolicy.UNKNOWN)
                        && !EarlyRootPolicy.BOOT_COMPLETED.equals(
                                EarlyBootProbePolicy.UNKNOWN),
                "the three boot states are three distinct values");
        check(EarlyRootPolicy.evaluateBeforeReadiness(
                        bootCompleted()).code.equals(
                                EarlyRootPolicy.BOOT_ALREADY_COMPLETED),
                "the cheap pre-readiness stage refuses a completed boot too, before"
                        + " paying for the AMS sweep");

        in = ready();
        in.journalRecord = AutoRootPolicy.RECORD_UNREADABLE;
        refused(in, EarlyRootPolicy.JOURNAL_UNREADABLE,
                "an unreadable journal is the worst case, not a blank slate: it may"
                        + " say STARTED");

        in = ready();
        in.journalRecord = "boot_id=" + BOOT + "\n";
        refused(in, EarlyRootPolicy.JOURNAL_MALFORMED,
                "a journal from a run that died mid-write refuses");

        for (String phase : new String[] {AutoRootPolicy.PHASE_PREFLIGHT,
                AutoRootPolicy.PHASE_STARTED, AutoRootPolicy.PHASE_COMPLETE,
                AutoRootPolicy.PHASE_FAILED_LOCKED}) {
            in = ready();
            in.journalRecord = EarlyRootPolicy.formatJournal(BOOT, phase, 1,
                    AutoRootPolicy.PHASE_STARTED.equals(phase));
            refused(in, EarlyRootPolicy.BOOT_SPENT,
                    "a second entry in a boot already at phase " + phase + " refuses");
        }

        in = ready();
        in.journalRecord = EarlyRootPolicy.formatJournal(ARMED_BOOT,
                AutoRootPolicy.PHASE_COMPLETE, 1, true);
        allowed(in, "a journal naming another boot says nothing about this one and"
                + " must not lock it");

        // --- the other trigger's journal, in this direction too --------------
        // Auto Root is triggered by LOCKED_BOOT_COMPLETED (17.6-19.7 s on this
        // device) and a persisted job can be restored any time inside the 120 s
        // window, so Auto Root can reach transaction 5 FIRST. If its native side
        // failed before stage1 created /dev/df, the marker probe answers a clean
        // ENOENT and the run guard has been released - so without this check
        // every remaining condition passes and a second native transaction runs
        // in a boot whose page cache may already have been written. None of this
        // is reachable on a device: it needs a failed Auto Root attempt that
        // wrote no marker plus a late job restore in the same boot.
        in = ready();
        in.autoRootJournalRecord = null;
        allowed(in, "no Auto Root journal grants nothing and removes nothing");

        in = ready();
        in.autoRootJournalRecord = AutoRootPolicy.RECORD_UNREADABLE;
        refused(in, EarlyRootPolicy.AUTO_JOURNAL_UNREADABLE,
                "an unreadable Auto Root journal refuses; it may say STARTED");

        in = ready();
        in.autoRootJournalRecord = "boot_id=" + BOOT + "\n";
        refused(in, EarlyRootPolicy.AUTO_JOURNAL_MALFORMED,
                "a malformed Auto Root journal refuses");

        in = ready();
        in.autoRootJournalRecord = AutoRootPolicy.formatJournal(BOOT,
                AutoRootPolicy.PHASE_FAILED_LOCKED, 1, true);
        refused(in, EarlyRootPolicy.AUTO_BOOT_SPENT,
                "the interleaving this exists for: Auto Root issued transaction 5,"
                        + " failed before any /dev/df marker, and the early callback"
                        + " must not run a second one");

        in = ready();
        in.autoRootJournalRecord = AutoRootPolicy.formatJournal(BOOT,
                AutoRootPolicy.PHASE_STARTED, 1, true);
        refused(in, EarlyRootPolicy.AUTO_BOOT_SPENT,
                "an Auto Root run that began native execution refuses the early"
                        + " dispatch");

        in = ready();
        in.autoRootJournalRecord = AutoRootPolicy.formatJournal(BOOT,
                AutoRootPolicy.PHASE_COMPLETE, 1, true);
        refused(in, EarlyRootPolicy.AUTO_BOOT_SPENT,
                "an Auto Root run that completed in this boot refuses the early"
                        + " dispatch");

        in = ready();
        in.autoRootJournalRecord = AutoRootPolicy.formatJournal(BOOT,
                AutoRootPolicy.PHASE_PREFLIGHT, 3, true);
        refused(in, EarlyRootPolicy.AUTO_BOOT_SPENT,
                "native_started=1 outranks a PREFLIGHT phase in this direction too");

        in = ready();
        in.autoRootJournalRecord = AutoRootPolicy.formatJournal(BOOT,
                AutoRootPolicy.PHASE_PREFLIGHT, 4, false);
        allowed(in, "Auto Root still polling readiness, nothing written: the early"
                + " window is not spent, and the run guard settles the race");

        in = ready();
        in.autoRootJournalRecord = AutoRootPolicy.formatJournal(BOOT,
                "HALFWAY", 1, false);
        refused(in, EarlyRootPolicy.AUTO_JOURNAL_MALFORMED,
                "an Auto Root phase this build does not know refuses rather than"
                        + " falling through to allow");

        in = ready();
        in.autoRootJournalRecord = AutoRootPolicy.formatJournal(ARMED_BOOT,
                AutoRootPolicy.PHASE_FAILED_LOCKED, 1, true);
        allowed(in, "an Auto Root journal naming another boot says nothing about"
                + " this one and must not lock it");

        // The guard has to hold in both directions or it is 3.2 at the scale of
        // the whole feature: one trigger reading the other and not the reverse.
        AutoRootPolicy.Inputs mirror = new AutoRootPolicy.Inputs();
        mirror.earlyRootJournalRecord = EarlyRootPolicy.formatJournal(BOOT,
                AutoRootPolicy.PHASE_FAILED_LOCKED, 1, true);
        in = ready();
        in.autoRootJournalRecord = AutoRootPolicy.formatJournal(BOOT,
                AutoRootPolicy.PHASE_FAILED_LOCKED, 1, true);
        check(!EarlyRootPolicy.evaluate(in).allow
                        && mirror.earlyRootJournalRecord != null,
                "each trigger refuses on the other's spent boot, not just one of"
                        + " them (AutoRootPolicyTest drives the opposite direction)");

        in = ready();
        in.markerState = AutoRootPolicy.MARKER_PRESENT;
        refused(in, EarlyRootPolicy.MARKER_PRESENT,
                "/dev/df present refuses a second run in this boot");

        in = ready();
        in.markerState = AutoRootPolicy.MARKER_UNKNOWN;
        refused(in, EarlyRootPolicy.MARKER_UNKNOWN,
                "a marker probe that did not answer refuses rather than assuming a"
                        + " clean boot (on this firmware it answers EACCES once rooted)");

        in = ready();
        in.liveSelinux = 0;
        refused(in, EarlyRootPolicy.SELINUX_NOT_ENFORCING,
                "a device already permissive refuses");

        in = ready();
        in.liveSelinux = -1;
        refused(in, EarlyRootPolicy.SELINUX_NOT_ENFORCING,
                "an unreadable SELinux state refuses; -1 is never agreement");

        in = ready();
        in.readinessState = EarlyBootProbePolicy.NETWORKSTACK_PARTIAL;
        refused(in, EarlyRootPolicy.READINESS_REFUSED,
                "PARTIAL readiness refuses: in this window an unresolvable component"
                        + " is indistinguishable from 'too early'");

        in = ready();
        in.readinessState = EarlyBootProbePolicy.NETWORKSTACK_NOT_READY;
        refused(in, EarlyRootPolicy.READINESS_REFUSED, "NOT_READY refuses");

        in = ready();
        in.readinessState = null;
        refused(in, EarlyRootPolicy.READINESS_REFUSED,
                "a readiness state nobody sampled refuses; the pre-readiness stage"
                        + " may skip work, never permit a run");

        // The two-stage split must not become a second gate. Everything the
        // durable stage refuses, the full gate refuses too.
        in = ready();
        in.armRecord = null;
        check(!EarlyRootPolicy.evaluateBeforeReadiness(in).allow
                        && !EarlyRootPolicy.evaluate(in).allow,
                "the cheap pre-readiness stage and the full gate agree on a"
                        + " refusal: evaluate() re-runs all of it");
        in = ready();
        in.markerState = AutoRootPolicy.MARKER_PRESENT;
        check(EarlyRootPolicy.evaluateBeforeReadiness(in).allow
                        && !EarlyRootPolicy.evaluate(in).allow,
                "and the pre-readiness stage alone is not permission: it does not"
                        + " see the observed state");

        // --- the terminal phase, and the R1 correction ------------------------
        check(AutoRootPolicy.PHASE_COMPLETE.equals(
                        EarlyRootPolicy.terminalPhase(true, true)),
                "a verified run records COMPLETE");
        check(AutoRootPolicy.PHASE_FAILED_LOCKED.equals(
                        EarlyRootPolicy.terminalPhase(false, true)),
                "a failure AFTER transaction 5 locks the boot");
        check(AutoRootPolicy.PHASE_PREFLIGHT.equals(
                        EarlyRootPolicy.terminalPhase(false, false)),
                "a failure BEFORE transaction 5 provably wrote nothing, so it does"
                        + " not lock the boot against Auto Root's own trigger");

        // --- early load is authorized only for one exact repaired DZIF pair --
        // The old DZIF pair panicked during KernelSU manager discovery.
        // The owner's new authorization names one exact firmware and daemon.
        in = ready();
        refused(in, EarlyRootPolicy.ARTEFACT_NOT_AUTHORIZED,
                "a cycle with nothing else wrong with it still refuses: no"
                        + " validated early load exists for this pair");
        check(!EarlyRootPolicy.earlyLoadAuthorized(FP, KSUD),
                "the ZZIC pair is not cleared for an early load");
        check(!EarlyRootPolicy.earlyLoadAuthorized(
                        "samsung/pa3qxxx/pa3q:17/CP2A.260605.016/"
                                + "S938BXXUCDZIF_OXMCDZIF:user/release-keys",
                        "f680f959472e994110eb1281d6aa47ed3cd934ae5775f5e9e378a2e94"
                                + "6ae69e3"),
                "the exact DZIF pair whose early load panicked the kernel is not"
                        + " cleared");
        final String DZIF_FP = "samsung/pa3qxxx/pa3q:17/CP2A.260605.016/"
                + "S938BXXUCDZIF_OXMCDZIF:user/release-keys";
        final String REPAIRED_KSUD =
                "3861dbd4e3b16f6edf5ac73601848522a055e62c3128be678e261d94547d32ee";
        check(EarlyRootPolicy.earlyLoadAuthorized(DZIF_FP, REPAIRED_KSUD),
                "the owner authorized this exact repaired DZIF pair for an early"
                        + " attempt, without claiming physical early acceptance");
        final String DEFEX_V2_KSUD =
                "89eb37bd8a3b9c5e9f7e7391ccacf634bf6391cf3c8f6a305a7e7eb54e8a4a9e";
        check(EarlyRootPolicy.earlyLoadAuthorized(DZIF_FP, DEFEX_V2_KSUD),
                "the owner authorized the DEFEX v2 DZIF pair for an early attempt"
                        + " on 2026-10-18");
        final String OWO_FP = "samsung/pa3qxxx/pa3q:17/CP2A.260605.016/"
                + "S938BXXUCDZIF_OWOCDZIF:user/release-keys";
        final String OWO_KSUD =
                "be45782669c199c63666e15bb7abaa68cbb5dc0a741d4486805ee96d92514591";
        check(EarlyRootPolicy.earlyLoadFirmwareListed(OWO_FP)
                        && EarlyRootPolicy.earlyLoadAuthorized(OWO_FP, OWO_KSUD),
                "the exact distributed OWO transient pair may be armed");
        check(!EarlyRootPolicy.earlyLoadAuthorized(OWO_FP, REPAIRED_KSUD)
                        && !EarlyRootPolicy.earlyLoadAuthorized(OWO_FP, DEFEX_V2_KSUD)
                        && !EarlyRootPolicy.earlyLoadAuthorized(DZIF_FP, OWO_KSUD)
                        && !EarlyRootPolicy.earlyLoadAuthorized(OWO_FP,
                                "f680f959472e994110eb1281d6aa47ed3cd934ae5775f5e9e378a2e946ae69e3"),
                "OWO does not inherit an OXM daemon or the panicked pair");
        // Owner decision 2026-12-23: the same OWO pair rebuilt to publish the
        // post-root timing fields (RMGLabs run 51395669856, source 3826ea63).
        final String OWO_TIMED_KSUD =
                "d717d19252ee548e454b4edf3cf353c943c4236ed490c4b1c4e04937545439db";
        // Owner decision 2026-12-25: the same pair rebuilt with the zygote-only
        // teardown, so SurfaceFlinger is not taken down (RMGLabs run
        // 51848124660). Authorized BESIDE the above, never instead of it.
        final String OWO_KEEPSF_KSUD =
                "19599ff7adb63f123017fce67e979e49c57a682d0c2242d96bb5359438558ebb";
        check(EarlyRootPolicy.earlyLoadAuthorized(OWO_FP, OWO_TIMED_KSUD),
                "the timed OWO transient pair may be armed");
        check(EarlyRootPolicy.earlyLoadAuthorized(OWO_FP, OWO_KEEPSF_KSUD),
                "the keepsf OWO pair may be armed");
        // Three entries now, and all three still answer. Each addition is one
        // owner decision about one exact pair; none of them withdrew another.
        check(EarlyRootPolicy.earlyLoadAuthorized(OWO_FP, OWO_KSUD)
                        && EarlyRootPolicy.earlyLoadAuthorized(OWO_FP, OWO_TIMED_KSUD)
                        && EarlyRootPolicy.earlyLoadAuthorized(OWO_FP, OWO_KEEPSF_KSUD),
                "authorizing the keepsf pair withdrew neither predecessor");
        check(!EarlyRootPolicy.earlyLoadAuthorized(DZIF_FP, OWO_KEEPSF_KSUD)
                        && !EarlyRootPolicy.earlyLoadAuthorized(OWO_FP,
                                OWO_KEEPSF_KSUD.substring(0, 63) + "0")
                        && !EarlyRootPolicy.earlyLoadAuthorized(OWO_FP,
                                OWO_KEEPSF_KSUD.toUpperCase(java.util.Locale.ROOT)),
                "the keepsf entry is exact, case-sensitive and firmware-bound");
        // BOTH, because the entry was added beside the previous pair rather than
        // replacing it: withdrawing an authorization the owner gave is a
        // decision the owner did not make, and the earlier entry is the one with
        // a physical early-load PASS behind it (boot 099b44dd).
        check(EarlyRootPolicy.earlyLoadAuthorized(OWO_FP, OWO_KSUD)
                        && EarlyRootPolicy.earlyLoadAuthorized(OWO_FP, OWO_TIMED_KSUD),
                "authorizing the timed pair did not withdraw the previous one");
        // And the list still answers about ONE pair at a time. Two entries for a
        // firmware are not a choice: the digest comes from
        // KsudStage.pinnedKsudSha256(), which is one value per build, so the
        // installed APK decides which entry can match and the list never selects.
        check(!EarlyRootPolicy.earlyLoadAuthorized(DZIF_FP, OWO_TIMED_KSUD)
                        && !EarlyRootPolicy.earlyLoadAuthorized(OWO_FP,
                                OWO_TIMED_KSUD.substring(0, 63) + "0")
                        && !EarlyRootPolicy.earlyLoadAuthorized(OWO_FP,
                                OWO_TIMED_KSUD.toUpperCase(java.util.Locale.ROOT)),
                "the timed digest is exact, case-sensitive and bound to OWO alone");
        in = ready();
        in.deviceFingerprint = OWO_FP;
        in.ksudSha256 = OWO_TIMED_KSUD;
        in.armRecord = EarlyRootPolicy.formatArm(ARMED_BOOT,
                EarlyRootPolicy.EXPECTED_JOB_ID, NS, 15_000L, 1, CODE, NAME,
                OWO_TIMED_KSUD, OWO_FP, 300_000L, 1759000000000L, GEN);
        in.qualificationRecord = AutoRootPolicy.formatQualification(CODE, NAME,
                OWO_TIMED_KSUD, OWO_FP, QUAL_BOOT, 1759000000000L, false, QUAL_BOOT);
        check(EarlyRootPolicy.evaluate(in).allow,
                "the timed OWO pair dispatches end to end");
        // A record armed under one digest must not dispatch under the other.
        in.ksudSha256 = OWO_KSUD;
        check(!EarlyRootPolicy.evaluate(in).allow,
                "an arm record from the timed pair refuses a dispatch carrying"
                        + " the previous daemon");
        in = ready();
        in.deviceFingerprint = OWO_FP;
        in.ksudSha256 = OWO_KSUD;
        in.armRecord = EarlyRootPolicy.formatArm(ARMED_BOOT,
                EarlyRootPolicy.EXPECTED_JOB_ID, NS, 15_000L, 1, CODE, NAME,
                OWO_KSUD, OWO_FP, 300_000L, 1759000000000L, GEN);
        in.qualificationRecord = AutoRootPolicy.formatQualification(CODE, NAME,
                OWO_KSUD, OWO_FP, QUAL_BOOT, 1759000000000L, false, QUAL_BOOT);
        check(EarlyRootPolicy.evaluate(in).allow,
                "OWO arm and dispatch use the same fingerprint and pinned daemon");
        in.cycleRecord = claimedCycle(EarlyRootPolicy.TRIGGER_JOB, BOOT);
        in.role = EarlyRootPolicy.ROLE_CLAIMED_RUN;
        check(EarlyRootPolicy.evaluate(in).allow,
                "the claimed OWO run passes the same exact-pair gate");
        in.ksudSha256 = DEFEX_V2_KSUD;
        check(!EarlyRootPolicy.evaluate(in).allow,
                "a changed daemon refuses after OWO arming");
        in.ksudSha256 = OWO_KSUD;
        in.journalRecord = EarlyRootPolicy.formatJournal(BOOT,
                AutoRootPolicy.PHASE_STARTED, 1, true);
        check(!EarlyRootPolicy.evaluate(in).allow,
                "a previously started native OWO run cannot repeat");
        check(!EarlyRootPolicy.earlyLoadAuthorized("other/firmware", DEFEX_V2_KSUD),
                "the DEFEX v2 authorization does not travel to another firmware");
        check(!EarlyRootPolicy.earlyLoadAuthorized(DZIF_FP,
                        "a885a4d7643d9c282c1f8f2d89837f00163bf13b9674a90992efc6608a7168f7"),
                "the unauthorized DEFEX v1 review pair stays refused");
        check(!EarlyRootPolicy.earlyLoadAuthorized(DZIF_FP, "b".repeat(64))
                        && !EarlyRootPolicy.earlyLoadAuthorized("other/firmware",
                                REPAIRED_KSUD),
                "neither a different daemon nor a different firmware inherits"
                        + " the owner authorization");
        in = ready();
        in.deviceFingerprint = DZIF_FP;
        in.ksudSha256 = REPAIRED_KSUD;
        in.armRecord = EarlyRootPolicy.formatArm(ARMED_BOOT,
                EarlyRootPolicy.EXPECTED_JOB_ID, NS, 15_000L, 1, CODE, NAME,
                REPAIRED_KSUD, DZIF_FP, 300_000L, 1759000000000L, GEN);
        in.qualificationRecord = AutoRootPolicy.formatQualification(CODE, NAME,
                REPAIRED_KSUD, DZIF_FP, QUAL_BOOT, 1759000000000L, false,
                QUAL_BOOT);
        check(EarlyRootPolicy.evaluate(in).allow,
                "an otherwise valid cycle with the authorized exact DZIF pair"
                        + " reaches the dispatch decision");
        check(!EarlyRootPolicy.earlyLoadAuthorized(null, KSUD)
                        && !EarlyRootPolicy.earlyLoadAuthorized(FP, null)
                        && !EarlyRootPolicy.earlyLoadAuthorized("", "")
                        && !EarlyRootPolicy.earlyLoadAuthorized(FP, ""),
                "a missing fingerprint or an unpinned daemon digest is not a"
                        + " cleared artefact; absence is never clearance");
        // --- which HALF is unlisted, for the refusal message (2026-10-18) ---
        // The owner hit ARTEFACT_NOT_AUTHORIZED at arming time and the message
        // named neither half, so it could not be acted on. "This firmware was
        // never authorized" and "this firmware is authorized but these daemon
        // bytes are not" have different next steps (3.7) - and the second was
        // the real case, the DEFEX v2 daemon being a new pair.
        check(EarlyRootPolicy.earlyLoadFirmwareListed(DZIF_FP),
                "the authorized firmware is recognised as listed, so a digest "
                        + "mismatch on it can be reported as a digest mismatch");
        check(!EarlyRootPolicy.earlyLoadFirmwareListed(FP),
                "a firmware absent from the allowlist reads as absent, which is "
                        + "a different refusal from a listed firmware carrying "
                        + "unlisted daemon bytes");
        check(EarlyRootPolicy.earlyLoadFirmwareListed(DZIF_FP)
                        && !EarlyRootPolicy.earlyLoadAuthorized(DZIF_FP, "c".repeat(64)),
                "the firmware half being listed authorises nothing on its own; "
                        + "only the pair does (3.5)");
        check(!EarlyRootPolicy.earlyLoadFirmwareListed(null)
                        && !EarlyRootPolicy.earlyLoadFirmwareListed("")
                        && !EarlyRootPolicy.earlyLoadFirmwareListed("   "),
                "a fingerprint that could not be read is not a listed firmware; "
                        + "absence is never clearance (2)");
        check(!EarlyRootPolicy.earlyLoadFirmwareListed(
                        DZIF_FP.substring(0, DZIF_FP.length() - 1)),
                "a TRUNCATED fingerprint must not match by prefix; the key's NUL "
                        + "separator is what keeps a partial read from reading as "
                        + "the authorized firmware");
        check(!EarlyRootPolicy.earlyLoadFirmwareListed(DZIF_FP + "-x"),
                "nor does a fingerprint the authorized one is a prefix of");

        // Half a key is not a key: the pair is what was validated, so a daemon
        // carried to another firmware, or another daemon on this firmware, is a
        // different experiment.
        check(!EarlyRootPolicy.earlyLoadAuthorized(FP, "0".repeat(64))
                        && !EarlyRootPolicy.earlyLoadAuthorized("other/firmware", KSUD),
                "clearance is keyed on BOTH halves, so neither can speak for the"
                        + " other");
        // The suspension is about bytes, not about a boot, so nothing the device
        // happens to look like can lift it.
        in = ready();
        in.markerState = AutoRootPolicy.MARKER_ABSENT;
        in.liveSelinux = 1;
        in.readinessState = EarlyBootProbePolicy.NETWORKSTACK_READY;
        in.journalRecord = null;
        in.autoRootJournalRecord = null;
        refused(in, EarlyRootPolicy.ARTEFACT_NOT_AUTHORIZED,
                "a clean device does not authorize an unrelated artefact");

        // ------------------------------------------------------------------
        // The unresolved-incident latch (P0-D).
        //
        // The shape the incident report requires: a journal left at STARTED
        // with native_started=1, naming a boot that is not this one, next to an
        // unexplained reboot. Before this latch existed it was discarded as
        // "last boot's record" on the very next boot.
        // ------------------------------------------------------------------
        final String ACKNOWLEDGED_BOOT =
                "5a7c2537-9693-44f9-8b2e-e26a1b3a10f2";
        final String DEAD_BOOT = "11111111-aaaa-bbbb-cccc-222222222222";
        final String OTHER_KSUD = "b".repeat(64);

        EarlyRootPolicy.Incident acknowledged = EarlyRootPolicy.detectIncident(
                EarlyRootPolicy.formatJournal(ACKNOWLEDGED_BOOT,
                        AutoRootPolicy.PHASE_STARTED, 1, true),
                null, BOOT, BOOT, 0L);
        check(acknowledged != null && acknowledged.ksudSha256.isEmpty()
                        && EarlyRootPolicy.incidentAcknowledged(acknowledged)
                        && !EarlyRootPolicy.incidentBlocks(acknowledged,
                                REPAIRED_KSUD),
                "the examined historical boot is acknowledged even though its"
                        + " incident could not identify its daemon");
        EarlyRootPolicy.Inputs authorizedWithHistory = ready();
        authorizedWithHistory.deviceFingerprint = DZIF_FP;
        authorizedWithHistory.ksudSha256 = REPAIRED_KSUD;
        authorizedWithHistory.armRecord = EarlyRootPolicy.formatArm(ARMED_BOOT,
                EarlyRootPolicy.EXPECTED_JOB_ID, NS, 15_000L, 1, CODE, NAME,
                REPAIRED_KSUD, DZIF_FP, 300_000L, 1759000000000L, GEN);
        authorizedWithHistory.qualificationRecord =
                AutoRootPolicy.formatQualification(CODE, NAME, REPAIRED_KSUD,
                        DZIF_FP, QUAL_BOOT, 1759000000000L, false, QUAL_BOOT);
        authorizedWithHistory.incidentRecord =
                EarlyRootPolicy.formatIncident(acknowledged);
        authorizedWithHistory.journalRecord =
                EarlyRootPolicy.formatJournal(ACKNOWLEDGED_BOOT,
                        AutoRootPolicy.PHASE_STARTED, 1, true);
        check(EarlyRootPolicy.evaluate(authorizedWithHistory).allow,
                "the acknowledged historical record stays present while the"
                        + " exact authorized pair passes the full gate");

        // Detection: exactly one shape is an incident.
        check(EarlyRootPolicy.detectIncident(
                        EarlyRootPolicy.formatJournal(DEAD_BOOT,
                                AutoRootPolicy.PHASE_STARTED, 1, true),
                        arm(), BOOT, BOOT, 0L) != null,
                "STARTED with native_started=1 in a previous boot is an incident");
        check(EarlyRootPolicy.detectIncident(
                        EarlyRootPolicy.formatJournal(BOOT,
                                AutoRootPolicy.PHASE_STARTED, 1, true),
                        arm(), BOOT, BOOT, 0L) == null,
                "a journal naming THIS boot is the one-attempt question, not an"
                        + " incident");
        check(EarlyRootPolicy.detectIncident(
                        EarlyRootPolicy.formatJournal(DEAD_BOOT,
                                AutoRootPolicy.PHASE_PREFLIGHT, 1, false),
                        arm(), BOOT, BOOT, 0L) == null,
                "native_started=0 means transaction 5 never issued, so provably"
                        + " nothing was written");
        check(EarlyRootPolicy.detectIncident(
                        EarlyRootPolicy.formatJournal(DEAD_BOOT,
                                AutoRootPolicy.PHASE_COMPLETE, 1, true),
                        arm(), BOOT, BOOT, 0L) == null,
                "a boot that completed reported its result");
        check(EarlyRootPolicy.detectIncident(
                        EarlyRootPolicy.formatJournal(DEAD_BOOT,
                                AutoRootPolicy.PHASE_FAILED_LOCKED, 1, true),
                        arm(), BOOT, BOOT, 0L) == null,
                "a locked failure accounted for itself; an incident is a run that"
                        + " did not");
        check(EarlyRootPolicy.detectIncident(null, arm(), BOOT, BOOT, 0L) == null
                        && EarlyRootPolicy.detectIncident("", arm(), BOOT, BOOT, 0L) == null,
                "no journal is no incident");
        check(EarlyRootPolicy.detectIncident("phase=nonsense\n", arm(), BOOT,
                        BOOT, 0L) == null,
                "an unparsable journal is NOT reported as 'no incident' here: the"
                        + " caller already refuses on it, and answering would turn"
                        + " the strictest refusal in the file into a pass");

        // Attribution comes from the arm record, which is the same cycle's.
        EarlyRootPolicy.Incident attributed = EarlyRootPolicy.detectIncident(
                EarlyRootPolicy.formatJournal(DEAD_BOOT,
                        AutoRootPolicy.PHASE_STARTED, 1, true),
                arm(), BOOT, BOOT, 1759000000000L);
        check(attributed != null && KSUD.equals(attributed.ksudSha256)
                        && CODE == attributed.versionCode
                        && DEAD_BOOT.equals(attributed.bootId),
                "the incident is attributed to the artefact the arm record names");
        EarlyRootPolicy.Incident unattributed = EarlyRootPolicy.detectIncident(
                EarlyRootPolicy.formatJournal(DEAD_BOOT,
                        AutoRootPolicy.PHASE_STARTED, 1, true),
                null, BOOT, BOOT, 0L);
        check(unattributed != null && unattributed.ksudSha256.isEmpty(),
                "a missing arm record yields an UNATTRIBUTED incident, not no"
                        + " incident");
        check(!EarlyRootPolicy.incidentAcknowledged(attributed)
                        && !EarlyRootPolicy.incidentAcknowledged(unattributed)
                        && !EarlyRootPolicy.incidentAcknowledged(null),
                "a new boot, even with no artefact identity, cannot inherit the"
                        + " historical acknowledgement");

        // Applicability. The middle case is what keeps the latch usable.
        check(EarlyRootPolicy.incidentBlocks(attributed, KSUD),
                "an incident on this exact daemon digest refuses");
        check(!EarlyRootPolicy.incidentBlocks(attributed, OTHER_KSUD),
                "a corrected module is a new ksud digest, so the incident does not"
                        + " refuse a different artefact");
        check(EarlyRootPolicy.incidentBlocks(unattributed, KSUD)
                        && EarlyRootPolicy.incidentBlocks(unattributed, OTHER_KSUD),
                "an incident that could not be attributed refuses EVERY artefact;"
                        + " absence is never agreement");
        check(!EarlyRootPolicy.incidentBlocks(null, KSUD),
                "no incident refuses nothing");
        check(EarlyRootPolicy.incidentBlocks(attributed, null)
                        && EarlyRootPolicy.incidentBlocks(attributed, ""),
                "a dispatch that cannot name its own daemon digest cannot clear an"
                        + " incident either");

        // The record round-trips losslessly, including the unattributed case -
        // if UNKNOWN came back as a digest, incidentBlocks would compare against
        // it as if it were one.
        EarlyRootPolicy.Incident reparsed = EarlyRootPolicy.parseIncident(
                EarlyRootPolicy.formatIncident(attributed));
        check(reparsed != null && DEAD_BOOT.equals(reparsed.bootId)
                        && KSUD.equals(reparsed.ksudSha256)
                        && CODE == reparsed.versionCode
                        && reparsed.nativeStarted,
                "an attributed incident record round-trips");
        EarlyRootPolicy.Incident reparsedBlank = EarlyRootPolicy.parseIncident(
                EarlyRootPolicy.formatIncident(unattributed));
        check(reparsedBlank != null && reparsedBlank.ksudSha256.isEmpty()
                        && reparsedBlank.versionName.isEmpty()
                        && reparsedBlank.deviceFingerprint.isEmpty(),
                "an unattributed incident round-trips as blank, not as the literal"
                        + " UNKNOWN");

        // Strict parse: one element spoiled at a time.
        check(EarlyRootPolicy.parseIncident(null) == null
                        && EarlyRootPolicy.parseIncident("") == null
                        && EarlyRootPolicy.parseIncident(
                                AutoRootPolicy.RECORD_UNREADABLE) == null,
                "an absent or unreadable incident record does not parse");
        String good = EarlyRootPolicy.formatIncident(attributed);
        check(EarlyRootPolicy.parseIncident(
                        good.replace("native_started=1", "native_started=0")) == null,
                "an incident record claiming transaction 5 was never issued is not"
                        + " an incident record");
        check(EarlyRootPolicy.parseIncident(
                        good.replace("phase=" + AutoRootPolicy.PHASE_STARTED,
                                "phase=" + AutoRootPolicy.PHASE_COMPLETE)) == null,
                "an incident record naming a phase that reported does not parse");
        check(EarlyRootPolicy.parseIncident(good + "extra_key=1\n") == null
                        && EarlyRootPolicy.parseIncident(
                                good + "phase=" + AutoRootPolicy.PHASE_STARTED
                                        + "\n") == null
                        && EarlyRootPolicy.parseIncident(
                                good.replace("observed_wallclock_ms=1759000000000",
                                        "observed_wallclock_ms=soon")) == null
                        && EarlyRootPolicy.parseIncident(
                                good.replace("incident_boot_id=" + DEAD_BOOT + "\n",
                                        "")) == null,
                "an unknown key, a duplicate key, an unparsable number and a"
                        + " missing key each refuse");

        // And the gate itself, at the entry point, for each reading.
        in = ready();
        in.incidentRecord = AutoRootPolicy.RECORD_UNREADABLE;
        refused(in, EarlyRootPolicy.INCIDENT_UNREADABLE,
                "an unreadable incident record refuses; it may name an open one");
        in = ready();
        in.incidentRecord = "incident_boot_id=x\n";
        refused(in, EarlyRootPolicy.INCIDENT_MALFORMED,
                "an incident record this build cannot account for refuses");
        in = ready();
        in.incidentRecord = EarlyRootPolicy.formatIncident(attributed);
        refused(in, EarlyRootPolicy.INCIDENT_UNRESOLVED,
                "an open incident on this artefact refuses the dispatch");
        in = ready();
        in.incidentRecord = EarlyRootPolicy.formatIncident(unattributed);
        refused(in, EarlyRootPolicy.INCIDENT_UNRESOLVED,
                "an unattributable open incident refuses the dispatch");
        // A corrected artefact: the arm record, the dispatch and the
        // qualification all name the new digest, which is what actually happens
        // after a rebuild. Changing only in.ksudSha256 would refuse at
        // BUILD_MISMATCH first and prove nothing about the incident latch.
        in = ready();
        in.incidentRecord = EarlyRootPolicy.formatIncident(attributed);
        in.ksudSha256 = OTHER_KSUD;
        in.armRecord = EarlyRootPolicy.formatArm(ARMED_BOOT,
                EarlyRootPolicy.EXPECTED_JOB_ID, NS, 15_000L, 1, CODE, NAME,
                OTHER_KSUD, FP, 300_000L, 1759000000000L, GEN);
        in.qualificationRecord = AutoRootPolicy.formatQualification(CODE, NAME,
                OTHER_KSUD, FP, QUAL_BOOT, 1759000000000L, false, QUAL_BOOT);
        // Not `allowed` in the strict sense: a new digest is also not in the
        // (empty) authorisation allowlist, so the one remaining objection is
        // that one - which is exactly what allowed() asserts.
        allowed(in, "an incident attributed to the previous artefact is not a"
                + " corrected one's objection");
        in = ready();
        in.incidentRecord = null;
        in.journalRecord = EarlyRootPolicy.formatJournal(DEAD_BOOT,
                AutoRootPolicy.PHASE_STARTED, 1, true);
        refused(in, EarlyRootPolicy.INCIDENT_IN_JOURNAL,
                "a stale STARTED journal with no incident record refuses, and with"
                        + " its own code: the run that should have recorded it is"
                        + " the run that died");
        in = ready();
        in.incidentRecord = null;
        in.journalRecord = EarlyRootPolicy.formatJournal(DEAD_BOOT,
                AutoRootPolicy.PHASE_COMPLETE, 1, true);
        allowed(in, "a previous boot that COMPLETED is still last boot's record and"
                + " must not lock this one");

        // The latch is durable where the journal is not: archivePreviousCycle()
        // moves the journal aside, so a cycle later only the incident record
        // remembers. Both readings exist for that reason and this asserts the
        // second one does not depend on the first.
        in = ready();
        in.incidentRecord = EarlyRootPolicy.formatIncident(attributed);
        in.journalRecord = null;
        refused(in, EarlyRootPolicy.INCIDENT_UNRESOLVED,
                "the incident record refuses on its own, after the journal that"
                        + " produced it has been archived");

        // ------------------------------------------------------------------
        // The incident LOG, and the second-incident regression Codex found on
        // PR #55.
        //
        // The defect: with one record, incident A on the panicking artefact
        // occupied the only slot, and the arming's "A does not block B, return"
        // branch never looked at the journal. So corrected artefact B could die
        // after transaction 5, have its STARTED journal archived, and run again
        // with nothing remembering it.
        // ------------------------------------------------------------------
        final String DEAD_BOOT_B = "11111111-2222-3333-4444-555555555555";

        EarlyRootPolicy.Incident incidentA = attributed;          // names KSUD
        EarlyRootPolicy.Incident incidentB = EarlyRootPolicy.detectIncident(
                EarlyRootPolicy.formatJournal(DEAD_BOOT_B,
                        AutoRootPolicy.PHASE_STARTED, 1, true),
                EarlyRootPolicy.formatArm(ARMED_BOOT,
                        EarlyRootPolicy.EXPECTED_JOB_ID, NS, 15_000L, 1, CODE,
                        NAME, OTHER_KSUD, FP, 300_000L, 1759000000000L, GEN),
                BOOT, BOOT, 1759000001000L);
        check(incidentB != null && OTHER_KSUD.equals(incidentB.ksudSha256),
                "a second incident is attributed to the corrected artefact");

        String logA = EarlyRootPolicy.appendIncident(null, incidentA);
        String logAB = EarlyRootPolicy.appendIncident(logA, incidentB);

        java.util.List<EarlyRootPolicy.Incident> parsedA =
                EarlyRootPolicy.parseIncidents(logA);
        java.util.List<EarlyRootPolicy.Incident> parsedAB =
                EarlyRootPolicy.parseIncidents(logAB);
        check(parsedA != null && parsedA.size() == 1
                        && parsedAB != null && parsedAB.size() == 2
                        && DEAD_BOOT.equals(parsedAB.get(0).bootId)
                        && DEAD_BOOT_B.equals(parsedAB.get(1).bootId)
                        && KSUD.equals(parsedAB.get(0).ksudSha256)
                        && OTHER_KSUD.equals(parsedAB.get(1).ksudSha256),
                "the log holds both incidents, oldest first, each keeping its own"
                        + " attribution");
        check(EarlyRootPolicy.parseIncidents(null) != null
                        && EarlyRootPolicy.parseIncidents(null).isEmpty()
                        && EarlyRootPolicy.parseIncidents("").isEmpty(),
                "an absent log is an empty log, not a malformed one");
        check(EarlyRootPolicy.parseIncidents(
                        AutoRootPolicy.RECORD_UNREADABLE) == null,
                "an unreadable log does not parse");
        // One bad entry refuses the whole log: the entry this build cannot read
        // may be the one that would have blocked.
        check(EarlyRootPolicy.parseIncidents(
                        logA + "\n\nincident_boot_id=x\n") == null,
                "one unaccountable entry refuses the whole log rather than being"
                        + " skipped");

        // This is the regression itself: B's incident must refuse B.
        check(EarlyRootPolicy.blockingIncident(parsedA, OTHER_KSUD) == null,
                "with only A recorded, the corrected artefact B is not refused -"
                        + " which is what made the hole reachable");
        EarlyRootPolicy.Incident blocksB =
                EarlyRootPolicy.blockingIncident(parsedAB, OTHER_KSUD);
        check(blocksB != null && DEAD_BOOT_B.equals(blocksB.bootId),
                "once B's own incident is in the log it refuses B, and names B's"
                        + " boot rather than A's");
        EarlyRootPolicy.Incident blocksOriginal =
                EarlyRootPolicy.blockingIncident(parsedAB, KSUD);
        check(blocksOriginal != null && DEAD_BOOT.equals(blocksOriginal.bootId),
                "A still refuses the original artefact with B's entry beside it");
        check(EarlyRootPolicy.blockingIncident(parsedAB, "c".repeat(64)) == null,
                "a third, untried artefact is refused by neither");
        check(EarlyRootPolicy.blockingIncident(null, KSUD) == null,
                "a log that did not parse yields no blocking incident; the caller"
                        + " refuses on the parse instead");

        // Duplicate suppression, or every arming after a detection walks the
        // log to its bound.
        check(EarlyRootPolicy.incidentRecorded(parsedAB, incidentA)
                        && EarlyRootPolicy.incidentRecorded(parsedAB, incidentB),
                "an incident already in the log is recognised, by the boot it"
                        + " happened in");
        check(!EarlyRootPolicy.incidentRecorded(parsedA, incidentB),
                "an incident not yet in the log is not recognised");
        check(EarlyRootPolicy.incidentRecorded(parsedAB, unattributed),
                "an unattributed incident from the same boot as a recorded one is"
                        + " the same incident: the boot is what identifies it");

        // The bound, and that a full log refuses the append rather than growing.
        String fullLog = null;
        for (int i = 0; i < EarlyRootPolicy.MAX_INCIDENTS; i++) {
            EarlyRootPolicy.Incident one = EarlyRootPolicy.detectIncident(
                    EarlyRootPolicy.formatJournal("boot-" + i,
                            AutoRootPolicy.PHASE_STARTED, 1, true),
                    arm(), BOOT, BOOT, 0L);
            fullLog = EarlyRootPolicy.appendIncident(fullLog, one);
        }
        check(EarlyRootPolicy.parseIncidents(fullLog) != null
                        && EarlyRootPolicy.parseIncidents(fullLog).size()
                                == EarlyRootPolicy.MAX_INCIDENTS,
                "the log parses at exactly MAX_INCIDENTS entries");
        check(EarlyRootPolicy.incidentLogHasRoom(logAB)
                        && !EarlyRootPolicy.incidentLogHasRoom(fullLog),
                "a full log has no room; the append is refused rather than the"
                        + " bound exceeded");
        check(!EarlyRootPolicy.incidentLogHasRoom(
                        AutoRootPolicy.RECORD_UNREADABLE),
                "an unreadable log has no room either: it is not replaced");
        check(EarlyRootPolicy.incidentLogHasRoom(null),
                "an absent log has room");
        check(EarlyRootPolicy.parseIncidents(
                        EarlyRootPolicy.appendIncident(fullLog, incidentB)) == null,
                "a log one past the bound does not parse, so nothing downstream"
                        + " reads it as a shorter one");

        // And at the gate, with the log form.
        in = ready();
        in.incidentRecord = logAB;
        in.ksudSha256 = OTHER_KSUD;
        in.armRecord = EarlyRootPolicy.formatArm(ARMED_BOOT,
                EarlyRootPolicy.EXPECTED_JOB_ID, NS, 15_000L, 1, CODE, NAME,
                OTHER_KSUD, FP, 300_000L, 1759000000000L, GEN);
        in.qualificationRecord = AutoRootPolicy.formatQualification(CODE, NAME,
                OTHER_KSUD, FP, QUAL_BOOT, 1759000000000L, false, QUAL_BOOT);
        refused(in, EarlyRootPolicy.INCIDENT_UNRESOLVED,
                "the gate refuses the corrected artefact once its OWN unexplained"
                        + " death is in the log");
        in.incidentRecord = logA;
        allowed(in, "with only the previous artefact's incident recorded, the"
                + " corrected one is not refused by the latch");
        in = ready();
        in.incidentRecord = logA + "\n\nincident_boot_id=x\n";
        refused(in, EarlyRootPolicy.INCIDENT_MALFORMED,
                "one unaccountable entry refuses at the gate too");

        // ------------------------------------------------------------------
        // A journal the arming cannot account for must refuse BEFORE the
        // archive, under both log conditions.
        //
        // detectIncident() answers null for an unreadable and for a malformed
        // journal, and null means "no pending incident" downstream. So without
        // a refusal of its own the arming walked past a journal that may say
        // STARTED with native_started=1, archivePreviousCycle() moved it to
        // .prev, and the gate's JOURNAL_UNREADABLE / JOURNAL_MALFORMED
        // verdicts became unreachable for anything older than the current
        // cycle. Reported on PR #55.
        //
        // The policy half is asserted here; that the ARMING refuses on it is a
        // Kotlin path, guarded statically in tools/profile_binding_audit.py.
        // ------------------------------------------------------------------
        final String MALFORMED_JOURNAL = "boot_id=" + DEAD_BOOT + "\nphase=who\n";
        check(EarlyRootPolicy.parseJournal(MALFORMED_JOURNAL) == null,
                "the fixture really is a journal this build cannot account for");
        check(EarlyRootPolicy.detectIncident(
                        AutoRootPolicy.RECORD_UNREADABLE, arm(), BOOT, BOOT, 0L) == null
                        && EarlyRootPolicy.detectIncident(
                                MALFORMED_JOURNAL, arm(), BOOT, BOOT, 0L) == null,
                "detectIncident answers null for an unreadable and a malformed"
                        + " journal alike - which is why the caller about to destroy"
                        + " the evidence has to refuse on them itself");

        // (a) empty incident log
        in = ready();
        in.incidentRecord = null;
        in.journalRecord = AutoRootPolicy.RECORD_UNREADABLE;
        refused(in, EarlyRootPolicy.JOURNAL_UNREADABLE,
                "an unreadable journal refuses with an empty incident log");
        in = ready();
        in.incidentRecord = null;
        in.journalRecord = MALFORMED_JOURNAL;
        refused(in, EarlyRootPolicy.JOURNAL_MALFORMED,
                "a malformed journal refuses with an empty incident log");

        // (b) a nonblocking prior incident A beside a new digest B - the branch
        // that used to return early and skip the journal entirely.
        EarlyRootPolicy.Inputs correctedB = ready();
        correctedB.ksudSha256 = OTHER_KSUD;
        correctedB.armRecord = EarlyRootPolicy.formatArm(ARMED_BOOT,
                EarlyRootPolicy.EXPECTED_JOB_ID, NS, 15_000L, 1, CODE, NAME,
                OTHER_KSUD, FP, 300_000L, 1759000000000L, GEN);
        correctedB.qualificationRecord = AutoRootPolicy.formatQualification(CODE,
                NAME, OTHER_KSUD, FP, QUAL_BOOT, 1759000000000L, false, QUAL_BOOT);
        correctedB.incidentRecord = logA;

        in = correctedB;
        in.journalRecord = AutoRootPolicy.RECORD_UNREADABLE;
        refused(in, EarlyRootPolicy.JOURNAL_UNREADABLE,
                "an unreadable journal refuses even when the recorded incident is"
                        + " attributed to another artefact");
        in.journalRecord = MALFORMED_JOURNAL;
        refused(in, EarlyRootPolicy.JOURNAL_MALFORMED,
                "a malformed journal refuses even when the recorded incident is"
                        + " attributed to another artefact");
        // And the control: the same inputs with a readable, accountable journal
        // from a boot that completed are not refused by any of this.
        in.journalRecord = EarlyRootPolicy.formatJournal(DEAD_BOOT,
                AutoRootPolicy.PHASE_COMPLETE, 1, true);
        allowed(in, "a readable journal from a boot that reported is not refused by"
                + " the unaccountable-journal checks");

        // --- the trigger and the role are named, never defaulted -----------
        // Two triggers reach this policy and they do not carry the same
        // evidence; the two roles read the cycle record in opposite directions.
        // A caller that does not say gets the refusing answer.
        EarlyRootPolicy.Inputs in2 = ready();
        in2.trigger = null;
        refused(in2, EarlyRootPolicy.TRIGGER_UNRECOGNISED,
                "a dispatch that names no trigger refuses");
        in2.trigger = "expedited-job";
        refused(in2, EarlyRootPolicy.TRIGGER_UNRECOGNISED,
                "a trigger this policy has no evidence model for refuses");
        in2 = ready();
        in2.role = null;
        refused(in2, EarlyRootPolicy.ROLE_UNRECOGNISED,
                "a caller that does not say which side of the dispatch it is"
                        + " refuses");
        in2.role = "whatever";
        refused(in2, EarlyRootPolicy.ROLE_UNRECOGNISED,
                "an unrecognised role refuses rather than taking the permissive"
                        + " reading");
        in2 = ready();
        in2.trigger = EarlyRootPolicy.TRIGGER_LOCKED_BOOT;
        allowed(in2, "the deterministic LOCKED_BOOT_COMPLETED trigger is weighed by"
                + " the same gate as the job callback");

        // --- the boot animation is its own element -------------------------
        // The fact the product requirement is stated in, and the one the 120 s
        // window was standing in for. On 2026-10-13 the callback arrived with
        // bootanim_exit=1 AND sys.boot_completed=1; these are separate facts and
        // either one alone must refuse.
        in2 = ready();
        in2.bootanimState = EarlyRootPolicy.BOOTANIM_EXITED;
        refused(in2, EarlyRootPolicy.BOOTANIM_ALREADY_EXITED,
                "a run after the boot animation left the screen refuses even while"
                        + " sys.boot_completed is still unset");
        in2.bootanimState = EarlyBootProbePolicy.UNKNOWN;
        refused(in2, EarlyRootPolicy.BOOTANIM_STATE_UNKNOWN,
                "an unreadable service.bootanim.exit refuses; a reading nobody took"
                        + " is not an animation still on screen");
        in2.bootanimState = null;
        refused(in2, EarlyRootPolicy.BOOTANIM_STATE_UNKNOWN,
                "an absent boot-animation reading refuses");
        in2.bootanimState = "0";
        refused(in2, EarlyRootPolicy.BOOTANIM_STATE_UNKNOWN,
                "the raw property value is not one of the three states and refuses;"
                        + " the mapping belongs in EarlyRootEnv");
        in2 = ready();
        in2.bootCompletedState = EarlyRootPolicy.BOOT_NOT_COMPLETED;
        in2.bootanimState = EarlyRootPolicy.BOOTANIM_RUNNING;
        allowed(in2, "inside the animation and before boot completion is the early"
                + " window");

        // --- the cycle record: one arming, one boot, one claimed run --------
        // What the scheduler used to provide by consuming the job, and what
        // nothing provides for a broadcast that arrives in every boot.
        String cycleBound = boundCycle();
        EarlyRootPolicy.Cycle cycle = EarlyRootPolicy.parseCycle(cycleBound);
        check(cycle != null && EarlyRootPolicy.CYCLE_BOUND.equals(cycle.state)
                        && cycle.generation.equals(GEN) && cycle.runBootId.equals(BOOT)
                        && !cycle.claimed() && cycle.claimElapsedMs == -1L,
                "a bound cycle record parses and reports itself unclaimed");
        EarlyRootPolicy.Cycle claimedParsed = EarlyRootPolicy.parseCycle(
                claimedCycle(EarlyRootPolicy.TRIGGER_LOCKED_BOOT, BOOT));
        check(claimedParsed != null && claimedParsed.claimed()
                        && EarlyRootPolicy.TRIGGER_LOCKED_BOOT.equals(
                                claimedParsed.trigger),
                "a claimed cycle record names the trigger that claimed it");
        check(EarlyRootPolicy.parseCycle(cycleBound + "unknown=1\n") == null,
                "an unknown cycle key refuses");
        check(EarlyRootPolicy.parseCycle(
                        cycleBound.replace("run_boot_id=" + BOOT + "\n", "")) == null,
                "a missing cycle key refuses");
        check(EarlyRootPolicy.parseCycle(cycleBound.replace(
                        "state=" + EarlyRootPolicy.CYCLE_BOUND, "state=WHATEVER"))
                        == null,
                "an unrecognised cycle state refuses");
        check(EarlyRootPolicy.parseCycle(cycleBound.replace(
                        "trigger=" + EarlyRootPolicy.TRIGGER_NONE,
                        "trigger=" + EarlyRootPolicy.TRIGGER_JOB)) == null,
                "a BOUND cycle that names a claiming trigger refuses: nothing has"
                        + " claimed it, so the field would be a claim nobody made");
        check(EarlyRootPolicy.parseCycle(claimedCycle(
                        EarlyRootPolicy.TRIGGER_NONE, BOOT)) == null,
                "a CLAIMED cycle that names no trigger refuses: the trigger is the"
                        + " only field that says which path reached the chain");
        check(EarlyRootPolicy.parseCycle(claimedCycle(
                        EarlyRootPolicy.TRIGGER_JOB, BOOT)
                        .replace("claim_elapsed_ms=15400", "claim_elapsed_ms=-1"))
                        == null,
                "a CLAIMED cycle with no claim timestamp refuses; it orders nothing");
        check(EarlyRootPolicy.parseCycle(
                        cycleBound.replace("claim_elapsed_ms=-1",
                                "claim_elapsed_ms=15400")) == null,
                "a BOUND cycle carrying a claim timestamp refuses");
        check(EarlyRootPolicy.parseCycle(AutoRootPolicy.RECORD_UNREADABLE) == null,
                "an unreadable cycle record does not parse as a cycle");

        in2 = ready();
        in2.cycleRecord = AutoRootPolicy.RECORD_UNREADABLE;
        refused(in2, EarlyRootPolicy.CYCLE_UNREADABLE,
                "an unreadable cycle record refuses: it may say this arming was"
                        + " already claimed");
        in2.cycleRecord = "state=nonsense\n";
        refused(in2, EarlyRootPolicy.CYCLE_MALFORMED,
                "a cycle record this build cannot account for refuses");
        in2.cycleRecord = EarlyRootPolicy.formatCycle(EarlyRootPolicy.CYCLE_BOUND,
                STALE_GEN, BOOT, EarlyRootPolicy.TRIGGER_NONE, 15_100L, -1L);
        refused(in2, EarlyRootPolicy.CYCLE_FOREIGN,
                "a cycle belonging to another arming refuses rather than being"
                        + " treated as absent; the arming archives it or refuses");
        in2.cycleRecord = claimedCycle(EarlyRootPolicy.TRIGGER_JOB, BOOT);
        refused(in2, EarlyRootPolicy.ARM_ALREADY_CLAIMED,
                "a trigger finding this arming already claimed in this boot refuses:"
                        + " one arming, one run, whichever trigger got there first");
        in2.cycleRecord = claimedCycle(EarlyRootPolicy.TRIGGER_LOCKED_BOOT, DEAD_BOOT);
        refused(in2, EarlyRootPolicy.ARM_ALREADY_CLAIMED,
                "an arming claimed in an EARLIER boot stays claimed; the arm record"
                        + " outliving its cycle is exactly what this record fixes");
        in2.cycleRecord = EarlyRootPolicy.formatCycle(EarlyRootPolicy.CYCLE_BOUND,
                GEN, DEAD_BOOT, EarlyRootPolicy.TRIGGER_NONE, 15_100L, -1L);
        refused(in2, EarlyRootPolicy.ARM_EXPIRED,
                "an arming bound to a boot that has passed refuses: a broadcast"
                        + " arrives in every boot, and one arming is for one boot");
        in2.cycleRecord = cycleBound;
        allowed(in2, "an arming bound to THIS boot and not yet claimed is still"
                + " live for the second trigger of the same boot");

        // --- the claimed run's side of the same record ----------------------
        // The service's authorisation is a claim of its own, not merely a gate
        // that passes. Anything sharing our uid can call startService.
        EarlyRootPolicy.Inputs run = claimedRun();
        allowed(run, "a service whose claim names this arming and this boot is"
                + " authorised");
        run = claimedRun();
        run.cycleRecord = null;
        refused(run, EarlyRootPolicy.CLAIM_MISSING,
                "a service started with no claim on disk refuses: a run nothing"
                        + " claimed is a run no trigger authorised");
        run = claimedRun();
        run.cycleRecord = boundCycle();
        refused(run, EarlyRootPolicy.CLAIM_MISSING,
                "a BOUND cycle is not a claim; the service still refuses");
        run = claimedRun();
        run.cycleRecord = claimedCycle(EarlyRootPolicy.TRIGGER_JOB, DEAD_BOOT);
        refused(run, EarlyRootPolicy.CLAIM_NOT_THIS_BOOT,
                "a claim from an earlier boot cannot authorise a service restarted"
                        + " into this one");
        run = claimedRun();
        run.callbackGeneration = STALE_GEN;
        /*
         * Transitively, and earlier: the relayed token is compared to the arm
         * record (GENERATION_MISMATCH) and the cycle is compared to the arm
         * record (CYCLE_FOREIGN), so a relayed token that is not the claimed
         * arming's cannot reach the claim check. This case exists to prove the
         * composition holds, so that nobody adds a third comparison that no
         * input can reach.
         */
        refused(run, EarlyRootPolicy.GENERATION_MISMATCH,
                "a relayed generation that is not the claimed arming's refuses"
                        + " before the claim is read at all");
        run = claimedRun();
        run.cycleRecord = EarlyRootPolicy.formatCycle(EarlyRootPolicy.CYCLE_CLAIMED,
                STALE_GEN, BOOT, EarlyRootPolicy.TRIGGER_JOB, 15_100L, 15_400L);
        refused(run, EarlyRootPolicy.CYCLE_FOREIGN,
                "a claim naming another arming refuses for the claimed run too");

        // --- the arming is consumed BEFORE any transient refusal -----------
        // Codex caught this on PR #61 and the finding was correct: the
        // dispatcher bound the cycle only after the clock, the window, the boot
        // state and the animation had all passed, so a boot that arrived a
        // second too late left the arm record live and the NEXT boot's
        // LOCKED_BOOT_COMPLETED ran unarmed. These cases are the contract that
        // keeps the two halves apart, and they are the reason the split is a
        // function rather than a comment.
        EarlyRootPolicy.Inputs t = ready();
        t.callbackElapsedMs = 521_707L;
        refused(t, EarlyRootPolicy.PAST_WINDOW, "the run-2 callback still refuses");
        binds(t, "...and the arming is still bound to that boot, so a later boot"
                + " cannot inherit it");
        t = ready();
        t.bootCompletedState = EarlyRootPolicy.BOOT_COMPLETED;
        refused(t, EarlyRootPolicy.BOOT_ALREADY_COMPLETED,
                "a boot that already completed refuses");
        binds(t, "...and still consumes the arming");
        t = ready();
        t.bootanimState = EarlyRootPolicy.BOOTANIM_EXITED;
        refused(t, EarlyRootPolicy.BOOTANIM_ALREADY_EXITED,
                "a boot whose animation already exited refuses");
        binds(t, "...and still consumes the arming: arriving a second too late"
                + " must not leave the arming live for the next boot");
        t = ready();
        t.bootanimState = EarlyBootProbePolicy.UNKNOWN;
        binds(t, "an unreadable animation state refuses the run and still consumes"
                + " the arming");
        t = ready();
        t.callbackElapsedMs = -1L;
        refused(t, EarlyRootPolicy.CLOCK_UNAVAILABLE, "an unreadable clock refuses");
        binds(t, "...and still consumes the arming");
        t = ready();
        t.autoRootJournalRecord = EarlyRootPolicy.formatJournal(BOOT,
                AutoRootPolicy.PHASE_FAILED_LOCKED, 1, true);
        refused(t, EarlyRootPolicy.AUTO_BOOT_SPENT,
                "Auto Root having reached transaction 5 in this boot refuses");
        binds(t, "...and still consumes the arming");
        t = ready();
        t.journalRecord = EarlyRootPolicy.formatJournal(BOOT,
                AutoRootPolicy.PHASE_PREFLIGHT, 1, false);
        refused(t, EarlyRootPolicy.BOOT_SPENT,
                "a second entry in this boot refuses");
        binds(t, "...and still consumes the arming");

        // And the other direction: everything that refuses the same way in
        // EVERY boot belongs in the immutable half, where it must NOT consume
        // the owner's arming - a later boot reaches the same answer anyway.
        t = ready();
        t.armRecord = null;
        refusedBinding(t, EarlyRootPolicy.ARM_NO_RECORD,
                "an unarmed device never binds anything");
        t = ready();
        t.versionCode = CODE + 1;
        refusedBinding(t, EarlyRootPolicy.BUILD_MISMATCH,
                "an app update between the arming and the boot does not consume"
                        + " the arming");
        t = ready();
        t.qualificationRecord = null;
        refusedBinding(t, EarlyRootPolicy.NOT_QUALIFIED,
                "an unqualified build does not consume the arming");
        t = ready();
        t.cycleRecord = claimedCycle(EarlyRootPolicy.TRIGGER_JOB, BOOT);
        refusedBinding(t, EarlyRootPolicy.ARM_ALREADY_CLAIMED,
                "an arming already claimed refuses in the immutable half, so the"
                        + " second trigger of a boot never rewrites the claim");
        t = ready();
        t.cycleRecord = EarlyRootPolicy.formatCycle(EarlyRootPolicy.CYCLE_BOUND,
                GEN, DEAD_BOOT, EarlyRootPolicy.TRIGGER_NONE, 15_100L, -1L);
        refusedBinding(t, EarlyRootPolicy.ARM_EXPIRED,
                "an arming bound to a boot that has passed refuses in the"
                        + " immutable half");
        t = ready();
        t.incidentRecord = AutoRootPolicy.RECORD_UNREADABLE;
        refusedBinding(t, EarlyRootPolicy.INCIDENT_UNREADABLE,
                "an unreadable incident log refuses in the immutable half: it"
                        + " refuses every boot alike, so it must not spend an arming");
        t = ready();
        t.trigger = null;
        refusedBinding(t, EarlyRootPolicy.TRIGGER_UNRECOGNISED,
                "a dispatch that names no trigger binds nothing");
        t = ready();
        binds(t, "a clean early window binds, which is what the dispatcher does"
                + " before it weighs anything transient");

        // --- BOOT_COMPLETED is not once per kernel boot ---------------------
        // A framework restart re-delivers it under the same boot_id. On the
        // first PASS boot that happened 66 minutes in, and the second append
        // left the trace ending 66 minutes past the real comparison point.
        String oneStep = EarlyRootPolicy.formatTraceStep(
                EarlyRootPolicy.STEP_BOOT_COMPLETED_OBSERVED, BOOT, 42_457L,
                "sys_boot_completed=1 bootanim_exit=1 user_unlocked=UNKNOWN",
                "action=BOOT_COMPLETED");
        String beforeIt = EarlyRootPolicy.formatTraceStep(
                EarlyRootPolicy.STEP_POST_ROOT_COMPLETE, BOOT, 27_747L,
                "sys_boot_completed=1 bootanim_exit=1 user_unlocked=1",
                "ksu=32601");
        check(EarlyRootPolicy.traceHasStep(beforeIt + oneStep,
                        EarlyRootPolicy.STEP_BOOT_COMPLETED_OBSERVED),
                "a trace carrying BOOT_COMPLETED_OBSERVED reports it present, so the"
                        + " writer stands down and the first line keeps the margin");
        check(!EarlyRootPolicy.traceHasStep(beforeIt,
                        EarlyRootPolicy.STEP_BOOT_COMPLETED_OBSERVED),
                "a trace without it reports it absent, so the real comparison point"
                        + " is still recorded");
        check(EarlyRootPolicy.traceHasStep(beforeIt + oneStep,
                        EarlyRootPolicy.STEP_POST_ROOT_COMPLETE),
                "the check is per step, not a has-any-step test");
        check(!EarlyRootPolicy.traceHasStep(
                        "EARLY_ROOT_BOOT_COMPLETED_OBSERVED\tnot a trace line\n",
                        EarlyRootPolicy.STEP_BOOT_COMPLETED_OBSERVED),
                "a malformed line cannot satisfy the presence test: a line the"
                        + " reader drops is not a step");
        check(!EarlyRootPolicy.traceHasStep(AutoRootPolicy.RECORD_UNREADABLE,
                        EarlyRootPolicy.STEP_BOOT_COMPLETED_OBSERVED),
                "an unreadable trace reports absent, so the caller records rather"
                        + " than silently skipping on missing evidence");
        check(!EarlyRootPolicy.traceHasStep(null,
                        EarlyRootPolicy.STEP_BOOT_COMPLETED_OBSERVED)
                        && !EarlyRootPolicy.traceHasStep(oneStep, null),
                "null inputs report absent rather than throwing");

        // --- the passive locked-boot observation ----------------------------
        String lockedObserved = EarlyRootPolicy.formatTraceStep(
                EarlyRootPolicy.STEP_LOCKED_BOOT_OBSERVED, BOOT, 21_259L,
                "sys_boot_completed=1 bootanim_exit=1 user_unlocked=0",
                "action=LOCKED_BOOT_COMPLETED");
        check(EarlyRootPolicy.parseTraceLine(lockedObserved) != null,
                "EARLY_ROOT_LOCKED_BOOT_OBSERVED is in the closed step vocabulary,"
                        + " so the observer's append is not refused at the writer");
        check(EarlyRootPolicy.traceHasStep(lockedObserved,
                        EarlyRootPolicy.STEP_LOCKED_BOOT_OBSERVED)
                        && !EarlyRootPolicy.traceHasStep(lockedObserved,
                                EarlyRootPolicy.STEP_BOOT_COMPLETED_OBSERVED),
                "the observer's dedup check distinguishes its own step from the"
                        + " BOOT_COMPLETED one: a framework restart re-delivers both"
                        + " and each is measured from its first arrival");

        check(EarlyRootPolicy.MAX_ATTEMPTS_PER_BOOT == 1,
                "the early path is one attempt per boot: there is no retry loop to"
                        + " bound, and a self-rescheduling root attempt must not exist");
        check(EarlyRootPolicy.EXPECTED_JOB_ID != EarlyBootProbePolicy.EXPECTED_JOB_ID
                        && !EarlyRootPolicy.EXPECTED_NAMESPACE.equals(
                                EarlyBootProbePolicy.EXPECTED_NAMESPACE),
                "the dispatching job is a different job from the observation-only"
                        + " probe, so arming a probe can never reach transaction 5");

        System.out.println("");
        // --- what the arming dialog is told ----------------------------------
        // The owner's report: `[*] EARLY_ROOT_ARMED` and
        // `[x] EARLY_ROOT_NOT_ARMED` differ by a few characters in a log pane
        // that scrolls, so a failed arming reads as a successful one. The UI
        // reacts to THIS, not to the text, and anything unrecognised is not
        // success - painting "armed" on a line nobody can account for is the
        // confusion being fixed.
        check(EarlyRootPolicy.ARM_OUTCOME_ARMED.equals(EarlyRootPolicy.armOutcome(
                        "[*] EARLY_ROOT_ARMED job_id=1145459282 namespace=dfr-early-root")),
                "the success line classifies as ARMED");
        check(EarlyRootPolicy.ARM_OUTCOME_NOT_ARMED.equals(EarlyRootPolicy.armOutcome(
                        "[x] EARLY_ROOT_NOT_ARMED: EARLY_ROOT_THERMAL_RESTRICTED")),
                "a refusal classifies as NOT_ARMED");
        // Every refusal arm() can return carries the same marker; spot-check the
        // shapes that differ most, including the multi-line thermal one.
        check(EarlyRootPolicy.ARM_OUTCOME_NOT_ARMED.equals(EarlyRootPolicy.armOutcome(
                        "[x] EARLY_ROOT_NOT_ARMED: EARLY_ROOT_THERMAL_NO_MARGIN\n"
                                + "thermal headroom is 0.91, at or past the 0.85"
                                + " arming limit\nstatus=1 headroom=0.91")),
                "a multi-line refusal still classifies as NOT_ARMED");
        check(EarlyRootPolicy.ARM_OUTCOME_NOT_ARMED.equals(EarlyRootPolicy.armOutcome(
                        "[x] EARLY_ROOT_NOT_ARMED: boot_id unavailable")),
                "the earliest refusal classifies as NOT_ARMED");
        // UNRECOGNISED is never success. A build that changes the line shape
        // must stop claiming it armed, not start lying about it.
        for (String bogus : new String[] {
                null, "", "   ", "EARLY_ROOT_ARMED", "armed", "[?] something",
                "[*] EARLY_ROOT_ARM", "nothing to do with arming" }) {
            check(EarlyRootPolicy.ARM_OUTCOME_UNRECOGNISED.equals(
                            EarlyRootPolicy.armOutcome(bogus)),
                    "an unaccountable arming line is UNRECOGNISED, never ARMED: "
                            + (bogus == null ? "null" : "'" + bogus + "'"));
        }
        // And the refusal marker wins wherever it appears, because a missed
        // refusal is the failure mode; a success marker must be at the start.
        check(EarlyRootPolicy.ARM_OUTCOME_NOT_ARMED.equals(EarlyRootPolicy.armOutcome(
                        "something happened then [x] EARLY_ROOT_NOT_ARMED: why")),
                "a refusal is recognised wherever it appears in the line");
        check(EarlyRootPolicy.ARM_OUTCOME_UNRECOGNISED.equals(EarlyRootPolicy.armOutcome(
                        "prefixed [*] EARLY_ROOT_ARMED job_id=1")),
                "a success marker that is not at the start is not accepted");

        // --- the arming-time thermal gate -----------------------------------
        // The owner's point: the restriction is what holds the job, a reboot
        // raises the temperature, so refusing the ARMING costs a sentence where
        // discovering it at the callback costs a whole boot.
        check(!EarlyRootPolicy.evaluateArmingThermal(2, Float.NaN).allow,
                "MODERATE (2) refuses: the scheduler restricts a PRIORITY_DEFAULT "
                        + "job outright from there up");
        check(EarlyRootPolicy.THERMAL_RESTRICTED.equals(
                        EarlyRootPolicy.evaluateArmingThermal(3, Float.NaN).code),
                "above MODERATE refuses with the same code");
        // LIGHT (1) now REFUSES. Measured on 2026-12-22: two armings at status 1
        // / headroom 0.8367 produced a job the scheduler held with
        // `Restricted due to: thermal`, while one at status 0 / 0.563 ran the
        // chain. The band between LIGHT and MODERATE is one reboot wide.
        check(!EarlyRootPolicy.evaluateArmingThermal(1, 0.5f).allow,
                "LIGHT (1) refuses even with headroom margin: a reboot from LIGHT "
                        + "was measured to reach MODERATE, where the job is held");
        check(EarlyRootPolicy.THERMAL_RESTRICTED.equals(
                        EarlyRootPolicy.evaluateArmingThermal(1, 0.5f).code),
                "and refuses as RESTRICTED, the status branch, not NO_MARGIN");
        check(EarlyRootPolicy.evaluateArmingThermal(0, 0.1f).allow,
                "NONE (0) allows");
        check(EarlyRootPolicy.evaluateArmingThermal(0, 0.56f).allow,
                "NONE (0) at the headroom of the arming that WORKED still allows: "
                        + "the tightening must not refuse the measured good case");
        // The headroom branch is now this firmware's own LIGHT boundary. It is
        // still reachable on its own, because a status of 0 with a headroom at
        // or past the boundary is a device about to cross it.
        check(!EarlyRootPolicy.evaluateArmingThermal(0, 0.8333333f).allow,
                "at the headroom limit refuses: a reboot restarts every process "
                        + "and there is no margin left");
        check(EarlyRootPolicy.THERMAL_NO_MARGIN.equals(
                        EarlyRootPolicy.evaluateArmingThermal(0, 0.9f).code),
                "past the limit refuses for lack of margin, not as RESTRICTED");
        check(!EarlyRootPolicy.evaluateArmingThermal(0, 0.8367f).allow,
                "the exact headroom of the two armings that FAILED is refused, "
                        + "which is the whole point of moving the limit");
        check(EarlyRootPolicy.evaluateArmingThermal(0, 0.8332f).allow,
                "just under the limit still allows");
        // THE ASYMMETRY. This gate protects a reboot, not the device, so an
        // unobtainable reading must not withhold the capability - that would be
        // a diagnostic whose failure is worse than what it diagnoses (3.6.1).
        // Every gate that protects the device still runs at the callback.
        EarlyRootPolicy.Decision blind = EarlyRootPolicy.evaluateArmingThermal(
                EarlyRootPolicy.THERMAL_STATUS_UNAVAILABLE, Float.NaN);
        check(blind.allow, "an unreadable thermal state ALLOWS the arming");
        check(EarlyRootPolicy.THERMAL_UNREADABLE.equals(blind.code),
                "and says so, so nobody reads it back as a measured pass");
        // NaN must never behave like a low reading.
        check(EarlyRootPolicy.evaluateArmingThermal(0, Float.NaN).allow,
                "a readable status with NaN headroom is judged on the status alone");
        check(!EarlyRootPolicy.evaluateArmingThermal(2, Float.NaN).allow,
                "NaN headroom does not rescue a MODERATE status");
        check(!EarlyRootPolicy.evaluateArmingThermal(1, Float.NaN).allow,
                "nor a LIGHT one, now that LIGHT is the refusing level");
        check(EarlyRootPolicy.THERMAL_OK.equals(
                        EarlyRootPolicy.evaluateArmingThermal(0, Float.NaN).code),
                "a status-only pass is OK, not UNREADABLE: one reading is a "
                        + "measurement");
        // The record's own formatting: a failed reading is the token, never a
        // number a reader could mistake for cool.
        check(EarlyBootProbePolicy.UNKNOWN.equals(EarlyRootPolicy.formatThermalStatus(
                        EarlyRootPolicy.THERMAL_STATUS_UNAVAILABLE)),
                "an unavailable status formats as UNKNOWN, not -1");
        check(EarlyBootProbePolicy.UNKNOWN.equals(
                        EarlyRootPolicy.formatHeadroom(Float.NaN)),
                "NaN headroom formats as UNKNOWN, not 0");
        check("1".equals(EarlyRootPolicy.formatThermalStatus(1)),
                "a real status formats as its number");
        // And the arm record stays parsable both ways, so an app upgrade still
        // yields a precise BUILD_MISMATCH instead of a bare NOT_ARMED.
        String withThermal = EarlyRootPolicy.formatArm(ARMED_BOOT,
                EarlyRootPolicy.EXPECTED_JOB_ID, NS, 15_000L, 1, CODE, NAME, KSUD, FP, 300_000L, 1759000000000L,
                "deadbeef", 1, 0.42f);
        check(EarlyRootPolicy.parseArm(withThermal) != null,
                "an arm record carrying the thermal reading parses");
        check(withThermal.contains("armed_thermal_status=1")
                        && withThermal.contains("armed_thermal_headroom=0.42"),
                "the before-the-reboot reading is in the durable record");
        check(EarlyRootPolicy.parseArm(EarlyRootPolicy.formatArm(ARMED_BOOT,
                        EarlyRootPolicy.EXPECTED_JOB_ID,
                        NS, 15_000L, 1, CODE, NAME, KSUD, FP, 300_000L,
                        1759000000000L, "deadbeef")) != null,
                "a record from a build WITHOUT the thermal fields still parses");
        check(EarlyRootPolicy.parseArm(withThermal + "armed_thermal_status=2\n") == null,
                "a duplicated optional key still refuses");
        check(EarlyRootPolicy.parseArm(withThermal + "surprise=1\n") == null,
                "an unknown key still refuses");

        // --- the profile retention window -----------------------------------
        // THE rule that was wrong. A single leading cap spent itself inside the
        // three gate_target calls (51 REPORT sites each, all before runAll's
        // trigger loop), so every successful run came back truncated without a
        // single `* trying to trigger (N)..` line - the only part the
        // measurement exists for.
        java.util.List<String> few = java.util.Arrays.asList("1:a", "2:b", "3:c");
        check("1:a 2:b 3:c".equals(EarlyRootPolicy.profileWindow(few, 2, 2)),
                "a timeline that fits the window is kept whole, with no gap marker");
        java.util.List<String> many = new java.util.ArrayList<>();
        for (int i = 0; i < 100; i++) many.add(i + ":m" + i);
        String win = EarlyRootPolicy.profileWindow(many, 3, 4);
        check(win.startsWith("0:m0 1:m1 2:m2 "), "the head is kept, in order");
        check(win.endsWith(" 96:m96 97:m97 98:m98 99:m99"),
                "THE TAIL IS KEPT: the trigger loop reports last, so a leading "
                        + "cap is what loses it");
        check(win.contains("...dropped=93..."),
                "the gap is stated with its count, never implied");
        check(!win.contains("50:m50"), "the middle is actually dropped");
        // Boundary: exactly head+tail keeps everything and adds no marker.
        check(!EarlyRootPolicy.profileWindow(many.subList(0, 7), 3, 4)
                        .contains("dropped"),
                "exactly head+tail is not truncated");
        check(EarlyRootPolicy.profileWindow(many.subList(0, 8), 3, 4)
                        .contains("...dropped=1..."),
                "one past head+tail drops exactly one");
        // A diagnostic must never be able to fail a run, so degenerate bounds
        // return something rather than throwing.
        check(EarlyRootPolicy.profileWindow(many, 0, 2).startsWith("...dropped=98..."),
                "a zero head keeps nothing from that end rather than throwing");
        check(EarlyRootPolicy.profileWindow(many, -5, -5).startsWith("...dropped=100..."),
                "negative bounds are clamped, not thrown");
        check("".equals(EarlyRootPolicy.profileWindow(
                        java.util.Collections.emptyList(), 3, 4)),
                "an empty timeline is empty, not a gap marker");
        check("".equals(EarlyRootPolicy.profileWindow(null, 3, 4)),
                "a null timeline does not throw inside a diagnostic");

        // --- the native profile step ----------------------------------------
        // Evidence, not a boundary. It has to be in the CLOSED vocabulary or
        // parseTraceLine drops the line, and the measurement is lost for the
        // exact reason it was added: nothing anywhere recorded where the
        // 5767 ms of boot 2e7d56e5 went.
        String profileLine = EarlyRootPolicy.formatTraceStep(
                EarlyRootPolicy.STEP_NATIVE_PROFILE, "boot-x", 20574,
                "sys_boot_completed=0",
                "total_ms=5767 marks=12 0:patch_#3 501:*_trying_to_trigger_(0)..");
        check(EarlyRootPolicy.parseTraceLine(profileLine) != null,
                "EARLY_ROOT_NATIVE_PROFILE is in the closed step vocabulary");
        check(EarlyRootPolicy.traceHasStep(profileLine,
                        EarlyRootPolicy.STEP_NATIVE_PROFILE),
                "the profile step reads back as present");
        // Separate facts, separate values: "the transaction returned" and
        // "here is where its time went" must not be the same line (3.7).
        check(!EarlyRootPolicy.traceHasStep(profileLine,
                        EarlyRootPolicy.STEP_NATIVE_RETURNED),
                "the profile step is not the returned step");
        // A profile whose detail carries a tab would break the field count, so
        // the writer's sanitiser has to hold for this step like any other.
        check(EarlyRootPolicy.parseTraceLine(EarlyRootPolicy.formatTraceStep(
                        EarlyRootPolicy.STEP_NATIVE_PROFILE, "boot-x", 1,
                        "s=0", "total_ms=1\tmarks=0")) != null,
                "a tab inside the profile detail is sanitised, not left to "
                        + "break the line");

        // --- the readiness trigger (2026-10-14) -----------------------------
        //
        // The wait replaced a clock, so its negative cases are the whole
        // safety argument: it must be unable to grant anything, and unable to
        // run unbounded.
        check(EarlyRootPolicy.WAIT_PROCEED.equals(EarlyRootPolicy.readinessWait(
                        EarlyBootProbePolicy.NETWORKSTACK_READY, 1)),
                "readiness READY stops the wait at once, however early");
        check(EarlyRootPolicy.WAIT_PROCEED.equals(EarlyRootPolicy.readinessWait(
                        EarlyBootProbePolicy.NETWORKSTACK_READY,
                        EarlyRootPolicy.READINESS_WAIT_DEADLINE_MS + 5_000)),
                "readiness READY past the deadline still stops the wait; "
                        + "whether a late pass may RUN is evaluate's call");
        check(EarlyRootPolicy.WAIT_AGAIN.equals(EarlyRootPolicy.readinessWait(
                        EarlyBootProbePolicy.NETWORKSTACK_PARTIAL, 14_000)),
                "a PARTIAL sweep inside the window sweeps again");
        check(EarlyRootPolicy.WAIT_AGAIN.equals(EarlyRootPolicy.readinessWait(
                        EarlyBootProbePolicy.NETWORKSTACK_NOT_READY, 10_500)),
                "a NOT_READY sweep inside the window sweeps again");
        // The deadline is a bound, so it must hold at the boundary and not one
        // millisecond past it.
        check(EarlyRootPolicy.WAIT_AGAIN.equals(EarlyRootPolicy.readinessWait(
                        EarlyBootProbePolicy.NETWORKSTACK_PARTIAL,
                        EarlyRootPolicy.READINESS_WAIT_DEADLINE_MS - 1)),
                "one millisecond before the deadline still sweeps");
        check(EarlyRootPolicy.WAIT_EXPIRED.equals(EarlyRootPolicy.readinessWait(
                        EarlyBootProbePolicy.NETWORKSTACK_PARTIAL,
                        EarlyRootPolicy.READINESS_WAIT_DEADLINE_MS)),
                "the deadline itself expires the wait");
        // An unobtainable sweep is not something to poll about. Stopping hands
        // it to evaluate, which refuses it.
        check(EarlyRootPolicy.WAIT_EXPIRED.equals(
                        EarlyRootPolicy.readinessWait(null, 11_000)),
                "a null readiness state expires the wait rather than polling a "
                        + "reader that cannot answer");
        check(EarlyRootPolicy.WAIT_EXPIRED.equals(
                        EarlyRootPolicy.readinessWait("NETWORKSTACK_MAYBE", 11_000)),
                "an unrecognised readiness state expires the wait");
        check(EarlyRootPolicy.WAIT_EXPIRED.equals(
                        EarlyRootPolicy.readinessWait("", 11_000)),
                "an empty readiness state expires the wait");
        // An unreadable clock makes the deadline unevaluable, and a wait whose
        // deadline cannot be evaluated is unbounded - the operation
        // AGENTS.md 3.6.1 forbids dressing up as a probe.
        // An unreadable clock STOPS the wait - unbounded is the one thing it may
        // not be - but it is not an expiry. monotonicNow() returns -1 when the
        // read throws, so this is a reachable input, and 3.7's third row is
        // exactly "a primary lookup being unavailable vs the lookup as a whole
        // failing". Codex caught this on PR #74: reporting it as WAIT_EXPIRED
        // told the operator the deadline had passed with readiness absent, a
        // claim about the BOOT, when what failed was a clock read in this
        // process.
        check(EarlyRootPolicy.WAIT_CLOCK_UNAVAILABLE.equals(
                        EarlyRootPolicy.readinessWait(
                                EarlyBootProbePolicy.NETWORKSTACK_PARTIAL, 0)),
                "an unreadable clock stops the wait as CLOCK_UNAVAILABLE, not "
                        + "as an expiry");
        check(EarlyRootPolicy.WAIT_CLOCK_UNAVAILABLE.equals(
                        EarlyRootPolicy.readinessWait(
                                EarlyBootProbePolicy.NETWORKSTACK_PARTIAL, -1)),
                "a negative clock stops the wait as CLOCK_UNAVAILABLE");
        check(!EarlyRootPolicy.WAIT_AGAIN.equals(EarlyRootPolicy.readinessWait(
                        EarlyBootProbePolicy.NETWORKSTACK_PARTIAL, -1)),
                "an unreadable clock still STOPS the wait; the distinction is "
                        + "in the record, never in whether it is bounded");
        // The wait cannot be the thing that permits. Whatever it answers, a
        // sweep that is not exactly READY still refuses at the gate (3.2: one
        // place decides).
        check(EarlyRootPolicy.WAIT_AGAIN.equals(EarlyRootPolicy.readinessWait(
                        EarlyBootProbePolicy.NETWORKSTACK_PARTIAL, 12_000)),
                "the wait says 'again' for PARTIAL...");
        EarlyRootPolicy.Inputs waitIn = ready();
        waitIn.readinessState = EarlyBootProbePolicy.NETWORKSTACK_PARTIAL;
        refused(waitIn, EarlyRootPolicy.READINESS_REFUSED,
                "...and the gate still refuses that PARTIAL, so the wait "
                        + "promotes nothing");
        // The bound is below the measured animation, not derived from the
        // two-minute callback window - reusing that would turn the wait into a
        // two-minute poll of AMS during boot.
        check(EarlyRootPolicy.READINESS_WAIT_DEADLINE_MS
                        < EarlyRootPolicy.EARLY_WINDOW_MS,
                "the readiness deadline is far inside the early window");
        check(EarlyRootPolicy.READINESS_WAIT_DEADLINE_MS <= 17_745L,
                "the readiness deadline does not outlast the measured boot "
                        + "animation (wm_boot_animation_done=17745 in cea5208c)");
        check(EarlyRootPolicy.READINESS_WAIT_POLL_MS > 0L
                        && EarlyRootPolicy.READINESS_WAIT_POLL_MS
                                < EarlyRootPolicy.READINESS_WAIT_DEADLINE_MS,
                "the poll interval is positive and smaller than the deadline");
        // The measurement the next physical run reads.
        String waitDetail = EarlyRootPolicy.formatReadinessWait(
                EarlyBootProbePolicy.NETWORKSTACK_PARTIAL, 10_354, 14_070, 19,
                EarlyRootPolicy.WAIT_PROCEED);
        check(waitDetail.contains("waited_ms=3716")
                        && waitDetail.contains("ready_at_ms=14070")
                        && waitDetail.contains("sweeps=19"),
                "the wait detail carries the flip instant, the time waited and "
                        + "the sweep count as separate fields (3.7)");
        check(EarlyRootPolicy.formatReadinessWait(
                        EarlyBootProbePolicy.NETWORKSTACK_READY, 14_200, 14_200, 1,
                        EarlyRootPolicy.WAIT_PROCEED).contains("waited_ms=0"),
                "a sweep that was ready on the first look reads waited_ms=0, "
                        + "which is how 'the timer was already late' is told "
                        + "apart from 'the wait earned it'");
        // A clock that went backwards must not render as a negative wait, which
        // would read as evidence of something impossible.
        check(EarlyRootPolicy.formatReadinessWait(
                        EarlyBootProbePolicy.NETWORKSTACK_PARTIAL, 14_000, 13_000, 2,
                        EarlyRootPolicy.WAIT_EXPIRED).contains("waited_ms=0"),
                "a backwards clock clamps the wait to zero rather than "
                        + "reporting a negative duration");
        // The four wait outcomes are four values. WAIT_NOT_PERMITTED in
        // particular must never read as an expiry: one says the boot was slow,
        // the other says our own threading regressed, and only the second is
        // a bug in this repository (3.7).
        check(!EarlyRootPolicy.WAIT_NOT_PERMITTED.equals(
                        EarlyRootPolicy.WAIT_EXPIRED),
                "'not permitted to wait' is not 'the wait expired'");
        check(java.util.Set.of(EarlyRootPolicy.WAIT_AGAIN,
                        EarlyRootPolicy.WAIT_PROCEED,
                        EarlyRootPolicy.WAIT_EXPIRED,
                        EarlyRootPolicy.WAIT_NOT_PERMITTED,
                        EarlyRootPolicy.WAIT_CLOCK_UNAVAILABLE,
                        EarlyRootPolicy.WAIT_INTERRUPTED).size() == 6,
                "the six wait outcomes are six distinct values; every way the "
                        + "wait can end has its own name (3.7)");
        // The three non-expiry abort causes each send debugging somewhere
        // different, so none of them may read as an expiry.
        for (String notExpiry : new String[] {
                EarlyRootPolicy.WAIT_NOT_PERMITTED,
                EarlyRootPolicy.WAIT_CLOCK_UNAVAILABLE,
                EarlyRootPolicy.WAIT_INTERRUPTED}) {
            check(!EarlyRootPolicy.WAIT_EXPIRED.equals(notExpiry),
                    "'" + notExpiry + "' is not an expiry; the handoff reads an "
                            + "expiry as a slow boot and these are not that");
        }
        // readinessWait itself never returns NOT_PERMITTED: it cannot see a
        // looper, and a pure function that guessed at one would be deciding
        // something it has no evidence for.
        for (String st : new String[] {EarlyBootProbePolicy.NETWORKSTACK_READY,
                EarlyBootProbePolicy.NETWORKSTACK_PARTIAL,
                EarlyBootProbePolicy.NETWORKSTACK_NOT_READY, null, "junk"}) {
            for (long waitAt : new long[] {-1, 0, 1, 14_000,
                    EarlyRootPolicy.READINESS_WAIT_DEADLINE_MS, 90_000}) {
                String outcome = EarlyRootPolicy.readinessWait(st, waitAt);
                check(!EarlyRootPolicy.WAIT_NOT_PERMITTED.equals(outcome),
                        "readinessWait never claims NOT_PERMITTED (state=" + st
                                + " now=" + waitAt + "); only the caller can know "
                                + "which thread it is on");
                // Same reason, and the one Codex's P2 was about: a pure
                // function cannot observe an interrupt either.
                check(!EarlyRootPolicy.WAIT_INTERRUPTED.equals(outcome),
                        "readinessWait never claims INTERRUPTED (state=" + st
                                + " now=" + waitAt + ")");
            }
        }
        check(EarlyRootPolicy.formatReadinessWait(
                        EarlyBootProbePolicy.NETWORKSTACK_PARTIAL, 10_100, 10_105, 1,
                        EarlyRootPolicy.WAIT_NOT_PERMITTED)
                        .contains("wait=" + EarlyRootPolicy.WAIT_NOT_PERMITTED),
                "a wait that was not permitted says so in the trace, so a lost "
                        + "1343 ms is attributable instead of looking like a "
                        + "slow boot");

        // The detail rides an existing step, so it has to survive that step's
        // own line format.
        check(EarlyRootPolicy.parseTraceLine(EarlyRootPolicy.formatTraceStep(
                        EarlyRootPolicy.STEP_READINESS_PASS, "boot-x", 14_070,
                        "sys_boot_completed=0", "proc=PASS " + waitDetail)) != null,
                "the wait detail parses inside the readiness step's line");

        // ---- the trace vocabulary is CLOSED, so every declared step must
        //      be in it ------------------------------------------------------
        // EarlyRootStore.trace() refuses a step parseTraceLine() cannot
        // account for ("unaccountable trace step"), and a caller that treats a
        // trace failure as a refusal - which 3.11 requires - is then dead at
        // that boundary. STEP_CHAIN_SOFT_REBOOT was declared and not
        // registered, so the chained soft reboot could never dispatch: the
        // gate added to satisfy 3.11 was the thing killing it. Found by Codex
        // review on PR #81.
        //
        // Asserted REFLECTIVELY rather than one constant at a time, because
        // the defect is structural: any future STEP_ constant someone declares
        // without registering has exactly this failure, silently, at whatever
        // boundary writes it.
        int steps = 0;
        for (java.lang.reflect.Field f : EarlyRootPolicy.class.getDeclaredFields()) {
            if (!f.getName().startsWith("STEP_")) continue;
            if (f.getType() != String.class) continue;
            if (!java.lang.reflect.Modifier.isStatic(f.getModifiers())) continue;
            String value;
            try {
                f.setAccessible(true);
                value = (String) f.get(null);
            } catch (ReflectiveOperationException e) {
                check(false, "cannot read " + f.getName());
                continue;
            }
            steps++;
            check(EarlyRootPolicy.parseTraceLine(EarlyRootPolicy.formatTraceStep(
                            value, "boot-x", 1_000L, "sys_boot_completed=0", "d")) != null,
                    f.getName() + " (" + value + ") is declared but not in the "
                            + "trace vocabulary; EarlyRootStore.trace() would "
                            + "refuse it as unaccountable and any caller that "
                            + "treats a trace failure as a refusal is dead at "
                            + "that boundary");
        }
        check(steps >= 20, "the reflective step sweep found only " + steps
                + " STEP_ constants; it is not actually covering the vocabulary");

        // ---- the chained soft reboot (2026-10-15) ------------------------
        // The owner's decision is "after post-root, whatever moment it is", so
        // the only things this may read are the tick, the two records that bind
        // it to this run, and the run's own verdict. No boot phase.
        //
        // THE INPUTS HERE ARE THE ONES PRODUCTION PRODUCES. The first version
        // of this block fed ARMED_BOOT as the current boot and passed while the
        // feature was dead: ARM_SAME_BOOT refuses a run whose callback fired in
        // the armed boot, so a real run's current boot ALWAYS differs from
        // armed_boot_id. RUN_BOOT below is that different boot, and the cycle
        // is bound to it the way the trigger binds it.
        final String RUN_BOOT = "run-boot-7f1c";
        check(!RUN_BOOT.equals(ARMED_BOOT),
                "the run boot must differ from the armed boot, or this block is "
                        + "testing an input the early path cannot produce");
        final String claimedCycle = EarlyRootPolicy.formatCycle(
                EarlyRootPolicy.CYCLE_CLAIMED, GEN, RUN_BOOT,
                EarlyRootPolicy.TRIGGER_JOB, 14_000L, 15_300L);
        final String boundCycle = EarlyRootPolicy.formatCycle(
                EarlyRootPolicy.CYCLE_BOUND, GEN, RUN_BOOT,
                EarlyRootPolicy.TRIGGER_NONE, 14_000L, -1L);

        check(EarlyRootPolicy.CHAIN_SOFT_REBOOT_DISPATCH.equals(
                        EarlyRootPolicy.chainSoftReboot(
                                armSoft(true), claimedCycle, RUN_BOOT, true)),
                "the real shape dispatches: box ticked, cycle claimed for this "
                        + "run boot from this arming, root succeeded");
        // The regression that made the feature dead on arrival.
        check(!EarlyRootPolicy.CHAIN_SOFT_REBOOT_DISPATCH.equals(
                        EarlyRootPolicy.chainSoftReboot(
                                armSoft(true), claimedCycle, ARMED_BOOT, true)),
                "the ARMED boot is not the run boot, and must not dispatch: that "
                        + "is the boot ARM_SAME_BOOT refuses outright");
        check(EarlyRootPolicy.CHAIN_SOFT_REBOOT_NOT_REQUESTED.equals(
                        EarlyRootPolicy.chainSoftReboot(
                                armSoft(false), claimedCycle, RUN_BOOT, true)),
                "box not ticked is NOT_REQUESTED, which is not a failure");
        check(EarlyRootPolicy.CHAIN_SOFT_REBOOT_NOT_REQUESTED.equals(
                        EarlyRootPolicy.chainSoftReboot(
                                arm(), claimedCycle, RUN_BOOT, true)),
                "an arm record from a build with no such field reads as not "
                        + "requested, so an older arming still roots and never "
                        + "tears down userspace unasked");
        check(EarlyRootPolicy.CHAIN_SOFT_REBOOT_ROOT_INCOMPLETE.equals(
                        EarlyRootPolicy.chainSoftReboot(
                                armSoft(true), claimedCycle, RUN_BOOT, false)),
                "a run that did not establish root cannot chain a soft reboot, "
                        + "and the caller invokes this on that path too so the "
                        + "reason is recorded rather than absent");
        check(EarlyRootPolicy.CHAIN_SOFT_REBOOT_ARM_UNREADABLE.equals(
                        EarlyRootPolicy.chainSoftReboot(
                                AutoRootPolicy.RECORD_UNREADABLE, claimedCycle,
                                RUN_BOOT, true)),
                "an unreadable arm record refuses and says so, never passing");
        check(EarlyRootPolicy.CHAIN_SOFT_REBOOT_NO_ARMING.equals(
                        EarlyRootPolicy.chainSoftReboot(
                                null, claimedCycle, RUN_BOOT, true)),
                "no arm record is NO_ARMING");
        check(EarlyRootPolicy.CHAIN_SOFT_REBOOT_NO_ARMING.equals(
                        EarlyRootPolicy.chainSoftReboot(
                                "state=whatever\n", claimedCycle, RUN_BOOT, true)),
                "a malformed arm record is NO_ARMING, not a dispatch");
        check(EarlyRootPolicy.CHAIN_SOFT_REBOOT_CYCLE_UNREADABLE.equals(
                        EarlyRootPolicy.chainSoftReboot(
                                armSoft(true), AutoRootPolicy.RECORD_UNREADABLE,
                                RUN_BOOT, true)),
                "an unreadable cycle record refuses; it is the half that places "
                        + "the authorisation in this boot");
        check(EarlyRootPolicy.CHAIN_SOFT_REBOOT_NO_CYCLE.equals(
                        EarlyRootPolicy.chainSoftReboot(
                                armSoft(true), null, RUN_BOOT, true)),
                "no cycle record is NO_CYCLE: a tick alone authorises nothing");
        check(EarlyRootPolicy.CHAIN_SOFT_REBOOT_NO_CYCLE.equals(
                        EarlyRootPolicy.chainSoftReboot(
                                armSoft(true), "state=nonsense\n", RUN_BOOT, true)),
                "a malformed cycle record is NO_CYCLE");
        check(EarlyRootPolicy.CHAIN_SOFT_REBOOT_CYCLE_FOREIGN_ARMING.equals(
                        EarlyRootPolicy.chainSoftReboot(
                                armSoft(true),
                                EarlyRootPolicy.formatCycle(
                                        EarlyRootPolicy.CYCLE_CLAIMED, "other-gen",
                                        RUN_BOOT, EarlyRootPolicy.TRIGGER_JOB,
                                        14_000L, 15_300L),
                                RUN_BOOT, true)),
                "a cycle from a DIFFERENT arming does not inherit this arming's "
                        + "tick (3.5: the claim is bound to the bytes that carry it)");
        check(EarlyRootPolicy.CHAIN_SOFT_REBOOT_CYCLE_FOREIGN_BOOT.equals(
                        EarlyRootPolicy.chainSoftReboot(
                                armSoft(true), claimedCycle, "a-third-boot", true)),
                "a cycle bound to another boot is not this run's authorisation (3.8)");
        check(EarlyRootPolicy.CHAIN_SOFT_REBOOT_CYCLE_FOREIGN_BOOT.equals(
                        EarlyRootPolicy.chainSoftReboot(
                                armSoft(true), claimedCycle, "", true)),
                "no current boot_id cannot place the authorisation, so it refuses");
        check(EarlyRootPolicy.CHAIN_SOFT_REBOOT_CYCLE_FOREIGN_BOOT.equals(
                        EarlyRootPolicy.chainSoftReboot(
                                armSoft(true), claimedCycle, null, true)),
                "a null boot_id refuses rather than throwing");
        check(EarlyRootPolicy.CHAIN_SOFT_REBOOT_CYCLE_UNCLAIMED.equals(
                        EarlyRootPolicy.chainSoftReboot(
                                armSoft(true), boundCycle, RUN_BOOT, true)),
                "a BOUND cycle means no trigger ran: the success verdict and the "
                        + "durable record disagree, which refuses");
        // A garbled value is not evidence that nobody asked (2).
        check(EarlyRootPolicy.parseArm(
                        armSoft(true).replace("armed_soft_reboot=1",
                                "armed_soft_reboot=yes")) == null,
                "armed_soft_reboot=yes refuses the whole arm record rather than "
                        + "reading as false or as true");
        check(EarlyRootPolicy.parseArm(armSoft(true)) != null
                        && EarlyRootPolicy.parseArm(armSoft(true)).softReboot,
                "a ticked record round-trips through format/parse");
        check(EarlyRootPolicy.parseArm(armSoft(false)) != null
                        && !EarlyRootPolicy.parseArm(armSoft(false)).softReboot,
                "an unticked record round-trips as false");
        check(EarlyRootPolicy.parseArm(arm()) != null
                        && !EarlyRootPolicy.parseArm(arm()).softReboot,
                "the field is required to ACT, never to parse: the older "
                        + "three-argument format still yields a valid arming");
        // And it reads NO boot-phase signal at all - that is the owner's
        // decision, so it is asserted rather than left to inspection.
        for (boolean rooted : new boolean[] { true, false }) {
            for (String armRec : new String[] { armSoft(true), armSoft(false), arm() }) {
                String a1 = EarlyRootPolicy.chainSoftReboot(
                        armRec, claimedCycle, RUN_BOOT, rooted);
                String b1 = EarlyRootPolicy.chainSoftReboot(
                        armRec, claimedCycle, RUN_BOOT, rooted);
                check(a1.equals(b1), "chainSoftReboot is a function of its four "
                        + "arguments only; nothing ambient may move it");
            }
        }

        standingEnablement();

        System.out.println("EarlyRootPolicyTest: " + pass + "/" + (pass + fail)
                + " passed");
        if (fail != 0) System.exit(1);
    }

    /**
     * The standing enablement (2026-12-19 owner decision), element by element.
     *
     * Each of the three suspensions costs something real to reach on hardware -
     * an app update, a repinned daemon, a firmware flash - and the fourth, the
     * incident latch, costs a kernel panic. A gate that cannot fail is not a
     * gate (AGENTS.md 5), so each gets its own case here, and so does the
     * distinction the device cannot show: which refusals VOID the enablement and
     * which merely decline one re-arm.
     */
    private static void standingEnablement() {
        System.out.println("-- standing enablement --");
        final String ENABLED_BOOT = "99999999-dddd-eeee-ffff-000000000000";
        String enabled = EarlyRootPolicy.formatPersistent(
                ENABLED_BOOT, CODE, NAME, KSUD, FP, true, 1797709334274L);

        EarlyRootPolicy.Rearm ok = EarlyRootPolicy.evaluateRearm(
                enabled, null, CODE, NAME, KSUD, FP);
        check(ok.allow && EarlyRootPolicy.REARM_ALLOW.equals(ok.code) && !ok.withdraw,
                "the exact triple it was enabled for may re-arm");
        check(EarlyRootPolicy.parsePersistent(enabled) != null
                        && EarlyRootPolicy.parsePersistent(enabled).softReboot
                        && ENABLED_BOOT.equals(
                                EarlyRootPolicy.parsePersistent(enabled).enabledBootId),
                "the enablement round-trips, soft-reboot choice included");
        check(EarlyRootPolicy.parsePersistent(EarlyRootPolicy.formatPersistent(
                        ENABLED_BOOT, CODE, NAME, KSUD, FP, false, 0L)) != null
                        && !EarlyRootPolicy.parsePersistent(
                                EarlyRootPolicy.formatPersistent(ENABLED_BOOT, CODE,
                                        NAME, KSUD, FP, false, 0L)).softReboot,
                "an unticked soft reboot round-trips as false, not as absent");

        /*
         * Absence is the DEFAULT, and it is not a failure. This is the case
         * every device that has not been enabled takes, every shutdown.
         */
        EarlyRootPolicy.Rearm off = EarlyRootPolicy.evaluateRearm(
                null, null, CODE, NAME, KSUD, FP);
        check(!off.allow && EarlyRootPolicy.REARM_NOT_ENABLED.equals(off.code)
                        && !off.withdraw,
                "no enablement declines the re-arm and voids nothing");
        check(EarlyRootPolicy.REARM_NOT_ENABLED.equals(
                        EarlyRootPolicy.evaluateRearm("", null, CODE, NAME, KSUD, FP)
                                .code),
                "an empty record reads as not enabled, not as malformed");

        /*
         * Missing evidence refuses the ACTION and keeps the DECISION. A read
         * that failed is not the owner withdrawing anything (2), so an
         * unreadable record must not destroy a standing authorisation - the
         * device simply does not re-arm while that is true.
         */
        EarlyRootPolicy.Rearm unreadable = EarlyRootPolicy.evaluateRearm(
                AutoRootPolicy.RECORD_UNREADABLE, null, CODE, NAME, KSUD, FP);
        check(!unreadable.allow && !unreadable.withdraw
                        && EarlyRootPolicy.REARM_UNREADABLE.equals(unreadable.code),
                "an unreadable enablement refuses the re-arm and keeps the record");

        EarlyRootPolicy.Rearm malformed = EarlyRootPolicy.evaluateRearm(
                "state=EARLY_ROOT_PERSISTENT_ENABLED\nversion_code=8\n",
                null, CODE, NAME, KSUD, FP);
        check(!malformed.allow && malformed.withdraw
                        && EarlyRootPolicy.REARM_MALFORMED.equals(malformed.code),
                "a record that does not parse is removed rather than read as a"
                        + " subset of itself");

        // The three the owner chose, one per element, each terminal.
        EarlyRootPolicy.Rearm build = EarlyRootPolicy.evaluateRearm(
                enabled, null, CODE + 1, NAME, KSUD, FP);
        check(!build.allow && build.withdraw
                        && EarlyRootPolicy.REARM_BUILD_CHANGED.equals(build.code),
                "a versionCode bump voids the standing enablement");
        check(EarlyRootPolicy.REARM_BUILD_CHANGED.equals(
                        EarlyRootPolicy.evaluateRearm(enabled, null, CODE,
                                NAME + "-ci", KSUD, FP).code),
                "a versionName change voids it too: the pair is what is bound");
        EarlyRootPolicy.Rearm artefact = EarlyRootPolicy.evaluateRearm(
                enabled, null, CODE, NAME, KSUD.replace('d', 'e'), FP);
        check(!artefact.allow && artefact.withdraw
                        && EarlyRootPolicy.REARM_ARTEFACT_CHANGED.equals(artefact.code),
                "a repinned daemon/module digest voids it - a corrected module is"
                        + " a NEW pair whose early load nobody has authorised (3.5)");
        EarlyRootPolicy.Rearm firmware = EarlyRootPolicy.evaluateRearm(
                enabled, null, CODE, NAME, KSUD, FP.replace("ZZIC", "DZIF"));
        check(!firmware.allow && firmware.withdraw
                        && EarlyRootPolicy.REARM_FIRMWARE_CHANGED.equals(firmware.code),
                "a firmware change voids it");

        /*
         * And each refusal NAMES the element, because "not re-armed" with no
         * value printed is what makes a shutdown log unreadable at the one
         * moment it matters - the next boot, when nothing ran.
         */
        check(build.reason.contains(NAME) && artefact.reason.contains(KSUD)
                        && firmware.reason.contains(FP),
                "each identity refusal prints the value it was enabled for");

        // The incident latch: suspends, while an unreadable log only declines.
        EarlyRootPolicy.Incident dead = EarlyRootPolicy.detectIncident(
                EarlyRootPolicy.formatJournal("11111111-aaaa-bbbb-cccc-222222222222",
                        AutoRootPolicy.PHASE_STARTED, 1, true),
                arm(), BOOT, BOOT, 1759000000000L);
        EarlyRootPolicy.Rearm incident = EarlyRootPolicy.evaluateRearm(
                enabled, EarlyRootPolicy.formatIncident(dead), CODE, NAME, KSUD, FP);
        check(!incident.allow && incident.withdraw
                        && EarlyRootPolicy.REARM_INCIDENT_SUSPENDED.equals(
                                incident.code),
                "an unresolved incident against this artefact suspends automatic"
                        + " arming outright, not just this one re-arm");
        EarlyRootPolicy.Rearm incidentUnreadable = EarlyRootPolicy.evaluateRearm(
                enabled, AutoRootPolicy.RECORD_UNREADABLE, CODE, NAME, KSUD, FP);
        check(!incidentUnreadable.allow && !incidentUnreadable.withdraw
                        && EarlyRootPolicy.REARM_INCIDENT_UNREADABLE.equals(
                                incidentUnreadable.code),
                "an unreadable incident log declines the re-arm without voiding"
                        + " the owner's decision");
        EarlyRootPolicy.Rearm incidentMalformed = EarlyRootPolicy.evaluateRearm(
                enabled, "boot_id=only\n", CODE, NAME, KSUD, FP);
        check(!incidentMalformed.allow && !incidentMalformed.withdraw
                        && EarlyRootPolicy.REARM_INCIDENT_MALFORMED.equals(
                                incidentMalformed.code),
                "an incident log this build cannot account for declines without"
                        + " voiding");

        /*
         * Identity is weighed BEFORE the incident log, and that order is the
         * fail-closed one: an incident recorded against the OLD artefact must
         * not be what reports a changed artefact, or the owner reads "a previous
         * boot died" when the fact is "you updated the app".
         */
        check(EarlyRootPolicy.REARM_BUILD_CHANGED.equals(
                        EarlyRootPolicy.evaluateRearm(enabled,
                                EarlyRootPolicy.formatIncident(dead), CODE + 1, NAME,
                                KSUD, FP).code),
                "an identity change is reported as itself even when an incident is"
                        + " also on record");

        // Strict parse, one element spoiled at a time. No optional keys at all
        // here: an unexpected key is a NEWER build's record, and reading it as a
        // subset would drop an element the owner meant to bind.
        check(EarlyRootPolicy.parsePersistent(
                        enabled + "future_key=1\n") == null,
                "an unknown key refuses the enablement rather than being ignored");
        check(EarlyRootPolicy.parsePersistent(
                        enabled.replace("soft_reboot=1", "soft_reboot=yes")) == null,
                "soft_reboot=yes refuses rather than reading as false or true");
        check(EarlyRootPolicy.parsePersistent(
                        enabled.replace("state=EARLY_ROOT_PERSISTENT_ENABLED",
                                "state=EARLY_ROOT_ARMED")) == null,
                "the arm record's own state line is not an enablement");
        check(EarlyRootPolicy.parsePersistent(
                        enabled.replace("device_fingerprint=" + FP,
                                "device_fingerprint=")) == null,
                "a blank fingerprint refuses: there is nothing to bind to");
        check(EarlyRootPolicy.parsePersistent(
                        enabled.replace("version_code=" + CODE, "version_code=x"))
                        == null,
                "a non-numeric version code refuses");
        check(EarlyRootPolicy.parsePersistent(
                        enabled + "soft_reboot=1\n") == null,
                "a duplicate key refuses");
        check(EarlyRootPolicy.parsePersistent(
                        AutoRootPolicy.RECORD_UNREADABLE) == null,
                "the unreadable sentinel is never parsed as a record");

        /*
         * The enablement cannot reach the RUN. It is read on the way to an
         * arming and by nothing in the dispatch, so a device holding one and no
         * valid arm record is simply not armed - asserted here because that is
         * the property a future refactor is most likely to erode.
         */
        EarlyRootPolicy.Inputs in = ready();
        in.armRecord = null;
        check(!EarlyRootPolicy.evaluate(in).allow
                        && EarlyRootPolicy.ARM_NO_RECORD.equals(
                                EarlyRootPolicy.evaluate(in).code),
                "no arm record is still EARLY_ROOT_NOT_ARMED: a standing"
                        + " enablement authorises arming, never running");

        rearmRecord();
        rearmPersistence();
    }

    /*
     * The re-arm attempt record.
     *
     * It exists because the re-arm reported its outcome through Log.i alone,
     * and on 2026-12-23 that made a non-dispatch unattributable: nothing on
     * disk could separate "arm() refused this attempt" from "this attempt never
     * happened", and those two have opposite fixes. One negative case per
     * element, because a parser that accepts a record missing the field the
     * diagnosis rests on is worse than one that refuses.
     */
    /**
     * The shutdown re-arm's persistence reading (boot a982437d). One case per
     * element: the token extraction, the byte search, the record lines, and the
     * refusals that keep a hand-written or foreign record from parsing.
     */
    private static void rearmPersistence() {
        String gen = "0123456789abcdef0123456789abcdef";
        String line = "[*] EARLY_ROOT_ARMED job_id=1145459282 namespace=dfr-early-root "
                + "schedule_result=1 persisted=1 generation=" + gen + " min_latency_ms=10000";
        check(gen.equals(EarlyRootPolicy.generationFromArmLine(line)),
                "the generation is read out of arm()'s own line");
        check(EarlyRootPolicy.generationFromArmLine("[*] EARLY_ROOT_ARMED persisted=1") == null,
                "no generation= field: nothing to look for");
        check(EarlyRootPolicy.generationFromArmLine("generation=abc123") == null,
                "a short token is refused: it could match unrelated bytes");
        check(EarlyRootPolicy.generationFromArmLine(
                        "generation=0123456789ABCDEF0123456789ABCDEF") == null,
                "uppercase is not what arm() mints, so it is not a generation");
        check(EarlyRootPolicy.generationFromArmLine(null) == null, "null line");

        byte[] store = ("\u0000ABX\u0001<extras>dfr_generation" + gen + "</extras>")
                .getBytes(java.nio.charset.StandardCharsets.ISO_8859_1);
        check(EarlyRootPolicy.storeContainsGeneration(store, store.length, gen),
                "the generation's bytes are found inside a binary store");
        check(!EarlyRootPolicy.storeContainsGeneration(store, store.length - 20, gen),
                "only the first `length` bytes count");
        check(!EarlyRootPolicy.storeContainsGeneration(store, store.length,
                        "ffffffffffffffffffffffffffffffff"),
                "another arming's generation is not this one");
        check(!EarlyRootPolicy.storeContainsGeneration(store, store.length, ""),
                "an empty needle never matches (it would match everything)");
        check(!EarlyRootPolicy.storeContainsGeneration(null, 0, gen), "no data");

        String rec = EarlyRootPolicy.formatRearmAttempt("boot-1",
                "android.intent.action.ACTION_SHUTDOWN", "registered",
                EarlyRootPolicy.ATTEMPT_ARMED, 900, "", EarlyRootPolicy.PERSIST_CONFIRMED, 2104);
        EarlyRootPolicy.RearmAttempt r = EarlyRootPolicy.parseRearmAttempt(rec);
        check(r != null && EarlyRootPolicy.PERSIST_CONFIRMED.equals(r.persist)
                        && r.persistWaitMs == 2104,
                "a CONFIRMED reading round-trips with its wait");
        EarlyRootPolicy.RearmAttempt legacy = EarlyRootPolicy.parseRearmAttempt(
                EarlyRootPolicy.formatRearmAttempt("boot-1", "a", "registered",
                        EarlyRootPolicy.ATTEMPT_ARMED, 1, ""));
        check(legacy != null && legacy.persist == null && legacy.persistWaitMs == -1,
                "a record with no persistence lines still parses (older builds)");
        check(!EarlyRootPolicy.formatRearmAttempt("b", "a", "registered",
                        EarlyRootPolicy.ATTEMPT_REFUSED, 1, "x", "MAYBE", 5)
                        .contains("persist"),
                "an unknown verdict is never written");
        String base = "rearm_boot_id=b\naction=a\ndelivery=registered\noutcome="
                + EarlyRootPolicy.ATTEMPT_ARMED + "\nelapsed_ms=1\n";
        check(EarlyRootPolicy.parseRearmAttempt(base + "persist=MAYBE\n") == null,
                "an unknown verdict refuses the record");
        check(EarlyRootPolicy.parseRearmAttempt(base + "persist_wait_ms=5\n") == null,
                "a wait with no verdict refuses: it describes nothing");
        check(EarlyRootPolicy.parseRearmAttempt(
                        base + "persist=UNCONFIRMED\npersist_wait_ms=-3\n") == null,
                "a negative wait refuses");
        check(EarlyRootPolicy.parseRearmAttempt(
                        base + "persist=UNCONFIRMED\npersist_wait_ms=3000\n") != null,
                "UNCONFIRMED at the budget parses");
        check(EarlyRootPolicy.PERSIST_WAIT_BUDGET_MS > 2000L
                        && EarlyRootPolicy.PERSIST_WAIT_BUDGET_MS <= 5000L,
                "the budget clears JOB_PERSIST_DELAY (2 000 ms) and stays well"
                        + " inside ShutdownThread's 10 000 ms for all receivers");
    }

    private static void rearmRecord() {
        String ok = EarlyRootPolicy.formatRearmAttempt(
                "boot-1", "android.intent.action.SHUTDOWN", "registered",
                EarlyRootPolicy.ATTEMPT_ARMED, 1234, "");
        EarlyRootPolicy.RearmAttempt r = EarlyRootPolicy.parseRearmAttempt(ok);
        check(r != null, "a well-formed re-arm record parses");
        check(r != null && "boot-1".equals(r.rearmBootId), "it keeps the boot id");
        check(r != null && "registered".equals(r.delivery),
                "and the delivery, which is the measurement the runtime"
                        + " registration owes");
        check(r != null && r.armed() && !r.pending(),
                "ARMED is armed and is not pending");
        check(r != null && r.elapsedMs == 1234, "and the shutdown timestamp");

        EarlyRootPolicy.RearmAttempt pending = EarlyRootPolicy.parseRearmAttempt(
                EarlyRootPolicy.formatRearmAttempt("boot-1", "a", "manifest",
                        EarlyRootPolicy.ATTEMPT_PENDING, 0, ""));
        check(pending != null && pending.pending() && !pending.armed(),
                "PENDING parses and is not armed: the attempt began and its"
                        + " outcome was never written");

        /*
         * arm() returns a MULTI-LINE human report, and this record is parsed
         * key-per-line. A newline inside the detail would make every line after
         * it read as a key, so the record would not parse at all - losing the
         * diagnosis at exactly the moment it is needed.
         */
        EarlyRootPolicy.RearmAttempt multi = EarlyRootPolicy.parseRearmAttempt(
                EarlyRootPolicy.formatRearmAttempt("boot-1", "a", "registered",
                        EarlyRootPolicy.ATTEMPT_REFUSED, 7,
                        "[x] EARLY_ROOT_NOT_QUALIFIED\nversion mismatch"));
        check(multi != null, "a multi-line detail still produces a record");
        check(multi != null && multi.detail.indexOf('\n') < 0,
                "with its newlines flattened");
        check(multi != null
                        && multi.detail.contains("EARLY_ROOT_NOT_QUALIFIED")
                        && multi.detail.contains("version mismatch"),
                "and both halves of the reason retained");

        check(EarlyRootPolicy.parseRearmAttempt(null) == null, "absent refuses");
        check(EarlyRootPolicy.parseRearmAttempt("") == null, "empty refuses");
        check(EarlyRootPolicy.parseRearmAttempt(AutoRootPolicy.RECORD_UNREADABLE) == null,
                "the unreadable sentinel is never parsed as a record");
        check(EarlyRootPolicy.parseRearmAttempt(
                        "rearm_boot_id=\naction=a\ndelivery=registered\noutcome="
                                + EarlyRootPolicy.ATTEMPT_ARMED
                                + "\nelapsed_ms=1\ndetail=\n") == null,
                "a blank boot id refuses: a record that cannot say WHICH boot"
                        + " attempted the re-arm answers nothing");
        check(EarlyRootPolicy.parseRearmAttempt(
                        "rearm_boot_id=b\naction=\ndelivery=registered\noutcome="
                                + EarlyRootPolicy.ATTEMPT_ARMED
                                + "\nelapsed_ms=1\ndetail=\n") == null,
                "a blank action refuses");
        check(EarlyRootPolicy.parseRearmAttempt(
                        "rearm_boot_id=b\naction=a\ndelivery=\noutcome="
                                + EarlyRootPolicy.ATTEMPT_ARMED
                                + "\nelapsed_ms=1\ndetail=\n") == null,
                "a blank delivery refuses: registered-versus-manifest is the"
                        + " fact this record was added to settle");
        check(EarlyRootPolicy.parseRearmAttempt(
                        "rearm_boot_id=b\naction=a\ndelivery=registered"
                                + "\noutcome=SOMETHING_ELSE"
                                + "\nelapsed_ms=1\ndetail=\n") == null,
                "an outcome this build does not know refuses, rather than"
                        + " reading as a state");
        check(EarlyRootPolicy.parseRearmAttempt(
                        "rearm_boot_id=b\naction=a\ndelivery=registered\noutcome="
                                + EarlyRootPolicy.ATTEMPT_ARMED
                                + "\nelapsed_ms=-1\ndetail=\n") == null,
                "a negative timestamp refuses: a reader that discards the line"
                        + " would leave the writer believing it had a record");
        check(EarlyRootPolicy.parseRearmAttempt(
                        "rearm_boot_id=b\naction=a\ndelivery=registered\noutcome="
                                + EarlyRootPolicy.ATTEMPT_ARMED
                                + "\nelapsed_ms=later\ndetail=\n") == null,
                "a non-numeric timestamp refuses rather than throwing");
        check(EarlyRootPolicy.parseRearmAttempt(
                        "rearm_boot_id=b\naction=a\ndelivery=registered\noutcome="
                                + EarlyRootPolicy.ATTEMPT_ARMED
                                + "\ndetail=\n") == null,
                "a missing key refuses");
        check(EarlyRootPolicy.parseRearmAttempt(
                        "rearm_boot_id=b\nrearm_boot_id=c\naction=a"
                                + "\ndelivery=registered\noutcome="
                                + EarlyRootPolicy.ATTEMPT_ARMED
                                + "\nelapsed_ms=1\ndetail=\n") == null,
                "a duplicate key refuses");
        /*
         * An EMPTY detail is accepted on purpose: an ARMED attempt has nothing
         * to explain, and requiring it would refuse the record of a re-arm that
         * worked - the same shape as PostRootStatus accepting a record with no
         * transport_fix line (AGENTS.md 3.6.1).
         */
        check(EarlyRootPolicy.parseRearmAttempt(ok) != null
                        && EarlyRootPolicy.parseRearmAttempt(ok).detail.isEmpty(),
                "an empty detail is accepted: a successful attempt has nothing"
                        + " to explain, and requiring one would refuse it");
    }
}
