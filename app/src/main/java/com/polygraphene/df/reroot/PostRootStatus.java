package com.polygraphene.df.reroot;

import java.util.HashMap;
import java.util.Map;
import java.util.Set;

/** Pure parser for the DFR-only, same-boot post-root completion record. */
public final class PostRootStatus {
    public static final String PATH = "/data/system/dfreroot-post-root";
    public static final int EXPECTED_KSU_VERSION = 32601;
    public static final int EXPECTED_UAPI_VERSION = 2;

    /**
     * The paired module's marker for the fix that made its own permission
     * predicate safe to call.
     *
     * Before it, asking for the grant panicked the kernel: the predicate
     * released a KDP-protected credential with a raw put_cred(), which is a
     * write to a hypervisor-read-only page (recorded by the firmware as
     * PC=allowed_for_su+0x12c, "synchronous external abort"). A caller cannot
     * detect that at run time, and the act of detecting it IS the crash - so
     * the module publishes this line and the caller reads it first.
     */
    public static final String EXPECTED_TRANSPORT_FIX = "kdp-cred-1";

    private static final Set<String> KEYS = Set.of(
            "state", "boot_id", "ksu_version", "uapi_version", "runtime_mode", "selinux");

    /*
     * Optional on purpose, and it must stay optional.
     *
     * A record written by the PREVIOUS pair has no transport_fix line, and that
     * pair still roots this device correctly. Requiring the key here would make
     * evaluate() refuse a perfectly good post-root state and break the chain on
     * every device that has not rebuilt yet. What the marker gates is one
     * thing - whether the supercall may be issued - and that question is asked
     * by transportFixAllowed(), not by this verdict.
     */
    /*
     * The timing keys, optional for the same reason and under one extra rule.
     *
     * The ksud run that the chain itself makes goes through late_load::run(),
     * and it emits NOTHING to logcat: on boot 617c3718 the main buffer covers
     * 13:24:32.609 onward, the run happened at uptime 17-19.5 s inside that
     * window, and `late-load`, `POST_ROOT` and that path's own
     * "late-load command triggered!" appear zero times - while the record it
     * wrote carries this boot's boot_id, so the function ran. Whatever
     * suppresses it (the pre-KSU DEFEX trampoline namespace is the patch's own
     * candidate, not an established cause), an `info!` added there would be
     * equally invisible. So the measurement has to land in a FILE, and this
     * record is the file ksud already writes atomically and the app already
     * reads.
     *
     * What they are for: 1 028-1 334 ms of every early run is spent waiting
     * for this record, and nothing says on what. dfr_complete_post_root() runs
     * after all blocking mount stages, so the two candidates are those mounts
     * and the enforcing restoration with read-back - and the answer decides
     * whether deferring work past the soft reboot (which re-runs the module
     * lifecycle, observed) is worth anything at all.
     *
     * THE ORDER IS FORCED, AND REVERSING IT BREAKS THE CHAIN. The parse below
     * refuses an unknown key, so a ksud that writes these before this app
     * tolerates them makes evaluate() fail, the post-root verdict fail and
     * every dispatch refuse - with the app that would fix it being the one
     * that refuses. The app tolerates them first; ksud writes them second. The
     * reverse direction is already safe, which is why transport_fix could go
     * the other way round.
     *
     * AND THEY ARE NEVER READ BY A DECISION. A verdict that consulted a
     * duration would be a verdict that depends on how fast the device is
     * (AGENTS.md 2). They exist to be printed in a collection and nothing
     * else; profile_binding_audit.py fails if one of them reaches a
     * comparison.
     *
     * kallsyms_ms and init_module_ms split the two windows ksud's log already
     * bounds, and they confirm a reading rather than make one. Boot 81578ec8
     * put 439 ms between "Reading kernel log from /dev/kmsg" and "kernelsu.ko
     * loaded successfully!", and 131 ms before it.
     *
     * This comment first said that 439 ms window held both the SHN_ABS
     * relocation and init_module. It does not. In ksuinit's load_module() the
     * kallsyms pass finishes BEFORE open_kmsg_at_end(), which is the function
     * that logs that very line, and init_module is called right after it. So
     * the relocation is inside the 131 ms and the 439 ms is the kernel's own
     * module loader - not ours to shorten, and not what the pinned 64-symbol
     * offset table would address.
     *
     * The keys stay because a reading taken from upstream source is not a
     * measurement of the shipped binary, and a vendored ksuinit could differ.
     * They are no longer a search for an optimisation.
     *
     * They are added here and emitted by ksud later, in that order, for the
     * reason stated above: tolerating a key this app has never seen is the safe
     * direction, writing one it does not know is not. So this commit measures
     * NOTHING on its own - it is the half that has to ship first.
     */
    public static final Set<String> TIMING_KEYS =
            Set.of("pre_closeout_ms", "enforce_ms", "total_ms",
                   "kallsyms_ms", "init_module_ms");

    private static final Set<String> OPTIONAL_KEYS;
    static {
        Set<String> optional = new java.util.HashSet<>();
        optional.add("transport_fix");
        optional.addAll(TIMING_KEYS);
        OPTIONAL_KEYS = Set.copyOf(optional);
    }

    private PostRootStatus() {}

    /*
     * String.isBlank() is API 34; this app declares minSdk 32. On the pinned
     * ZZIC firmware (Android 17) the difference is invisible, but on a device
     * the manifest still claims to support, that call raises NoSuchMethodError
     * - an Error, not an Exception, so the caller's catch would not hold it and
     * the post-root wait would die with the dialog still spinning. A parser
     * whose whole job is to refuse must not be the thing that throws.
     */
    private static boolean blank(String s) {
        return s == null || s.trim().isEmpty();
    }

    public static final class Verdict {
        public final boolean complete;
        public final String reason;
        /** The paired module's fix marker, or null when the record carries none. */
        public final String transportFix;

        private Verdict(boolean complete, String reason, String transportFix) {
            this.complete = complete;
            this.reason = reason;
            this.transportFix = transportFix;
        }
    }

    private static Verdict fail(String reason) {
        return new Verdict(false, reason, null);
    }

    /**
     * The record could not be read, or its presence could not be determined.
     *
     * A caller that holds {@link AutoRootPolicy#RECORD_UNREADABLE} cannot hand it
     * to {@link #evaluate} and get a true answer: the sentinel is not a record, so
     * the parser would report "malformed status line", which names the sentinel
     * rather than the I/O failure that produced it. This keeps the parser pure -
     * it still knows nothing about the sentinel - while giving every reader one
     * refusal whose reason is the real cause. Incomplete, like every other
     * non-affirmative verdict, and carrying no transport fix.
     */
    public static Verdict unreadable() {
        return fail("the completion record could not be read or its presence determined");
    }

    /**
     * May the paired KernelSU transport/grant predicate be reached this boot?
     *
     * Only when a complete, same-boot record says the loaded module carries the
     * fix. Every other answer - no record, another boot's record, no marker, a
     * marker this build does not know - is no. The cost of being wrong is a
     * kernel panic and a lost root session, so this is the one question where
     * absence of evidence has to read as absence of permission (AGENTS.md 2).
     */
    public static boolean transportFixAllowed(Verdict verdict) {
        return verdict != null
                && verdict.complete
                && EXPECTED_TRANSPORT_FIX.equals(verdict.transportFix);
    }

    public static Verdict evaluate(String record, String currentBootId, int liveSelinux) {
        if (blank(record)) return fail("completion record absent or empty");
        if (blank(currentBootId)) return fail("current boot_id unavailable");

        Map<String, String> values = new HashMap<>();
        for (String raw : record.split("\\n", -1)) {
            String line = raw.trim();
            if (line.isEmpty()) continue;
            int separator = line.indexOf('=');
            if (separator <= 0 || separator == line.length() - 1) {
                return fail("malformed status line: " + line);
            }
            String key = line.substring(0, separator);
            String value = line.substring(separator + 1);
            if (!KEYS.contains(key) && !OPTIONAL_KEYS.contains(key)) {
                return fail("unknown status key: " + key);
            }
            if (values.putIfAbsent(key, value) != null) return fail("duplicate status key: " + key);
        }
        if (!values.keySet().containsAll(KEYS)) {
            return fail("completion record is missing required fields");
        }
        if (!"POST_ROOT_COMPLETE".equals(values.get("state"))) return fail("state is not complete");
        if (!currentBootId.equals(values.get("boot_id"))) return fail("stale boot_id");
        if (!Integer.toString(EXPECTED_KSU_VERSION).equals(values.get("ksu_version"))) {
            return fail("unexpected KernelSU version");
        }
        if (!Integer.toString(EXPECTED_UAPI_VERSION).equals(values.get("uapi_version"))) {
            return fail("unexpected KernelSU UAPI version");
        }
        if (!"late-load".equals(values.get("runtime_mode"))) return fail("runtime mode is not late-load");
        if (!"1".equals(values.get("selinux"))) return fail("recorded SELinux state is not 1");
        if (liveSelinux != 1) return fail("live /sys/fs/selinux/enforce is not 1");
        return new Verdict(true, "same-boot KernelSU + SELinux post-root contract complete",
                values.get("transport_fix"));
    }
}
