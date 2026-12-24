package com.polygraphene.df.reroot

import android.content.Context
import android.util.Log
import java.io.File
import java.security.MessageDigest

/**
 * Post-root command transport for the DFR-specific KernelSU pair.
 *
 * ## Why this does not execute a helper to obtain root
 *
 * The first shape of this transport executed the pinned daemon and let it ask
 * the paired module for root. The device refused it: a process at
 * `u:r:system_server:s0` — which is every component of this app, because the
 * manifest sets `android:process="system"` — cannot `execve` a file under
 * `/data`. Proven for `apk_data_file` and for `system_data_file`, reproduced
 * outside the app with `runcon`; the evidence table is in
 * `docs/S25U_ZZIC_COMPATIBILITY.md`, "The exec proof came back negative".
 *
 * What that refutes is the shape, not the authorization boundary. The paired
 * module's predicate reads `current`: uid and euid 1000, the policy-owned
 * `u:r:system_server:s0` SID on the caller **and** its real parent, and the
 * `dfreroot-ksud` task name as a documented defense-in-depth check rather than
 * as authority. A `fork()` of a thread in this process satisfies the first
 * three with nothing executed, and `prctl(PR_SET_NAME)` supplies the fourth.
 *
 * So the grant is taken **before** any exec, natively, in
 * `app/src/main/jni/dfr_su_core.c`; read its header for the full argument and
 * for the panic record that settled how the driver fd may be obtained. The
 * kernel does **not** gate the driver-fd install by that predicate — it checks
 * only two magics — so the gate is ours: [prepare] takes `transportFixAllowed`,
 * and nothing below it decides that flag (AGENTS.md 3.6.1). Granting uid 1000 in KernelSU Manager remains
 * the wrong boundary and is not used here: it would grant the shared platform
 * uid, not one app.
 */
object RootTransport {

    const val TAG = "DFReroot"
    const val RC_NO_TRANSPORT = -1
    const val RC_TIMEOUT = -2

    /**
     * The task name the paired module checks. Mutable, and therefore never the
     * identity boundary — the SID is. It is still set exactly, because the
     * module refuses without it.
     */
    private const val TRANSPORT_COMM = "dfreroot-ksud"

    const val OUTPUT_CAP = 8192
    const val PROBE_TIMEOUT_MS = 5_000L

    /**
     * The bytes at the chosen path stopped matching the pinned digest, so
     * nothing was executed. Kept distinct from every other refusal: it is the
     * gate working, not a fault in reaching the daemon.
     */
    const val RC_DIGEST_CHANGED = 91

    @Volatile
    private var libraryError: String? = null

    @Volatile
    private var libraryLoadedOnce = false

    /**
     * Whether `libdfrsu.so` is mapped in this process, re-attempted on each ask.
     *
     * ## Why this is not `by lazy`
     *
     * It was, and `by lazy` caches the FIRST answer for the life of the
     * process - which here is `system_server`, so a failure recorded once is a
     * failure for the whole boot. That was invisible while the only cause of
     * failure was permanent, and the effective DZIF policy read on 2026-10-18
     * is what makes it matter: `system_server` has `map` and `read` on
     * `apk_data_file` but neither `execute` nor `execmod`, so the mapping is
     * refused by the LABEL of the file. A label is mutable. Any transport
     * redesign that gets the bytes under a label this domain may execute would
     * then be met by a cached `false` from the attempt made before the relabel,
     * and the symptom would be a fix that appears not to work.
     *
     * Re-attempting costs nothing and risks nothing: `System.loadLibrary` on an
     * already-loaded library is a no-op in the runtime's own bookkeeping, and
     * the loader serialises concurrent loads of the same name. So the success is
     * remembered - there is no reason to walk the loader again once it worked -
     * and only the FAILURE is retried.
     *
     * It is not a retry loop and must not become one: nothing here waits, polls
     * or sleeps, and nothing relabels anything. Each caller that asks gets one
     * fresh attempt, and a caller that does not ask makes none. Found in the
     * owner's review of PR #85.
     */
    private fun libraryLoaded(): Boolean {
        if (libraryLoadedOnce) return true
        return try {
            System.loadLibrary("dfrsu")
            libraryLoadedOnce = true
            libraryError = null
            true
        } catch (t: Throwable) {
            libraryError = "${t.javaClass.simpleName}: ${t.message}"
            Log.e(TAG, "[DFR][SOFT_REBOOT] TRANSPORT_LIBRARY=FAIL $libraryError")
            false
        }
    }

    private external fun nativeRunRootShell(
        comm: String,
        command: String,
        timeoutMs: Long,
        transportFixAllowed: Boolean,
    ): Array<String>?

    private external fun nativeExecPinnedDaemon(
        comm: String,
        path: String,
        pinnedHex: String,
        arg: String,
        timeoutMs: Long,
        transportFixAllowed: Boolean,
    ): Array<String>?

    class Outcome(val rc: Int, val output: String) {
        val ran: Boolean get() = rc == 0
    }

    /** Tag of the line carrying `id`'s answer in a batched reading. */
    private const val ID_PREFIX = "DFR_ID="

    /** Tag of each line carrying one candidate's digest. */
    private const val DIGEST_PREFIX = "DFR_SHA256="

    /** Stands where a digest would be for a path an earlier match made moot. */
    private const val SKIPPED = "SKIPPED"

    /**
     * One batched root reading: the verdict of the shell that produced it, the
     * `id` line that says the grant worked, and one entry per path asked for.
     */
    class RootReadings internal constructor(
        val outcome: Outcome,
        val id: String?,
        private val digests: Map<String, String?>,
    ) {
        /** null when this batch could not tell; never "no such key". */
        fun sha256(path: String): String? = digests[path]
    }

    class Preparation internal constructor(
        val transport: Prepared?,
        val detail: String,
    ) {
        val ready: Boolean get() = transport != null
    }

    /**
     * @param transportFixAllowed AGENTS.md 3.6.1's gate, decided by the caller
     *   from [PostRootStatus.transportFixAllowed] and never here. When false
     *   the native side refuses at `DFR_SU_STEP=TRANSPORT_FIX_GATED` before an
     *   existing-fd, supercall, or grant path can be reached.
     */
    class Prepared internal constructor(
        private val stagedHelperPath: String,
        private val transportFixAllowed: Boolean,
    ) {

        /**
         * Run one command as root.
         *
         * The shell is `/system/bin/sh`, executed *after* the grant, from the
         * domain KernelSU's own profile installs — not from
         * `u:r:system_server:s0`, which cannot execute it from `/data` and has
         * no business executing the daemon either way.
         */
        fun runAsRoot(command: String, timeoutMs: Long): Outcome =
            interpret(
                if (!libraryLoaded()) null
                else nativeRunRootShell(
                    TRANSPORT_COMM, command, timeoutMs, transportFixAllowed
                )
            )

        /**
         * Execute the pinned daemon, binding the digest to the bytes that run.
         *
         * The native side opens [path] once, hashes that file description and
         * hands the same descriptor to `execveat(AT_EMPTY_PATH)`. This closes
         * the window the previous shell form documented and accepted: there, a
         * `sha256sum` and an `exec` were two lookups of a mutable name, and
         * `/data/adb/ksud` is a name observed holding different bytes at
         * different times on this device (AGENTS.md 3.5.1).
         */
        fun execPinnedDaemon(path: String, arg: String, timeoutMs: Long): Outcome {
            val pinned = KsudStage.pinnedKsudSha256()
            if (pinned == null || pinned.length != 64) {
                // A NULL pin is a refusal, never a pass (AGENTS.md 2).
                return Outcome(RC_NO_TRANSPORT, "no pinned ksud digest to compare against")
            }
            return interpret(
                if (!libraryLoaded()) null
                else nativeExecPinnedDaemon(
                    TRANSPORT_COMM, path, pinned, arg, timeoutMs, transportFixAllowed
                )
            )
        }

        /**
         * The staged copy this build verified. Kept only so a caller can name
         * it as a candidate; it is not executed to obtain root any more.
         */
        fun stagedHelperPath(): String = stagedHelperPath

        /**
         * Every reading the precheck needs, obtained in ONE grant.
         *
         * Measured on boot b347f619 (2026-12-23): 461 ms passed between the
         * transport becoming ready and SOFT_REBOOT_PRECHECK, spread over three
         * separate `dfr-fork-grant` invocations of ~110 ms each. Hashing a
         * 5.8 MB daemon is the minor part of that; the cost is the fork, the
         * supercall and the grant, paid once per invocation. One shell answers
         * all of them.
         *
         * What batching deliberately does NOT change: the digests still come
         * from the proven root shell rather than from uid 1000, which cannot
         * traverse /data/adb at all (AGENTS.md 3.5.1, "check that the reader
         * can read"); SoftRebootPolicy still compares each one against the
         * pinned value; and the claim is still bound to bytes by
         * execPinnedDaemon, which hashes the very descriptor it execs. This
         * moves WHEN a reading is taken, never whether it is required.
         *
         * `id` leads the script because it is the single reading that says the
         * grant worked, and it is returned separately from the digests: "the
         * shell ran" and "the shell ran as root" are different facts, and a
         * caller that collapsed them would accept a transport returning 0
         * without a grant (AGENTS.md 3.7).
         */
        fun probeAndHashAsRoot(paths: List<String>, timeoutMs: Long): RootReadings {
            /*
             * Every caller passes a compile-time constant, so a quote, a
             * backslash or a newline here means the caller changed. Escaping a
             * guess would place shell metacharacters inside a privileged
             * command; refusing is the only fail-closed answer, and it refuses
             * for every path rather than for the offending one.
             */
            for (path in paths) {
                if (path.isEmpty() ||
                    path.any { it == '\'' || it == '\n' || it == '\\' }
                ) {
                    Log.e(TAG, "[DFR][SOFT_REBOOT] unquotable candidate path")
                    return RootReadings(
                        Outcome(RC_NO_TRANSPORT, "unquotable candidate path"),
                        null,
                        paths.associateWith { null },
                    )
                }
            }
            /*
             * Stop hashing once a path matches the pin. Boot 6e59c831 paid for
             * the version that did not: hashing every candidate in one shell
             * reads /data/adb/ksud cold on every dispatch, and in a transient
             * profile that path cannot be the answer - ksud logs
             * DFR_PERSISTENT_INSTALL=SKIPPED and never installs there. On a
             * boot with slow storage that cold read cost ~1 s, against the
             * ~220 ms of grant overhead batching saves. Three separate
             * invocations at least left this possible; one shell has to be told.
             *
             * With no pin there is nothing to stop at, so every path is hashed:
             * SoftRebootPolicy refuses a blank pin anyway, and guessing a
             * sentinel that matches nothing would be the same thing by a longer
             * route.
             */
            val pin = KsudStage.pinnedKsudSha256()?.trim()?.lowercase()
            val shortCircuit = pin != null && pin.length == 64
            val script = StringBuilder("id | sed 's/^/DFR_ID=/'\n")
            if (shortCircuit) script.append("m=0\n")
            for (path in paths) {
                if (shortCircuit) script.append("if [ \"\$m\" = 0 ]; then\n")
                script.append("h=\$(sha256sum '").append(path)
                    .append("' 2>/dev/null | cut -d' ' -f1)\n")
                    .append("[ -n \"\$h\" ] || h=UNREADABLE\n")
                if (shortCircuit) {
                    script.append("[ \"\$h\" = \"").append(pin)
                        .append("\" ] && m=1\n")
                }
                script.append("echo \"DFR_SHA256=").append(path).append(" \$h\"\n")
                if (shortCircuit) {
                    script.append("else\necho \"DFR_SHA256=").append(path)
                        .append(" ").append(SKIPPED).append("\"\nfi\n")
                }
            }
            val outcome = runAsRoot(script.toString(), timeoutMs)
            val digests = HashMap<String, String?>()
            var id: String? = null
            if (!outcome.ran) {
                Log.i(TAG, "[DFR][SOFT_REBOOT] batched root readings failed:"
                    + " rc=${outcome.rc}")
            } else {
                for (raw in outcome.output.lineSequence()) {
                    val line = raw.trim()
                    if (line.startsWith(ID_PREFIX)) {
                        id = line.removePrefix(ID_PREFIX)
                        continue
                    }
                    if (!line.startsWith(DIGEST_PREFIX)) continue
                    val body = line.removePrefix(DIGEST_PREFIX)
                    val sep = body.lastIndexOf(' ')
                    if (sep <= 0) continue
                    val token = body.substring(sep + 1)
                    if (token == SKIPPED) {
                        /*
                         * Not asked, because an earlier path already matched the
                         * pin. Recorded as null like an unreadable one, and that
                         * is sound for one specific reason: a path is only ever
                         * skipped when a path before it matched, so
                         * SoftRebootPolicy returns PASS on that earlier path and
                         * never reads this entry. The refusal diagnostic, which
                         * is the only consumer of a non-matching digest, is
                         * reached only when nothing matched - and then nothing
                         * was skipped and every path carries a real reading.
                         */
                        Log.i(TAG, "[DFR][SOFT_REBOOT] candidate not hashed:"
                            + " an earlier one already matched the pin")
                        digests[body.substring(0, sep)] = null
                        continue
                    }
                    /*
                     * Anything that is not exactly one 64-character hex digest
                     * reads as "could not tell", never as a digest that merely
                     * differs: the first makes the candidate unreadable, the
                     * second would claim a mismatch nobody measured.
                     */
                    digests[body.substring(0, sep)] =
                        if (token.length == 64 &&
                            token.all { it in "0123456789abcdefABCDEF" }
                        ) {
                            token.lowercase()
                        } else {
                            Log.i(TAG, "[DFR][SOFT_REBOOT] unparsable sha256sum"
                                + " output for a candidate")
                            null
                        }
                }
            }
            /*
             * A path the batch did not answer for is unreadable, never an
             * absent key: a key the caller fails to find would silently drop
             * that candidate from the comparison instead of recording it as
             * one the reader could not read (AGENTS.md 3.7).
             */
            for (path in paths) if (!digests.containsKey(path)) digests[path] = null
            return RootReadings(outcome, id, digests)
        }

        /**
         * Map one native verdict to one outcome.
         *
         * Every refusal keeps the step that produced it in the output, because
         * that token is the only diagnostic a physical run leaves behind: which
         * boundary refused is the whole question this transport is now asking
         * of the device (AGENTS.md 3.7).
         */
        private fun interpret(packed: Array<String>?): Outcome {
            if (packed == null || packed.size != 2) {
                val why = libraryError ?: "the native transport returned nothing"
                Log.e(TAG, "[DFR][SOFT_REBOOT] TRANSPORT_UNAVAILABLE $why")
                return Outcome(RC_NO_TRANSPORT, why)
            }
            val token = packed[0]
            val output = packed[1].trim()
            Log.i(TAG, "[DFR][SOFT_REBOOT] transport=dfr-fork-grant $token")
            val detail = if (output.isEmpty()) token else "$token: $output"
            return when {
                token.startsWith("DFR_SU_STEP=OK") -> {
                    val exit = token.substringAfter("exit=", "").toIntOrNull()
                    if (exit == null) {
                        Outcome(RC_NO_TRANSPORT, "unparsable transport verdict: $token")
                    } else {
                        Outcome(exit, output)
                    }
                }
                token.startsWith("DFR_SU_STEP=DIGEST") -> Outcome(RC_DIGEST_CHANGED, detail)
                token.startsWith("DFR_SU_STEP=TIMEOUT") -> Outcome(RC_TIMEOUT, output)
                else -> Outcome(RC_NO_TRANSPORT, detail)
            }
        }
    }

    /**
     * @param transportFixAllowed must come from [PostRootStatus.transportFixAllowed]
     *   on a verdict evaluated for the CURRENT boot. There is deliberately no
     *   default: a default would be a decision taken without the evidence the
     *   rule requires, and the only safe one is the refusing one anyway.
     */
    fun prepare(context: Context, transportFixAllowed: Boolean): Preparation {
        /*
         * Staging still happens, and still must verify: the chain consumes
         * /data/system/dfreroot-ksud with a rename, so this is where a boot that
         * already rooted gets a pinned copy back as a candidate. What changed is
         * that nothing executes it to become root.
         */
        val stageLog = KsudStage.stageFromAssets(context)
        if (!stageLog.contains("KSUD_STAGED_VERIFY=PASS")) {
            Log.e(TAG, "[DFR][SOFT_REBOOT] PINNED_TRANSPORT_STAGE=FAIL $stageLog")
            return Preparation(null, stageLog.trim())
        }
        val actual = sha256File(KsudStage.DEST)
        if (actual != KsudStage.pinnedKsudSha256()) {
            val why = actual ?: "unreadable"
            Log.e(TAG, "[DFR][SOFT_REBOOT] PINNED_TRANSPORT_VERIFY=FAIL $why")
            return Preparation(null, "staged helper verification failed: $why")
        }
        if (!libraryLoaded()) {
            val why = libraryError ?: "libdfrsu.so did not load"
            Log.e(TAG, "[DFR][SOFT_REBOOT] PINNED_TRANSPORT_LIBRARY=FAIL $why")
            return Preparation(null, "the native root transport is unavailable ($why)")
        }
        Log.i(TAG, "[DFR][SOFT_REBOOT] PINNED_TRANSPORT_READY=PASS")
        return Preparation(
            Prepared(KsudStage.DEST, transportFixAllowed),
            "pinned DFR daemon staged; native fork-and-grant transport ready" +
                if (transportFixAllowed) " (transport/grant permitted by the" +
                    " module's transport_fix marker)"
                else " (transport/grant withheld: no transport_fix marker" +
                    " for this boot)",
        )
    }

    private fun sha256File(path: String): String? {
        val digest = try {
            File(path).inputStream().use { input ->
                val md = MessageDigest.getInstance("SHA-256")
                val buffer = ByteArray(64 * 1024)
                while (true) {
                    val count = input.read(buffer)
                    if (count < 0) break
                    if (count > 0) md.update(buffer, 0, count)
                }
                md.digest()
            }
        } catch (_: Throwable) {
            return null
        }
        return digest.joinToString("") { "%02x".format(it) }
    }
}
