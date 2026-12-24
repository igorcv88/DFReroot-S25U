/*
 * tools/tests/splice_syntax_check.sh compiles this for aarch64 with -nostdinc
 * against declaration-only stubs, because an NDK is not needed to catch a typo
 * and this file had no offline check at all before that.
 */
#ifndef DFR_SPLICE_SYNTAX_CHECK
#include <syscall.h>
#include <stdlib.h>
#include <stdio.h>
#include <fcntl.h>
#include <unistd.h>
#endif

// "$ANDROID_NDK"/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android30-clang splicehelper.c -o splicehelper -nodefaultlibs -nostartfiles -ffreestanding -static && "$ANDROID_NDK"/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-strip splicehelper

#include "dfr_scm.h"

#define OUT_FD 0
/*
 * Slot 1 is the pipe in splice mode and the unix socket in fd mode. One slot
 * with two meanings because the two modes never run in the same invocation: the
 * parent dups whichever one it needs onto fd 1 before the exec, and argv[1]
 * says which it was. Two slots would mean the parent dupping a descriptor the
 * mode does not use, into a process whose only job is to exit.
 */
#define PIPE_FD 1
#define SOCK_FD 1
/*
 * LOOP MODE's three slots, and why they are 0, 1 and 2.
 *
 * The descriptor handoff (fd mode) is REFUSED on the target firmware: two
 * boots, 9fad602e and 5ed57e98, both read `HF rm=0 st=256 cl=0`, so the helper
 * exited 1 having sent nothing. openat is excluded (the 1 648 fallback execs of
 * those same boots performed the identical openat and succeeded) and the
 * control-message layout is excluded (tools/tests/test_dfr_scm.c round-trips
 * those exact bytes on the host), so the sendmsg itself was refused.
 *
 * An inherited PIPE is not refused - it is what splice mode has always used -
 * so loop mode removes the per-write exec without a unix socket anywhere. The
 * helper is invoked ONCE per patch and then serves one write per round trip:
 * it reads an 8-byte offset from CTRL_FD, splices 16 bytes from there to
 * DATA_FD, and answers one byte on ACK_FD.
 *
 * The acknowledgement is what waitpid(2) used to provide. The parent must not
 * splice the 40 bytes out of its pipe until the helper's 16 are in it, and in
 * exec mode the child's exit WAS that ordering. A loop has no exit per write,
 * so the ordering has to be carried explicitly; without it the parent would
 * drain a pipe holding 24 bytes and whatever the kernel had got to, which is
 * the silent page-corruption failure this file must never have.
 *
 * 0, 1 and 2 because the parent dups all three down into the range exec
 * guarantees exists, so no slot can collide with a descriptor the helper also
 * needs. CTRL_FD shares slot 0 with the DEBUG_SPLICE_HELPER writer below,
 * which is dead code while that switch is 0 and is never set in loop mode.
 */
#define CTRL_FD 0
#define DATA_FD 1
#define ACK_FD  2


#ifdef DFR_HELPER_HOST
/*
 * tools/tests/test_helper_loop.c compiles THIS FILE for the host with the three
 * wrappers replaced by real syscalls, so what the test exercises is the shipped
 * loop rather than a copy of it that can drift from it.
 *
 * The interface is thin on purpose (AGENTS.md 5): only the syscall wrappers
 * move, so read_exact's short-read loop and the acknowledgement discipline -
 * the two places where a bug writes the WRONG WORD into the page cache instead
 * of failing - are the same code in both builds.
 */
long dfr_host_syscall1(unsigned long arg0, unsigned long nr);
long dfr_host_syscall3(unsigned long arg0, unsigned long arg1,
                       unsigned long arg2, unsigned long nr);
long dfr_host_syscall6(unsigned long arg0, unsigned long arg1,
                       unsigned long arg2, unsigned long arg3,
                       unsigned long arg4, unsigned long arg5, unsigned long nr);
#define mysyscall1 dfr_host_syscall1
#define mysyscall3 dfr_host_syscall3
#define mysyscall6 dfr_host_syscall6
#else
__attribute__((naked)) static long mysyscall1(
    unsigned long arg0,
    unsigned long nr
) {
    asm volatile(
        "mov x8, x1\n"
        "svc 0\n"
        "ret\n":::"x8"
        );
}

__attribute__((naked)) static long mysyscall3(
    unsigned long arg0, unsigned long arg1, unsigned long arg2,
    unsigned long nr
) {
    asm volatile(
        "mov x8, x3\n"
        "svc 0\n"
        "ret\n":::"x8"
        );
}

__attribute__((naked)) static long mysyscall6(
    unsigned long arg0, unsigned long arg1, unsigned long arg2,
    unsigned long arg3, unsigned long arg4, unsigned long arg5, unsigned long nr
) {
    asm volatile(
        "mov x8, x6\n"
        "svc 0\n"
        "ret\n":::"x8"
        );
}

#endif /* DFR_HELPER_HOST */

static unsigned long parse_int(char *s) {
    unsigned long val = 0;
    while (*s) {
        val *= 10;
        val += (*s - '0');
        s++;
    }
    return val;
}

#define DEBUG_SPLICE_HELPER 0

/*
 * Hand the opened descriptor to the parent and exit, instead of splicing.
 *
 * This is the whole reason the helper is invoked once per PATCH now rather than
 * once per four bytes - see dfr_scm.h for the measurement and for why the
 * descriptor is passed instead of the splices being batched.
 *
 * It is a separate branch taken before anything else, and the splice path below
 * is byte-for-byte what it was, so a fault in this code cannot change what the
 * fallback does. It cannot protect the fallback from a BROKEN BUILD of this
 * file, which is what tools/tests/splice_syntax_check.sh is for.
 */
static void send_fd_and_exit(int file_fd) {
    struct dfr_msghdr msg;
    struct dfr_iovec iov;
    /* 8-byte aligned because the kernel walks the control buffer as cmsghdr. */
    __attribute__((aligned(8))) char cbuf[DFR_CMSG_SPACE];
    char byte = 'F';
    long s;

    dfr_scm_build(&msg, &iov, cbuf, &byte, file_fd);
    s = mysyscall3((unsigned long) SOCK_FD, (unsigned long) &msg, 0,
                   __NR_sendmsg);
    /* 1 is the single data byte the descriptor rides on. Anything else leaves
     * the parent with no descriptor, which it reads as "take the slow path"
     * rather than as an error - so this exit status is a diagnostic, not a
     * gate. */
    mysyscall1(s == 1 ? 0 : 1, __NR_exit_group);
}

/*
 * Read exactly n bytes, or say how it ended.
 *
 * A pipe read is allowed to return short. For an 8-byte message written
 * atomically that is close to impossible in practice, and "close to
 * impossible" is the wrong standard here: a short read desynchronises the
 * offset stream, and every subsequent splice would then take its offset from
 * the wrong bytes and write the WRONG WORD into the page cache - silently,
 * since each write still reports 16. So it is looped.
 *
 * Returns n on success, 0 for a clean EOF before any byte (the parent closing
 * CTRL_FD, which is how loop mode ends), a short count for an EOF in the middle
 * of a message, and the negative errno of a failed read. Every value but n and
 * a leading 0 is fatal to the caller.
 */
static long read_exact(int fd, void *buf, unsigned long n) {
    unsigned long got = 0;
    while (got < n) {
        long r = mysyscall3(
            (unsigned long) fd,
            (unsigned long) ((char *) buf + got),
            n - got,
            __NR_read
        );
        if (r == 0) {
            return (long) got;
        }
        if (r < 0) {
            return r;
        }
        got += (unsigned long) r;
    }
    return (long) got;
}

/*
 * Serve one 16-byte splice per round trip until the parent closes CTRL_FD.
 *
 * Never returns. The only clean exit is the parent's close, which this reads as
 * EOF - so a parent that dies takes the helper with it rather than leaving a
 * process blocked on a read holding the vendor file open. That property is why
 * the parent must close its own copies of the helper's ends before the exec: a
 * writer left open in the helper's own table would make this read block for
 * ever.
 */
static void loop_and_exit(int file_fd) {
    for (;;) {
        off64_t off = 0;
        long r = read_exact(CTRL_FD, &off, sizeof(off));
        if (r == 0) {
            /* The parent is done with this patch. Nothing was left half-done:
             * every accepted offset was answered before this read began. */
            mysyscall1(0, __NR_exit_group);
        }
        if (r != (long) sizeof(off)) {
            mysyscall1(1, __NR_exit_group);
        }
        unsigned long s = mysyscall6(
            file_fd,
            (unsigned long) &off,
            DATA_FD, (unsigned long) NULL, 16, SPLICE_F_MOVE, __NR_splice);
        /* 'S' only for exactly 16. A short splice has put an unknown number of
         * bytes in the parent's pipe, so the parent must abort the patch rather
         * than drain it - 'E' is what makes it do that. */
        char ack = (s == 16) ? 'S' : 'E';
        long w = mysyscall3((unsigned long) ACK_FD, (unsigned long) &ack, 1,
                            __NR_write);
        if (w != 1 || ack != 'S') {
            /* Exiting here closes CTRL_FD and ACK_FD, so a parent blocked on
             * the acknowledgement sees EOF instead of hanging. */
            mysyscall1(1, __NR_exit_group);
        }
    }
}

void start_c(void* argblock) {
    char *arg1 = *(((char**) argblock)+2);
    char *target = *(((char**) argblock)+3);
    off64_t off;
    /* The mode is read BEFORE parse_int, which would otherwise read "fd" as a
     * number. One character is enough and no offset ever starts with 'f'. */
    int fd_mode = (arg1[0] == 'f');
    int loop_mode = (arg1[0] == 'l');
    off = (fd_mode || loop_mode) ? 0 : parse_int(arg1);
    int file_fd = mysyscall3(
        (unsigned long) AT_FDCWD,
        (unsigned long) target,
        (unsigned long) O_RDONLY,
        __NR_openat
    );
    if (file_fd < 0) {
#if DEBUG_SPLICE_HELPER
        mysyscall3(
            OUT_FD,
            (unsigned long)"open fd",
             sizeof("open fd"),
            __NR_write
        );
        mysyscall3(
            OUT_FD,
            (unsigned long) &file_fd,
             sizeof(file_fd),
            __NR_write
        );
#endif
        mysyscall1(1, __NR_exit_group);
    }
    if (fd_mode) {
        send_fd_and_exit(file_fd);
    }
    if (loop_mode) {
        loop_and_exit(file_fd);
    }
    unsigned long ret = mysyscall6(
        file_fd,
        (unsigned long) &off,
        PIPE_FD, (unsigned long) NULL, 16, SPLICE_F_MOVE, __NR_splice);
    if (ret != 16) {
#if DEBUG_SPLICE_HELPER
        mysyscall3(
            OUT_FD,
            (unsigned long)"splice",
             sizeof("splice"),
            __NR_write
        );
        mysyscall3(
            OUT_FD,
            (unsigned long) &ret,
             sizeof(ret),
            __NR_write
        );
#endif
    }
    mysyscall1(ret-16, __NR_exit_group);
}

#ifndef DFR_HELPER_HOST
/* aarch64, like the wrappers above, and excluded from the host build for the
 * same reason. The host test calls loop_and_exit() directly; the entry point
 * and the argv walk stay covered by the syntax pass alone. */
__attribute__((naked)) void _start() {
    asm(
        ".extern start_c\n"
        "mov x0, sp\n"
        "b start_c\n"
        );
}
#endif
