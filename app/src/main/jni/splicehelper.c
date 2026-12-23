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

void start_c(void* argblock) {
    char *arg1 = *(((char**) argblock)+2);
    char *target = *(((char**) argblock)+3);
    off64_t off;
    /* The mode is read BEFORE parse_int, which would otherwise read "fd" as a
     * number. One character is enough and no offset ever starts with 'f'. */
    int fd_mode = (arg1[0] == 'f');
    off = fd_mode ? 0 : parse_int(arg1);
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

__attribute__((naked)) void _start() {
    asm(
        ".extern start_c\n"
        "mov x0, sp\n"
        "b start_c\n"
        );
}
