/*
 * A real descriptor transfer over dfr_scm.h, on the host.
 *
 * The layout assertions in that header prove the field OFFSETS. They cannot
 * prove that a message built this way is one the kernel accepts and delivers,
 * and that is the failure that would be invisible: a malformed control message
 * is not an error, it simply arrives carrying nothing, the parent finds no
 * descriptor, and the chain takes the slow per-write exec path forever while
 * every log line still says PASS.
 *
 * So this performs the transfer. Both sides use the same structs the helper and
 * exp.c use, through raw syscalls, so what is exercised is what ships.
 */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include "../../app/src/main/jni/dfr_scm.h"

static int failures;

static void ok(const char *what, int cond) {
    if (cond) {
        printf("ok    %s\n", what);
    } else {
        printf("FAIL  %s\n", what);
        failures++;
    }
}

/* The marker the transferred descriptor must be able to read back. */
static const char kMarker[] = "dfr-scm-roundtrip-marker";

int main(void) {
    char path[] = "/tmp/dfr_scm_XXXXXX";
    int tmp = mkstemp(path);
    if (tmp < 0) {
        printf("FAIL  mkstemp: %s\n", strerror(errno));
        return 1;
    }
    if (write(tmp, kMarker, sizeof(kMarker)) != (ssize_t) sizeof(kMarker)) {
        printf("FAIL  write marker\n");
        return 1;
    }
    close(tmp);

    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) < 0) {
        printf("FAIL  socketpair: %s\n", strerror(errno));
        return 1;
    }

    pid_t pid = fork();
    if (pid < 0) {
        printf("FAIL  fork\n");
        return 1;
    }
    if (pid == 0) {
        /* The sender, standing in for the helper: open, hand over, exit. */
        close(sv[0]);
        int fd = open(path, O_RDONLY);
        if (fd < 0) _exit(2);
        struct dfr_msghdr msg;
        struct dfr_iovec iov;
        __attribute__((aligned(8))) char cbuf[DFR_CMSG_SPACE];
        char byte = 'F';
        dfr_scm_build(&msg, &iov, cbuf, &byte, fd);
        long s = syscall(SYS_sendmsg, sv[1], &msg, 0);
        _exit(s == 1 ? 0 : 3);
    }

    close(sv[1]);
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

    long r = syscall(SYS_recvmsg, sv[0], &msg, 0);
    int status = 0;
    waitpid(pid, &status, 0);

    ok("the sender exited 0", WIFEXITED(status) && WEXITSTATUS(status) == 0);
    ok("recvmsg returned the one data byte", r == 1);
    ok("the data byte arrived", byte == 'F');
    /*
     * CMSG_SPACE, not CMSG_LEN. This assertion was written as CMSG_LEN and the
     * test said so: the kernel reports the control length it CONSUMED, which is
     * the 8-byte-aligned 24 rather than the 20 the sender declared. Recorded
     * because dfr_scm_extract's `controllen < DFR_CMSG_LEN` check only holds as
     * a lower bound, and someone tightening it to equality would break a
     * transfer that works.
     */
    ok("controllen came back as CMSG_SPACE, not CMSG_LEN",
       msg.msg_controllen == DFR_CMSG_SPACE);

    int got = dfr_scm_extract(cbuf, msg.msg_controllen);
    ok("a descriptor was extracted", got >= 0);

    if (got >= 0) {
        char buf[sizeof(kMarker)];
        memset(buf, 0, sizeof(buf));
        ssize_t n = pread(got, buf, sizeof(kMarker), 0);
        ok("the transferred descriptor reads the right file",
           n == (ssize_t) sizeof(kMarker) && memcmp(buf, kMarker, sizeof(kMarker)) == 0);
        close(got);
    } else {
        ok("the transferred descriptor reads the right file", 0);
    }
    close(sv[0]);
    unlink(path);

    /*
     * The negatives. Every one of these is a message the kernel would happily
     * deliver and that must NOT be read as a descriptor, because offset 16 of a
     * control buffer holds an integer whatever the header says.
     */
    __attribute__((aligned(8))) char bad[DFR_CMSG_SPACE];
    struct dfr_cmsghdr *c = (struct dfr_cmsghdr *) bad;
    int *payload = (int *) (bad + 16);

    memset(bad, 0, sizeof(bad));
    c->cmsg_len = DFR_CMSG_LEN; c->cmsg_level = DFR_SOL_SOCKET;
    c->cmsg_type = DFR_SCM_RIGHTS; *payload = 7;
    ok("a well-formed buffer yields its descriptor",
       dfr_scm_extract(bad, DFR_CMSG_LEN) == 7);
    ok("a truncated controllen refuses",
       dfr_scm_extract(bad, DFR_CMSG_LEN - 1) == -1);
    ok("controllen of zero refuses", dfr_scm_extract(bad, 0) == -1);

    c->cmsg_level = 999;
    ok("a wrong level refuses", dfr_scm_extract(bad, DFR_CMSG_LEN) == -1);
    c->cmsg_level = DFR_SOL_SOCKET;

    c->cmsg_type = 2;
    ok("a wrong type refuses (SCM_CREDENTIALS is not a descriptor)",
       dfr_scm_extract(bad, DFR_CMSG_LEN) == -1);
    c->cmsg_type = DFR_SCM_RIGHTS;

    c->cmsg_len = DFR_CMSG_LEN + 4;
    ok("a two-descriptor length refuses", dfr_scm_extract(bad, DFR_CMSG_SPACE) == -1);
    c->cmsg_len = DFR_CMSG_LEN - 4;
    ok("a no-descriptor length refuses", dfr_scm_extract(bad, DFR_CMSG_LEN) == -1);

    if (failures) {
        printf("\n%d check(s) failed\n", failures);
        return 1;
    }
    printf("ok    tools/tests/test_dfr_scm.c (%s)\n", "SCM_RIGHTS round trip");
    return 0;
}
