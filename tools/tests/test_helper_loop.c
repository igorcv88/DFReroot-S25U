/*
 * The loop helper's control protocol, exercised against the SHIPPED source.
 *
 * splicehelper.c is compiled into this binary with DFR_HELPER_HOST, which
 * swaps only the three syscall wrappers. read_exact() and loop_and_exit() are
 * therefore the same code that runs on the device, not a transcription of it.
 *
 * What is covered, and why these cases and not others: the helper reads an
 * 8-byte offset per write and answers one byte. A SHORT READ that is not looped
 * desynchronises the offset stream, and every splice afterwards takes its
 * offset from the wrong bytes and writes the WRONG WORD into the page cache -
 * silently, because each write still moves 16 bytes and still reports success.
 * That is the one failure this helper must not have (AGENTS.md 2), and it is
 * invisible to the syntax pass.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <fcntl.h>
#include <setjmp.h>
#include <errno.h>
#include <sys/syscall.h>
#include <sys/wait.h>

#define __NR_read_h  SYS_read
#define __NR_write_h SYS_write

/* The exit the helper takes, captured instead of taken. */
static jmp_buf g_exit;
static int g_status;
static int g_exited;

long dfr_host_syscall1(unsigned long arg0, unsigned long nr) {
    if (nr == (unsigned long) SYS_exit_group) {
        g_status = (int) arg0;
        g_exited = 1;
        longjmp(g_exit, 1);
    }
    return syscall(nr, arg0);
}

long dfr_host_syscall3(unsigned long a0, unsigned long a1, unsigned long a2,
                       unsigned long nr) {
    long r = syscall(nr, a0, a1, a2);
    return r < 0 ? -errno : r;
}

long dfr_host_syscall6(unsigned long a0, unsigned long a1, unsigned long a2,
                       unsigned long a3, unsigned long a4, unsigned long a5,
                       unsigned long nr) {
    long r = syscall(nr, a0, a1, a2, a3, a4, a5);
    return r < 0 ? -errno : r;
}

/* The shipped source, with only those three wrappers replaced. */
#define DFR_HELPER_HOST 1
#include "../../app/src/main/jni/splicehelper.c"

static int g_checks;
static int g_failed;

static void check(int ok, const char *what) {
    g_checks++;
    if (!ok) {
        g_failed++;
        printf("  FAIL %s\n", what);
    }
}

/* ------------------------------------------------------------------ */
/* read_exact: the desync guard                                        */
/* ------------------------------------------------------------------ */

static void test_read_exact_reassembles_a_split_message(void) {
    int p[2];
    if (pipe(p) < 0) { perror("pipe"); exit(2); }
    unsigned long long want = 0x1122334455667788ULL;
    /* Written in three pieces, which is exactly what a short read looks like
     * from the reader's side. */
    const char *src = (const char *) &want;
    check(write(p[1], src, 3) == 3, "split write 1");
    check(write(p[1], src + 3, 1) == 1, "split write 2");
    check(write(p[1], src + 4, 4) == 4, "split write 3");

    unsigned long long got = 0;
    long r = read_exact(p[0], &got, sizeof(got));
    check(r == (long) sizeof(got), "read_exact returns the full count");
    check(got == want, "read_exact reassembles the message across short reads");
    close(p[0]);
    close(p[1]);
}

static void test_read_exact_reports_a_clean_eof_as_zero(void) {
    int p[2];
    if (pipe(p) < 0) { perror("pipe"); exit(2); }
    close(p[1]);                      /* the parent closing ctrl_w */
    unsigned long long got = 0xdead;
    long r = read_exact(p[0], &got, sizeof(got));
    check(r == 0, "a clean EOF reads as 0, which is how loop mode ends");
    close(p[0]);
}

static void test_read_exact_reports_a_truncated_message_as_short(void) {
    int p[2];
    if (pipe(p) < 0) { perror("pipe"); exit(2); }
    check(write(p[1], "abcd", 4) == 4, "partial write");
    close(p[1]);
    unsigned long long got = 0;
    long r = read_exact(p[0], &got, sizeof(got));
    /* Neither 8 nor 0: the caller must treat this as fatal, because the stream
     * is now out of step and the next offset would be read from the wrong
     * bytes. */
    check(r == 4, "an EOF mid-message reads as a short count, not as success");
    check(r != (long) sizeof(got) && r != 0,
          "a truncated message is distinguishable from both success and EOF");
    close(p[0]);
}

/* ------------------------------------------------------------------ */
/* loop_and_exit: the acknowledgement discipline                       */
/* ------------------------------------------------------------------ */

/* Runs the shipped loop with ctrl/data/ack on fds 0/1/2, as the parent sets
 * them up, in a forked child so the fd shuffle cannot disturb the harness. */
static int run_loop_child(int file_fd, const void *ctrl_bytes, size_t ctrl_len,
                          char *ack_out, size_t ack_cap, size_t *ack_got,
                          char *data_out, size_t data_cap, size_t *data_got) {
    int ctrl[2], data[2], ack[2];
    if (pipe(ctrl) < 0 || pipe(data) < 0 || pipe(ack) < 0) {
        perror("pipe"); exit(2);
    }
    pid_t pid = fork();
    if (pid < 0) { perror("fork"); exit(2); }
    if (pid == 0) {
        close(ctrl[1]); close(data[0]); close(ack[0]);
        dup2(ctrl[0], 0);
        dup2(data[1], 1);
        dup2(ack[1], 2);
        if (setjmp(g_exit) == 0) {
            loop_and_exit(file_fd);
        }
        _exit(g_status);
    }
    close(ctrl[0]); close(data[1]); close(ack[1]);
    if (ctrl_len) {
        ssize_t w = write(ctrl[1], ctrl_bytes, ctrl_len);
        (void) w;
    }
    close(ctrl[1]);                   /* EOF ends the loop */

    *data_got = 0;
    for (;;) {
        ssize_t r = read(data[0], data_out + *data_got, data_cap - *data_got);
        if (r <= 0) break;
        *data_got += (size_t) r;
        if (*data_got == data_cap) break;
    }
    *ack_got = 0;
    for (;;) {
        ssize_t r = read(ack[0], ack_out + *ack_got, ack_cap - *ack_got);
        if (r <= 0) break;
        *ack_got += (size_t) r;
        if (*ack_got == ack_cap) break;
    }
    close(data[0]); close(ack[0]);
    int status = 0;
    waitpid(pid, &status, 0);
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

static int make_source_file(const char *pattern, size_t len) {
    char tmpl[] = "/tmp/dfr_loop_src_XXXXXX";
    int fd = mkstemp(tmpl);
    if (fd < 0) { perror("mkstemp"); exit(2); }
    unlink(tmpl);
    if (write(fd, pattern, len) != (ssize_t) len) { perror("write"); exit(2); }
    return fd;
}

static void test_loop_serves_each_offset_in_order(void) {
    /* 48 bytes: three 16-byte windows with distinguishable contents, so an
     * offset served out of order or from a desynced stream shows up as the
     * wrong bytes rather than as a count that still adds up. */
    char src[48];
    memset(src + 0,  'A', 16);
    memset(src + 16, 'B', 16);
    memset(src + 32, 'C', 16);
    int fd = make_source_file(src, sizeof(src));

    off64_t offs[3] = {32, 0, 16};    /* deliberately not ascending */
    char ack[8] = {0}; size_t ackn = 0;
    char data[64] = {0}; size_t datan = 0;
    int rc = run_loop_child(fd, offs, sizeof(offs),
                            ack, sizeof(ack), &ackn, data, 48, &datan);

    check(rc == 0, "the loop exits 0 when the parent closes the control pipe");
    check(ackn == 3, "one acknowledgement per write");
    check(ack[0] == 'S' && ack[1] == 'S' && ack[2] == 'S',
          "each acknowledgement is 'S'");
    check(datan == 48, "three writes put 3 x 16 bytes in the data pipe");
    check(memcmp(data,      "CCCCCCCCCCCCCCCC", 16) == 0, "offset 32 served first");
    check(memcmp(data + 16, "AAAAAAAAAAAAAAAA", 16) == 0, "offset 0 served second");
    check(memcmp(data + 32, "BBBBBBBBBBBBBBBB", 16) == 0, "offset 16 served third");
    close(fd);
}

static void test_loop_survives_a_control_message_split_in_two(void) {
    /* The same guarantee as read_exact, through the loop itself: the helper
     * must not act on half an offset. */
    char src[32];
    memset(src + 0,  'A', 16);
    memset(src + 16, 'B', 16);
    int fd = make_source_file(src, sizeof(src));

    int ctrl[2], data[2], ack[2];
    if (pipe(ctrl) < 0 || pipe(data) < 0 || pipe(ack) < 0) { perror("pipe"); exit(2); }
    pid_t pid = fork();
    if (pid < 0) { perror("fork"); exit(2); }
    if (pid == 0) {
        close(ctrl[1]); close(data[0]); close(ack[0]);
        dup2(ctrl[0], 0); dup2(data[1], 1); dup2(ack[1], 2);
        if (setjmp(g_exit) == 0) loop_and_exit(fd);
        _exit(g_status);
    }
    close(ctrl[0]); close(data[1]); close(ack[1]);
    off64_t off = 16;
    const char *b = (const char *) &off;
    /* Five bytes, a pause, then the remaining three. If the helper acted on the
     * first read it would splice from a half-built offset. */
    if (write(ctrl[1], b, 5) != 5) { perror("w"); exit(2); }
    usleep(20000);
    char early = 0;
    int nb = fcntl(ack[0], F_GETFL, 0);
    fcntl(ack[0], F_SETFL, nb | O_NONBLOCK);
    ssize_t peek = read(ack[0], &early, 1);
    check(peek < 0, "no acknowledgement is sent for half an offset");
    fcntl(ack[0], F_SETFL, nb);
    if (write(ctrl[1], b + 5, 3) != 3) { perror("w"); exit(2); }
    close(ctrl[1]);

    char got[16] = {0};
    size_t n = 0;
    while (n < sizeof(got)) {
        ssize_t r = read(data[0], got + n, sizeof(got) - n);
        if (r <= 0) break;
        n += (size_t) r;
    }
    char a = 0;
    check(read(ack[0], &a, 1) == 1 && a == 'S',
          "the completed offset is acknowledged once it is whole");
    check(n == 16 && memcmp(got, "BBBBBBBBBBBBBBBB", 16) == 0,
          "and it serves offset 16, not a value built from five bytes");
    close(data[0]); close(ack[0]);
    int status = 0;
    waitpid(pid, &status, 0);
    check(WIFEXITED(status) && WEXITSTATUS(status) == 0,
          "and the loop still ends cleanly");
    close(fd);
}

static void test_loop_refuses_a_short_splice(void) {
    /* An offset past the end of the file: splice moves fewer than 16 bytes, so
     * the parent's pipe holds an unknown number and the patch MUST abort. */
    char src[16];
    memset(src, 'A', sizeof(src));
    int fd = make_source_file(src, sizeof(src));

    off64_t off = 8;                  /* only 8 bytes remain */
    char ack[8] = {0}; size_t ackn = 0;
    char data[64] = {0}; size_t datan = 0;
    int rc = run_loop_child(fd, &off, sizeof(off),
                            ack, sizeof(ack), &ackn, data, 8, &datan);
    check(ackn == 1, "a short splice is still answered");
    check(ack[0] == 'E', "and the answer is 'E', never 'S'");
    check(rc == 1, "and the helper exits 1 rather than serving another write");
    close(fd);
}

static void test_loop_exits_cleanly_on_an_immediate_eof(void) {
    char src[16];
    memset(src, 'A', sizeof(src));
    int fd = make_source_file(src, sizeof(src));
    char ack[4] = {0}; size_t ackn = 0;
    char data[16] = {0}; size_t datan = 0;
    int rc = run_loop_child(fd, NULL, 0, ack, sizeof(ack), &ackn,
                            data, sizeof(data), &datan);
    check(rc == 0, "a control pipe closed before any write exits 0");
    check(ackn == 0, "and sends no acknowledgement");
    check(datan == 0, "and writes nothing");
    close(fd);
}

static void test_loop_refuses_a_truncated_control_message(void) {
    char src[32];
    memset(src, 'A', sizeof(src));
    int fd = make_source_file(src, sizeof(src));
    char ack[4] = {0}; size_t ackn = 0;
    char data[16] = {0}; size_t datan = 0;
    /* Four bytes then EOF: neither a whole offset nor a clean end. */
    int rc = run_loop_child(fd, "abcd", 4, ack, sizeof(ack), &ackn,
                            data, sizeof(data), &datan);
    check(rc == 1, "a truncated control message exits 1, not 0");
    check(ackn == 0, "and is not acknowledged");
    check(datan == 0, "and writes nothing");
    close(fd);
}

int main(void) {
    test_read_exact_reassembles_a_split_message();
    test_read_exact_reports_a_clean_eof_as_zero();
    test_read_exact_reports_a_truncated_message_as_short();
    test_loop_serves_each_offset_in_order();
    test_loop_survives_a_control_message_split_in_two();
    test_loop_refuses_a_short_splice();
    test_loop_exits_cleanly_on_an_immediate_eof();
    test_loop_refuses_a_truncated_control_message();
    printf("test_helper_loop: %d/%d passed\n", g_checks - g_failed, g_checks);
    return g_failed ? 1 : 0;
}
