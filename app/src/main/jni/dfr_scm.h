/*
 * The byte layout of a one-descriptor SCM_RIGHTS message, with no syscalls and
 * no libc, so that the freestanding helper and a host test can build it from
 * the same code.
 *
 * ## Why this exists at all
 *
 * patch_ko() writes the vendor ELF through crash_dump64 because
 * /vendor/lib64/libstagefrighthw.so cannot be opened from u:r:network_stack:s0
 * (AGENTS.md 3.3). The helper's whole job was to perform ONE 16-byte splice out
 * of that file - which meant one clone + execl + waitpid per four bytes
 * written, 1 648 of them.
 *
 * Measured, that is 827 ms on a cool device and 1 893 ms on a hot one: 502 us
 * and 1 149 us per fork-and-exec. It became the single largest remaining cost
 * in the early-boot window once the write path was hoisted, and the one whose
 * cost MULTIPLIES with CPU throttling, because 1 648 execs scale with it.
 *
 * ## Why passing the descriptor, rather than batching the splices
 *
 * The obvious reading of "do fewer execs" is to teach the helper to splice N
 * times per invocation. It does not work and the reason is structural: the pipe
 * is a FIFO, and each write needs [24-byte ESP header][16 bytes of file] in
 * that order. Batching the helper's splices would produce [16][16][16]... with
 * no headers between them, so the helper would also have to write the headers
 * and splice the result to the socket - which moves the exploit primitive
 * itself into 40 lines of freestanding assembly-adjacent C that nothing can
 * execute offline.
 *
 * Passing the open descriptor back instead leaves the primitive exactly where
 * it is. The helper opens the file in the domain that may open it, hands the
 * descriptor over, and exits; the parent then performs all 1 648 splices
 * through the same ordinary code path the non-helper patches already use and
 * that three boots have exercised. ONE exec for the whole patch, and the write
 * loop stops being different between the two cases.
 *
 * An open file description carries the access decision made when it was opened,
 * so reads through the transferred descriptor are not re-checked against the
 * file's type. What IS checked is the receiving domain's `fd use` against the
 * sender - which may be denied, is not knowable from here, and is why the
 * caller FALLS BACK to the per-write exec rather than refusing. That is not
 * missing evidence treated as permission (AGENTS.md 2): the fallback is the
 * proven path, the bytes written are identical either way, and nothing about
 * the decision to write is affected.
 *
 * ## Why the layout is here instead of inline
 *
 * It is the only part of this that can be got silently wrong. A misplaced field
 * does not fail to compile; it sends a malformed control message, the parent
 * receives no descriptor, and the chain quietly takes the slow path forever
 * while looking healthy. tools/tests/test_dfr_scm.c performs a real socketpair
 * round trip over this exact code on the host, where LP64 field offsets are the
 * same as on the device.
 */
#ifndef DFR_SCM_H
#define DFR_SCM_H

/*
 * Named with a dfr_ prefix and declared here rather than taken from headers,
 * because the helper compiles with -nostdinc and the host test compiles with
 * the real ones; a shared definition that collided with either would have to be
 * duplicated, and a duplicated layout is a layout that can drift.
 *
 * These mirror the kernel's `struct user_msghdr`, `struct iovec` and
 * `struct cmsghdr` for LP64. The syntax check builds this for aarch64 and the
 * host test builds it for x86_64; both are LP64 and the offsets asserted below
 * hold for both.
 */
struct dfr_iovec {
    void *iov_base;
    unsigned long iov_len;
};

struct dfr_msghdr {
    void *msg_name;
    int msg_namelen;
    int msg_pad_;
    struct dfr_iovec *msg_iov;
    unsigned long msg_iovlen;
    void *msg_control;
    unsigned long msg_controllen;
    unsigned int msg_flags;
};

struct dfr_cmsghdr {
    unsigned long cmsg_len;
    int cmsg_level;
    int cmsg_type;
    /* the descriptor follows, at offset 16 */
};

#define DFR_SOL_SOCKET 1
#define DFR_SCM_RIGHTS 1

/* CMSG_LEN(sizeof(int)) for LP64: a 16-byte header plus one int. */
#define DFR_CMSG_LEN 20u
/* CMSG_SPACE(sizeof(int)): the same, rounded up to the 8-byte alignment the
 * kernel walks control buffers with. The BUFFER must be this big even though
 * controllen is the shorter value. */
#define DFR_CMSG_SPACE 24u

/*
 * Compile-time proof that the mirrored layout is the one the kernel reads. An
 * offset that drifts stops the build instead of producing a message that is
 * merely ignored.
 */
typedef char dfr_scm_layout_assert[
    (sizeof(struct dfr_iovec) == 16
     && sizeof(struct dfr_msghdr) == 56
     && sizeof(struct dfr_cmsghdr) == 16
     && __builtin_offsetof(struct dfr_msghdr, msg_iov) == 16
     && __builtin_offsetof(struct dfr_msghdr, msg_iovlen) == 24
     && __builtin_offsetof(struct dfr_msghdr, msg_control) == 32
     && __builtin_offsetof(struct dfr_msghdr, msg_controllen) == 40
     && __builtin_offsetof(struct dfr_cmsghdr, cmsg_level) == 8
     && __builtin_offsetof(struct dfr_cmsghdr, cmsg_type) == 12) ? 1 : -1];

/*
 * Fills `msg`, `iov` and the control buffer to send exactly one descriptor
 * along with one byte of ordinary data.
 *
 * `cbuf` must be at least DFR_CMSG_SPACE bytes and 8-byte aligned - the caller
 * provides it so that this stays free of any allocation. `byte` is the one
 * payload byte: a stream socket delivers ancillary data with the data it rides
 * on, so a zero-length send can drop it.
 */
static inline void dfr_scm_build(struct dfr_msghdr *msg, struct dfr_iovec *iov,
                                 void *cbuf, char *byte, int fd) {
    struct dfr_cmsghdr *cmsg = (struct dfr_cmsghdr *) cbuf;
    char *p = (char *) cbuf;
    unsigned i;

    for (i = 0; i < DFR_CMSG_SPACE; i++) p[i] = 0;

    iov->iov_base = byte;
    iov->iov_len = 1;

    cmsg->cmsg_len = DFR_CMSG_LEN;
    cmsg->cmsg_level = DFR_SOL_SOCKET;
    cmsg->cmsg_type = DFR_SCM_RIGHTS;
    *(int *) (p + 16) = fd;

    msg->msg_name = (void *) 0;
    msg->msg_namelen = 0;
    msg->msg_pad_ = 0;
    msg->msg_iov = iov;
    msg->msg_iovlen = 1;
    msg->msg_control = cbuf;
    msg->msg_controllen = DFR_CMSG_LEN;
    msg->msg_flags = 0;
}

/*
 * Reads the descriptor back out of a control buffer a recvmsg filled, or -1 if
 * the message does not carry exactly one SCM_RIGHTS descriptor.
 *
 * Every rejection here is a refusal to use a descriptor, never a refusal to
 * proceed: the caller falls back to the per-write exec. But it must still be
 * exact, because accepting a malformed message would mean splicing from
 * whatever integer happened to sit at offset 16.
 */
static inline int dfr_scm_extract(const void *cbuf, unsigned long controllen) {
    const struct dfr_cmsghdr *cmsg = (const struct dfr_cmsghdr *) cbuf;
    if (controllen < DFR_CMSG_LEN) return -1;
    if (cmsg->cmsg_len != DFR_CMSG_LEN) return -1;
    if (cmsg->cmsg_level != DFR_SOL_SOCKET) return -1;
    if (cmsg->cmsg_type != DFR_SCM_RIGHTS) return -1;
    return *(const int *) ((const char *) cbuf + 16);
}

#endif
