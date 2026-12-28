/*
 * Just enough of bionic for a host syntax pass over splicehelper.c.
 *
 * splicehelper.c is freestanding aarch64 that gets written into
 * crash_dump64's page cache by patch #1 and executed there. Until now it had
 * NO offline check at all: it is built by build-splice.sh with the NDK, so the
 * first thing that ever read it was the compiler inside CI, and the first
 * thing that ever ran it was the device. A typo in it is a broken helper
 * written into an apex binary.
 *
 * These are declarations, not an implementation. The real artefact is still
 * the NDK build.
 */
#ifndef DFR_SPLICESTUB_H
#define DFR_SPLICESTUB_H

typedef unsigned long size_t;
typedef long ssize_t;
typedef long off64_t;
#define NULL ((void *) 0)

#define AT_FDCWD (-100)
#define O_RDONLY 0
#define SPLICE_F_MOVE 1

#define __NR_openat     56
#define __NR_read       63
#define __NR_write      64
#define __NR_splice     76
#define __NR_sendmsg    211
#define __NR_exit_group 94

#endif
