#!/usr/bin/env python3
"""A stand-in for outside-check.sh's bulk cases: files removed through
io_uring rather than unlink(2), one after another, with the raw system
calls, so nothing is downloaded. Each removal goes through do_unlinkat and
vfs_unlink, so security_inode_unlink, as unlinkat(2)'s does
(io_uring/fs.c, io_unlinkat; fs/namei.c), Linux 6.8 and 7.0, unverified on
a running kernel until the check has run.

usage: uring-unlink.py PATH...

It removes each PATH in turn and stops at the first refused, printing
"removed N" and, where one was refused, "refused at K: ERROR", K counting
from 1. It exits 0 if every one was removed, 1 if one was refused with
EPERM, 2 if anything else went wrong, and 3 if io_uring could not be set
up here at all, as where kernel.io_uring_disabled says so.

Every number is Linux 6.8's: io_uring_setup and io_uring_enter are 425 and
426 in the shared system call table (include/uapi/asm-generic/unistd.h);
the layouts and constants are include/uapi/linux/io_uring.h's,
IORING_OP_UNLINKAT 36, its flags in the submission at byte 28
(unlink_flags), its folder in fd.
"""

import ctypes
import errno
import mmap
import os
import struct
import sys

SYS_IO_URING_SETUP = 425
SYS_IO_URING_ENTER = 426
IORING_OP_UNLINKAT = 36
IORING_ENTER_GETEVENTS = 1
IORING_OFF_SQ_RING = 0
IORING_OFF_CQ_RING = 0x8000000
IORING_OFF_SQES = 0x10000000
SQE_SIZE = 64
CQE_SIZE = 16
AT_FDCWD = -100

LIBC = ctypes.CDLL(None, use_errno=True)
LIBC.syscall.restype = ctypes.c_long


def sys_call(*args):
    r = LIBC.syscall(*[ctypes.c_long(a) if isinstance(a, int) else a for a in args])
    if r < 0:
        e = ctypes.get_errno()
        raise OSError(e, os.strerror(e))
    return r


def main(argv):
    if len(argv) < 2:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    # struct io_uring_params: ten words, then the two rings' offsets.
    params = ctypes.create_string_buffer(120)
    try:
        ring_fd = sys_call(SYS_IO_URING_SETUP, 1, params)
    except OSError as e:
        print("io_uring could not be set up: %s" % e)
        return 3
    p = struct.unpack_from("10I", params.raw, 0)
    sq_entries, cq_entries = p[0], p[1]
    sq_head, sq_tail, sq_mask, _, _, _, sq_array = struct.unpack_from("7I", params.raw, 40)
    cq_head, cq_tail, cq_mask, _, _, cq_cqes = struct.unpack_from("6I", params.raw, 80)
    sq_ring = mmap.mmap(ring_fd, sq_array + 4 * sq_entries, mmap.MAP_SHARED, mmap.PROT_READ | mmap.PROT_WRITE, offset=IORING_OFF_SQ_RING)
    cq_ring = mmap.mmap(ring_fd, cq_cqes + CQE_SIZE * cq_entries, mmap.MAP_SHARED, mmap.PROT_READ | mmap.PROT_WRITE, offset=IORING_OFF_CQ_RING)
    sqes = mmap.mmap(ring_fd, SQE_SIZE * sq_entries, mmap.MAP_SHARED, mmap.PROT_READ | mmap.PROT_WRITE, offset=IORING_OFF_SQES)
    removed = 0
    for k, name in enumerate(argv[1:], start=1):
        path = ctypes.create_string_buffer(os.fsencode(name) + b"\0")
        tail = struct.unpack_from("I", sq_ring, sq_tail)[0]
        index = tail & struct.unpack_from("I", sq_ring, sq_mask)[0]
        # One submission: the operation, the folder, the path in addr, and
        # the flags, none (io_unlinkat_prep).
        sqe = bytearray(SQE_SIZE)
        struct.pack_into("BBHi", sqe, 0, IORING_OP_UNLINKAT, 0, 0, AT_FDCWD)
        struct.pack_into("Q", sqe, 16, ctypes.addressof(path))
        struct.pack_into("I", sqe, 28, 0)
        struct.pack_into("Q", sqe, 32, k)
        sqes[index * SQE_SIZE:(index + 1) * SQE_SIZE] = bytes(sqe)
        struct.pack_into("I", sq_ring, sq_array + 4 * index, index)
        struct.pack_into("I", sq_ring, sq_tail, tail + 1)
        sys_call(SYS_IO_URING_ENTER, ring_fd, 1, 1, IORING_ENTER_GETEVENTS, 0, 0)
        head = struct.unpack_from("I", cq_ring, cq_head)[0]
        if head == struct.unpack_from("I", cq_ring, cq_tail)[0]:
            print("removed %d" % removed)
            print("no completion at %d" % k)
            return 2
        at = cq_cqes + CQE_SIZE * (head & struct.unpack_from("I", cq_ring, cq_mask)[0])
        _, res, _ = struct.unpack_from("QiI", cq_ring, at)
        struct.pack_into("I", cq_ring, cq_head, head + 1)
        if res < 0:
            print("removed %d" % removed)
            print("refused at %d: %s" % (k, os.strerror(-res)))
            return 1 if -res == errno.EPERM else 2
        removed += 1
    print("removed %d" % removed)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
