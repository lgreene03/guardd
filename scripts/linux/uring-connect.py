#!/usr/bin/env python3
"""A stand-in for outside-check.sh's io_uring case: a Unix stream connection
made through io_uring rather than connect(2), with the raw system calls, so
nothing is downloaded. The connection goes through __sys_connect_file and
its security hook as connect(2)'s does (io_uring/net.c, io_connect).

usage: uring-connect.py SOCKET [async]
    async asks for the connection on one of io_uring's own worker threads
    (IOSQE_ASYNC), which the kernel makes with create_io_thread.

It prints what the connection gave and exits 0 if it was made, 1 if it was
refused with EPERM, 2 if anything else went wrong, and 3 if io_uring could
not be set up here at all, as where kernel.io_uring_disabled says so.

Every number is Linux 6.8's: io_uring_setup and io_uring_enter are 425 and
426 in the shared system call table (include/uapi/asm-generic/unistd.h);
the layouts and constants are include/uapi/linux/io_uring.h's.
"""

import ctypes
import errno
import mmap
import os
import socket
import struct
import sys

SYS_IO_URING_SETUP = 425
SYS_IO_URING_ENTER = 426
IORING_OP_CONNECT = 16
IOSQE_ASYNC = 1 << 4
IORING_ENTER_GETEVENTS = 1
IORING_OFF_SQ_RING = 0
IORING_OFF_CQ_RING = 0x8000000
IORING_OFF_SQES = 0x10000000
SQE_SIZE = 64
CQE_SIZE = 16

LIBC = ctypes.CDLL(None, use_errno=True)
LIBC.syscall.restype = ctypes.c_long


def sys_call(*args):
    r = LIBC.syscall(*[ctypes.c_long(a) if isinstance(a, int) else a for a in args])
    if r < 0:
        e = ctypes.get_errno()
        raise OSError(e, os.strerror(e))
    return r


def main(argv):
    if len(argv) not in (2, 3) or (len(argv) == 3 and argv[2] != "async"):
        print(__doc__.strip(), file=sys.stderr)
        return 2
    path = argv[1].encode()
    flags = IOSQE_ASYNC if len(argv) == 3 else 0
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
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    # struct sockaddr_un: the family, then the path and its NUL.
    addr = ctypes.create_string_buffer(struct.pack("H", socket.AF_UNIX) + path + b"\0", 110)
    addr_len = 2 + len(path) + 1
    tail = struct.unpack_from("I", sq_ring, sq_tail)[0]
    index = tail & struct.unpack_from("I", sq_ring, sq_mask)[0]
    # One submission: the operation, its flags, the socket, the address's
    # length in addr2 and the address in addr (io_connect_prep).
    sqe = bytearray(SQE_SIZE)
    struct.pack_into("BBHi", sqe, 0, IORING_OP_CONNECT, flags, 0, sock.fileno())
    struct.pack_into("Q", sqe, 8, addr_len)
    struct.pack_into("Q", sqe, 16, ctypes.addressof(addr))
    struct.pack_into("Q", sqe, 32, 0x6775617264)
    sqes[index * SQE_SIZE:(index + 1) * SQE_SIZE] = bytes(sqe)
    struct.pack_into("I", sq_ring, sq_array + 4 * index, index)
    struct.pack_into("I", sq_ring, sq_tail, tail + 1)
    sys_call(SYS_IO_URING_ENTER, ring_fd, 1, 1, IORING_ENTER_GETEVENTS, 0, 0)
    head = struct.unpack_from("I", cq_ring, cq_head)[0]
    if head == struct.unpack_from("I", cq_ring, cq_tail)[0]:
        print("no completion")
        return 2
    at = cq_cqes + CQE_SIZE * (head & struct.unpack_from("I", cq_ring, cq_mask)[0])
    _, res, _ = struct.unpack_from("QiI", cq_ring, at)
    struct.pack_into("I", cq_ring, cq_head, head + 1)
    how = "on an io_uring worker thread" if flags else "through io_uring"
    if res == 0:
        print("connected to %s %s" % (argv[1], how))
        return 0
    print("refused %s: %s: %s" % (how, argv[1], os.strerror(-res)))
    return 1 if -res == errno.EPERM else 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
