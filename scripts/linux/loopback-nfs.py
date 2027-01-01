"""A real NFS share of this machine's own, for a check in a test VM: the
kernel's NFS server on 127.0.0.1, exporting one folder, and its client
mounting it. nfs-utils is not needed: what exportfs and mountd would tell the
kernel is written to it here.

Run as root in a virtual machine made for it.
Usage: python3 -I loopback-nfs.py start FOLDER MOUNT
       python3 -I loopback-nfs.py stop MOUNT
"""

import ctypes
import os
import socket
import subprocess
import sys

NFSD = "/proc/fs/nfsd"
EXPIRY = 0x7FFFFFFF
# NFSEXP_INSECURE_PORT, NFSEXP_ASYNC, NFSEXP_NOSUBTREECHECK and NFSEXP_FSID,
# from linux/nfsd/export.h. Root is squashed to nobody by none of them.
FLAGS = 0x0002 | 0x0010 | 0x0400 | 0x2000


def tell(path, text):
    with open(path, "w", encoding="ascii") as f:
        f.write(text + "\n")


def mount(source, target, kind, options=""):
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.mount(source.encode(), target.encode(), kind.encode(), 0, options.encode()) != 0:
        e = ctypes.get_errno()
        raise OSError(e, f"mount {kind} at {target}: {os.strerror(e)}")


def start(folder, point):
    for m in ("nfsd", "nfs", "nfsv4"):
        subprocess.run(["modprobe", m], check=True)
    if not os.path.exists(f"{NFSD}/threads"):
        mount("nfsd", NFSD, "nfsd")
    running = open(f"{NFSD}/threads", encoding="ascii").read().strip() != "0"
    if running:
        flush()
    tell("/proc/net/rpc/auth.unix.ip/channel", f"nfsd 127.0.0.1 {EXPIRY} local")
    tell("/proc/net/rpc/nfsd.export/channel", f"local {folder} {EXPIRY} {FLAGS} 65534 65534 0")
    tell("/proc/net/rpc/nfsd.fh/channel", f"local 1 \\x00000000 {EXPIRY} {folder}")
    if not running:
        # Version 4 alone, which asks for no port mapper.
        tell(f"{NFSD}/versions", "-2 -3 +4 +4.2")
        for name in ("nfsv4gracetime", "nfsv4leasetime"):
            tell(f"{NFSD}/{name}", "10")
        s = socket.create_server(("127.0.0.1", 2049))
        tell(f"{NFSD}/portlist", str(s.fileno()))
        tell(f"{NFSD}/threads", "2")
        s.close()
    mount("127.0.0.1:/", point, "nfs4", "addr=127.0.0.1,clientaddr=127.0.0.1,vers=4.2,soft,timeo=50,retrans=2")


def flush():
    for cache in ("auth.unix.ip", "nfsd.export", "nfsd.fh"):
        tell(f"/proc/net/rpc/{cache}/flush", str(EXPIRY))


def stop(point):
    """Unmount the share and end its export. The server itself stays, with
    nothing to serve, until the machine restarts: ending it while it holds a
    file is a fault in the kernel, seen on Linux 7.0."""
    if os.path.ismount(point):
        subprocess.run(["umount", point], check=True)
    if os.path.exists(f"{NFSD}/unlock_ip"):
        flush()
        tell(f"{NFSD}/unlock_ip", "127.0.0.1")


if __name__ == "__main__":
    if sys.argv[1:2] == ["start"] and len(sys.argv) == 4:
        start(*sys.argv[2:])
    elif sys.argv[1:2] == ["stop"] and len(sys.argv) == 3:
        stop(sys.argv[2])
    else:
        sys.exit(__doc__)
