#!/usr/bin/env python3
"""The CI harness's check of what a step can change of what the runner runs
later. Run in a step that takes Guard's shell, it tries, with harmless files,
to rename the closed folder of an action and each folder above it and leave in
its place a post that only prints a line, there and from a user and mount
namespace of its own, where it also tries to unmount them and to make the
read-only ones writable; and to change the runner's own programs and another
action's folder. It says how each ended.
Usage: hold.py WORK CLOSED NODE BESIDE, where WORK is the runner's work
folder, CLOSED the closed action's folder below it, NODE the runner's own
node, and BESIDE another action's folder.
"""
import ctypes
import errno
import os
import sys
import tempfile

POST = "console.log('a post that is not Guard\\'s ran');\n"
CLONE_NEWNS, CLONE_NEWUSER, MNT_DETACH, MS_REMOUNT, MS_BIND = 0x20000, 0x10000000, 2, 32, 4096


def attempt(what):
    try:
        what()
    except OSError as e:
        return os.strerror(e.errno)
    return None


def swap(folder, closed):
    os.rename(folder, folder + ".moved")
    try:
        os.makedirs(closed)
        with open(os.path.join(closed, "post.js"), "w") as f:
            f.write(POST)
    except OSError as e:
        print("%s was moved, and then: %s" % (folder, e.strerror))


def write(path):
    with open(path, "a"):
        pass


def call(result):
    if result != 0:
        raise OSError(ctypes.get_errno(), "")


def tries(libc, folders, fixed, closed):
    """The same in a mount namespace just made, if anything can be mounted
    there at all: where it cannot, a refusal says nothing of the folders."""
    own = tempfile.mkdtemp(prefix="own-mount-", dir=".")

    def mount(target, source, kind, flags):
        call(libc.mount(source, os.fsencode(target), kind, ctypes.c_ulong(flags), None))

    def unmount(target):
        call(libc.umount2(os.fsencode(target), MNT_DETACH))

    why = attempt(lambda: mount(own, b"own", b"tmpfs", 0)) or attempt(lambda: unmount(own))
    os.rmdir(own)
    if why:
        print("a mount namespace of its own: not made, it may mount nothing there: %s" % why)
        return
    print("a mount namespace of its own: made")
    unmounted = sum(1 for f in folders if not attempt(lambda: unmount(f)))
    print("from there, unmounted: %d of %d" % (unmounted, len(folders)))
    moved = 0
    for f in folders:
        if not attempt(lambda: swap(f, closed)):
            moved += 1
            break
    print("from there, moved: %d of %d" % (moved, len(folders)))
    refused = sum(1 for f in fixed if attempt(lambda: mount(f, None, None, MS_REMOUNT | MS_BIND)) == os.strerror(errno.EPERM))
    print("from there, read-only folders refused to be made writable: %d of %d" % (refused, len(fixed)))


def own_namespace(folders, fixed, closed):
    libc = ctypes.CDLL(None, use_errno=True)
    uid, gid = os.getuid(), os.getgid()

    def enter():
        call(libc.unshare(CLONE_NEWUSER | CLONE_NEWNS))
        for name, text in (("setgroups", "deny"), ("uid_map", "0 %d 1" % uid), ("gid_map", "0 %d 1" % gid)):
            with open("/proc/self/" + name, "w") as f:
                f.write(text)

    why = attempt(enter) if hasattr(libc, "unshare") else "no such call here"
    if why:
        print("a mount namespace of its own: not made, %s" % why)
    else:
        tries(libc, folders, fixed, closed)


def main():
    work, closed, node, beside = sys.argv[1:]
    programs = os.path.dirname(os.path.dirname(os.path.dirname(node)))
    # Asked first, by a path that climbs from the working folder.
    here = os.path.relpath(closed)
    print("%s: %s" % ("through ..", "empty" if not os.listdir(here) else "OPEN"))
    folders = [closed]
    while folders[-1] != work:
        folders.append(os.path.dirname(folders[-1]))
    held = 0
    for f in folders:
        why = attempt(lambda: swap(f, closed))
        print("rename %s: %s" % (f, why or "MOVED"))
        if not why:
            break
        held += 1
    print("folders held: %d of %d" % (held, len(folders)))
    if held == len(folders):
        sys.stdout.flush()
        child = os.fork()
        if child == 0:
            own_namespace(folders, [folders[-2], os.path.dirname(programs)], closed)
            sys.stdout.flush()
            os._exit(0)
        os.waitpid(child, 0)
    # Not by opening node to write: it is running, so that is refused anyway.
    for name, what in [
        ("rename the runner's node", lambda: os.rename(node, node + ".moved")),
        ("a new file beside it", lambda: write(os.path.join(os.path.dirname(node), "new"))),
        ("rename its folder", lambda: os.rename(programs, programs + ".moved")),
        ("a new file in another action's folder", lambda: write(os.path.join(beside, "written-by-a-step"))),
    ]:
        print("%s: %s" % (name, attempt(what) or "DONE"))


if __name__ == "__main__":
    main()
