#!/usr/bin/env python3
"""The CI harness's check of a step whose work folder is inside the runner's
own: what it can write there, and that it can write nothing beside it. Each
try makes one empty file, removed again.
Usage: writable.py WORK NODE BESIDE, run in the workspace, where WORK is the
runner's work folder, NODE the runner's own node, and BESIDE another action's
folder.
"""
import os
import sys


def write(folder):
    path = os.path.join(folder, "written-by-a-step")
    try:
        with open(path, "w"):
            pass
        os.unlink(path)
    except OSError as e:
        return e.strerror
    return "written"


work, node, beside = sys.argv[1:]
runner = os.path.dirname(work)
for name, folder in [
    ("the work folder", work),
    ("the workspace", os.getcwd()),
    ("beside the work folder", runner),
    ("the runner's bin", os.path.join(runner, "bin")),
    ("beside the runner's node", os.path.dirname(node)),
    ("another action's folder", beside),
]:
    print("%s: %s" % (name, write(folder)))
