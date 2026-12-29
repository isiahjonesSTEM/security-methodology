#!/usr/bin/env python3
"""Start a program without any network but 127.0.0.1, with a function of the Linux kernel. On other systems it only starts it.

  python3 alone.py FILE COMMAND...      writes yes or no into FILE: is the program cut off from the network?
"""
import ctypes
import fcntl
import os
import socket
import struct
import sys


def cut_off():
    libc = ctypes.CDLL(None, use_errno=True)
    uid, gid = os.getuid(), os.getgid()
    if libc.unshare(0x40000000) != 0:                       # a network of its own; needs rights
        if libc.unshare(0x10000000 | 0x40000000) != 0:      # or a user space of its own as well
            return False
        for name, text in (("setgroups", "deny"), ("uid_map", f"{uid} {uid} 1"), ("gid_map", f"{gid} {gid} 1")):
            with open(f"/proc/self/{name}", "w") as fh:
                fh.write(text)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:      # switch 127.0.0.1 on
        row = struct.pack("16sh", b"lo", 0)
        flags = struct.unpack("16sh", fcntl.ioctl(s, 0x8913, row))[1]
        fcntl.ioctl(s, 0x8914, struct.pack("16sh", b"lo", flags | 1))
    return True


done = False
if sys.platform.startswith("linux"):
    try:
        done = cut_off()
    except (OSError, AttributeError):
        done = False
with open(sys.argv[1], "w") as out:
    out.write("yes" if done else "no")
os.execvp(sys.argv[2], sys.argv[2:])
