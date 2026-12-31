#!/usr/bin/env python3
"""Run a command as on a kernel without IPv6 (ipv6.disable=1).

A seccomp filter lets socket(AF_INET6) fail with EAFNOSUPPORT. Exits with 77 if
the filter cannot be installed, e.g., under emulation.
Usage: no_ipv6.py <command> [arguments]
"""
import ctypes
import os
import platform
import struct
import sys

SYS_SOCKET = {"x86_64": 41, "aarch64": 198, "riscv64": 198}.get(platform.machine())
# A 32-bit container on a 64-bit kernel has other syscall numbers
if SYS_SOCKET is None or struct.calcsize("P") != 8:
    sys.exit(77)


def bpf(code, jt, jf, k):
    return struct.pack("HBBI", code, jt, jf, k)


FILTER = (bpf(0x20, 0, 0, 0) +              # load the syscall number
          bpf(0x15, 0, 3, SYS_SOCKET) +
          bpf(0x20, 0, 0, 16) +             # load the first argument
          bpf(0x15, 0, 1, 10) +             # AF_INET6
          bpf(0x06, 0, 0, 0x00050000 | 97) +  # fail with EAFNOSUPPORT
          bpf(0x06, 0, 0, 0x7fff0000))      # allow


class Prog(ctypes.Structure):
    _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.c_char_p)]


libc = ctypes.CDLL(None)
prog = Prog(len(FILTER) // 8, FILTER)
PR_SET_NO_NEW_PRIVS, PR_SET_SECCOMP, SECCOMP_MODE_FILTER = 38, 22, 2
if (libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 or
        libc.prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, ctypes.byref(prog), 0, 0) != 0):
    sys.exit(77)
os.execvp(sys.argv[1], sys.argv[1:])
