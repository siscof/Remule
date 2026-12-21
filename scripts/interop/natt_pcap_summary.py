#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Summarise a pcap of the NAT-T interop test: per direction between the
two clients, how many datagrams were plain NAT-T frames (0xB2 0x01, and
which carrier: uTP or QUIC, by the byte after the frame header), key
frames (0xB2 0xFF), CAPS frames, and the rest: obfuscated, or a plain
eD2k datagram (an obfuscated one's first byte is random, so the two are
not told apart).

Usage: natt_pcap_summary.py FILE.pcap IP_A IP_B
"""

import collections
import socket
import struct
import sys


def packets(path):
    with open(path, "rb") as f:
        head = f.read(24)
        magic = struct.unpack("<I", head[:4])[0]
        end = "<" if magic in (0xA1B2C3D4, 0xA1B23C4D) else ">"
        (link,) = struct.unpack(end + "I", head[20:24])
        while True:
            h = f.read(16)
            if len(h) < 16:
                return
            _, _, incl, _ = struct.unpack(end + "IIII", h)
            d = f.read(incl)
            off = {1: 14, 113: 16, 276: 20}.get(link)
            if off is None:
                continue
            ip = d[off:]
            if not ip or ip[0] >> 4 != 4 or ip[9] != 17:
                continue
            ihl = (ip[0] & 15) * 4
            src, dst = socket.inet_ntoa(ip[12:16]), socket.inet_ntoa(ip[16:20])
            sport, dport = struct.unpack("!HH", ip[ihl:ihl + 4])
            yield src, sport, dst, dport, ip[ihl + 8:]


def kind(p):
    # Only the NAT-T frame headers are told apart: an obfuscated datagram's
    # first byte is random, so 0xC5/0xE3 cannot mark a plain one.
    if len(p) >= 2 and p[0] == 0xB2 and p[1] == 0x01:
        return "NAT-T frame, plain"
    if len(p) >= 2 and p[0] == 0xB2 and p[1] == 0xFF:
        return "key frame, plain"
    if len(p) >= 2 and p[0] == 0xB2 and p[1] in (0x02, 0x03, 0x04):
        return f"0xB2 {p[1]:#04x} (CAPS or failure), plain"
    return "other (obfuscated, or a plain eD2k datagram)"


def main():
    path, a, b = sys.argv[1], sys.argv[2], sys.argv[3]
    count = collections.Counter()
    for src, sport, dst, dport, payload in packets(path):
        if {src, dst} != {a, b}:
            continue
        count[(f"{src}:{sport} -> {dst}:{dport}", kind(payload))] += 1
    for (way, k), n in sorted(count.items()):
        print(f"{n:6} {way} {k}")


if __name__ == "__main__":
    main()
