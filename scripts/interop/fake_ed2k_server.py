#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""A scripted eD2k server, just enough for an aMule to log in.

Stock aMule 2.3.3 asks its sources only while it is connected to eD2k or
Kad (`CPartFile::Process`, `theApp->IsConnected()`). This accepts the login
(`OP_LOGINREQUEST`) and answers with a message, a status and `OP_IDCHANGE`
giving the client a HighID: its own address. Every search
(`OP_SEARCHREQUEST`) is answered with the one file in `SEARCH_RESULT`.
A source request (`OP_GETSOURCES`, `OP_GETSOURCES_OBFU`) is answered with
the other clients logged in that offered the file (`OP_OFFERFILES`, packed
or not): their HighID and port, and for `_OBFU` the obfuscation settings
and user hash of their login (`OP_FOUNDSOURCES_OBFU`). Everything else is
read and ignored.

With FAKE_LOWID=1 every client gets a LowID instead (1, 2, ...) and the
server coordinates a LowID hole punch as ed2k-server does: `OP_IDCHANGE`
sets `SRV_TCPFLG_LOWID_HOLEPUNCH` (0x20000) and reports the client's IP; a plain keepalive `0x9F`
(`<user hash 16>`) to UDP port + 4 records the client's UDP endpoint; a
LowID source request is answered with LowID sources; and `0x60`
(`<target id 4><udp port 2>`) is answered with a 30-byte `0x61` to both
(`<ip 4><tcp 2><udp 2><hash 16><role 1><peer id 4><peer crypt 1>`, and
with FAKE_INFO_LEN=36, the default, `<own ip 4><own udp 2>`), or
`0x62` (`<target id 4><reason 1>`) when the target is unknown or has no
UDP endpoint.

With FAKE_NATCB=1 it relays a Lugdunum NAT callback instead (eserver
17.15): a client opting in (`CT_SERVER_FLAGS` 0x1000) gets an odd LowID
and the 24-byte `OP_IDCHANGE` with `SRV_TCPFLG_NAT_CALLBACK` (0x1000);
the status ping (`0x96` plain on UDP port + 4, and obfuscated on port +
12) is answered with the server's UDP key for the client's IP, its UDP
obfuscation port (port + 7) and `SRV_UDPFLG_UDPOBFUSCATION`; a server-way
`0xA6` (`<target id 4><requester id 4>`) to that port is forwarded to the
target over TCP as `0x37` (`<seen ip 4><seen udp port 2><requester id
4><crypt 1><user hash 16>`), as Lugdunum was seen to deliver it.

With FAKE_NATCB_QUICK=1 as well, the server's quick path: a forward to a
target whose own `0xA6` came less than 20 s ago (a requester waiting on
its reverse callback) goes to the endpoint that sent it over UDP instead,
as `0xA7` (`OP_NAT_CALLBACKREQUESTED_UDP`, the same body), obfuscated the
server way with the target's key, from the UDP obfuscation port
(ed2k-server and JEmuleServer keep it 20 s).

Usage: fake_ed2k_server.py LISTEN_IP PORT
"""

import hashlib

import os

import socket
import struct
import sys
import threading
import time
import zlib

OP_EDONKEYPROT = 0xE3
OP_PACKEDPROT = 0xD4
OP_OFFERFILES = 0x15
OP_GETSOURCES = 0x19
OP_GETSOURCES_OBFU = 0x23
OP_FOUNDSOURCES = 0x42
OP_FOUNDSOURCES_OBFU = 0x44
CT_SERVER_FLAGS = 0x20
# SRVCAP_SUPPORTCRYPT, _REQUESTCRYPT, _REQUIRECRYPT: bits 0, 1 and 2 of a
# source's obfuscation settings.
SRVCAP_CRYPT = ((0x0200, 0x01), (0x0400, 0x02), (0x0800, 0x04))
OP_LOGINREQUEST = 0x01
OP_SERVERMESSAGE = 0x38
OP_SERVERSTATUS = 0x34
OP_IDCHANGE = 0x40
OP_SEARCHREQUEST = 0x16
OP_HOLEPUNCH_REQUEST = 0x60
OP_HOLEPUNCH_INFO = 0x61
OP_HOLEPUNCH_FAIL = 0x62
OP_NATT_KEEPALIVE = 0x9F
LOWID = os.environ.get("FAKE_LOWID") == "1"
# 30 (0.9.86) or 36 (0.9.88: with the receiver's own UDP endpoint).
INFO_LEN = int(os.environ.get("FAKE_INFO_LEN", "36"))
NATCB = os.environ.get("FAKE_NATCB") == "1"
OP_NAT_CALLBACKREQUEST = 0xA6
OP_NAT_CALLBACKREQUESTED = 0x37
OP_NAT_CALLBACKREQUESTED_UDP = 0xA7
NATCB_QUICK = os.environ.get("FAKE_NATCB_QUICK") == "1"
QUICK_PATH_FOR = 20.0
# A client's last 0xA6: its ID -> (when, the UDP endpoint it came from).
LAST_REQUEST = {}
OP_GLOBSERVSTATREQ = 0x96
OP_GLOBSERVSTATRES = 0x97
SRV_TCPFLG_NAT_CALLBACK = 0x1000
SRVCAP_NAT_CALLBACK = 0x1000
SRV_UDPFLG_UDPOBFUSCATION = 0x0200
OBF_UDP_OFFSET = 7
CRYPT_PING_OFFSET = 12
MAGICVALUE_UDP_SYNC_SERVER = 0x13EF24D5
MAGICVALUE_UDP_SERVERCLIENT = 0xA5
MAGICVALUE_UDP_CLIENTSERVER = 0x6B
NEXT_ID = [1]
SERVER_PORT = [0]
OP_SEARCHRESULT = 0x33
# Old-style tags: type, a one-byte name, the value.
TAGTYPE_STRING = 0x02
TAGTYPE_UINT32 = 0x03
FT_FILENAME = 0x01
FT_FILESIZE = 0x02
FT_SOURCES = 0x15
# (hash, name, size) of the file every search finds.
SEARCH_RESULT = (bytes([0x5E] * 16), "remule interop result.iso", 7_340_032)
# SRV_TCPFLG_COMPRESSION | SRV_TCPFLG_NEWTAGS | SRV_TCPFLG_UNICODE |
# SRV_TCPFLG_LARGEFILES | SRV_TCPFLG_TCPOBFUSCATION (asks for _OBFU sources)
TCP_FLAGS = 0x0001 | 0x0008 | 0x0010 | 0x0100 | 0x0400

# Who is logged in: conn -> {"id", "port", "hash", "crypt", "offered"}.
CLIENTS = {}
LOCK = threading.Lock()


class Rc4:
    def __init__(self, key):
        self.s = list(range(256))
        j = 0
        for i in range(256):
            j = (j + self.s[i] + key[i % len(key)]) & 255
            self.s[i], self.s[j] = self.s[j], self.s[i]
        self.x = self.y = 0

    def crypt(self, data):
        out = bytearray()
        for b in data:
            self.x = (self.x + 1) & 255
            a = self.s[self.x]
            self.y = (self.y + a) & 255
            self.s[self.x], self.s[self.y] = self.s[self.y], a
            out.append(b ^ self.s[(a + self.s[self.x]) & 255])
        return bytes(out)


def server_rc4(base_key, magic, kp):
    return Rc4(hashlib.md5(struct.pack("<I", base_key) + bytes([magic]) + kp).digest())


def udp_key(ip):
    """The server's UDP key for a client IP (any nonzero value per IP)."""
    return struct.unpack("<I", hashlib.md5(b"fake" + socket.inet_aton(ip)).digest()[:4])[0] | 1


def decrypt_from_client(d, key):
    """`DecryptReceivedServer` on the server's side; None when plain."""
    if len(d) <= 8 or d[0] == OP_EDONKEYPROT:
        return None
    r = server_rc4(key, MAGICVALUE_UDP_CLIENTSERVER, d[1:3])
    head = r.crypt(d[3:8])
    if struct.unpack("<I", head[:4])[0] != MAGICVALUE_UDP_SYNC_SERVER:
        return None
    pad = head[4] & 15
    r.crypt(d[8:8 + pad])
    return r.crypt(d[8 + pad:])


def encrypt_to_client(payload, key):
    """`EncryptSendServer` the other way (what a server sends)."""
    marker = os.urandom(1)[0]
    if marker == OP_EDONKEYPROT:
        marker = 0x01
    kp = os.urandom(2)
    r = server_rc4(key, MAGICVALUE_UDP_SERVERCLIENT, kp)
    return bytes([marker]) + kp + r.crypt(struct.pack("<I", MAGICVALUE_UDP_SYNC_SERVER) + b"\0" + payload)


def status(challenge, key, port):
    """OP_GLOBSERVSTATRES, 40 bytes: with the UDP obfuscation port and key."""
    with LOCK:
        users = len(CLIENTS)
    flags = SRV_UDPFLG_UDPOBFUSCATION | 0x01 | 0x08 | 0x10 | 0x20 | 0x100
    body = struct.pack("<IIIIIIII", challenge, users, 1, 1000, 100000, 100000, flags, users)
    body += struct.pack("<HHI", port + OBF_UDP_OFFSET, 0, key)
    return bytes([OP_EDONKEYPROT, OP_GLOBSERVSTATRES]) + body


def nat_callback(d, frm, u):
    """A server-way 0xA6 decrypted: forward it to its target as 0x37, or
    as 0xA7 over UDP on the quick path."""
    target_id, requester_id = d[2:6], d[6:10]
    now = time.monotonic()
    with LOCK:
        LAST_REQUEST[requester_id] = (now, frm)
        quick = LAST_REQUEST.get(target_id) if NATCB_QUICK else None
        target = [(k, c) for k, c in CLIENTS.items() if c["id"] == target_id]
        req = [c for c in CLIENTS.values() if c["id"] == requester_id] or [
            c for c in CLIENTS.values() if c["ip"] == socket.inet_aton(frm[0])]
    if not target or not req:
        print(f"  0xA6 for {target_id.hex()}: no such client", flush=True)
        return
    tconn, _ = target[0]
    r = req[0]
    body = socket.inet_aton(frm[0]) + struct.pack("<H", frm[1]) + requester_id + bytes([r["crypt"]]) + r["hash"]
    if quick and now - quick[0] < QUICK_PATH_FOR:
        to = quick[1]
        u.sendto(encrypt_to_client(bytes([OP_EDONKEYPROT, OP_NAT_CALLBACKREQUESTED_UDP]) + body,
                                   udp_key(to[0])), to)
        print(f"  0xA6 from {frm[0]}:{frm[1]} for {target_id.hex()} -> 0xA7 to {to[0]}:{to[1]}", flush=True)
        return
    tconn.sendall(packet(OP_NAT_CALLBACKREQUESTED, body))
    print(f"  0xA6 from {frm[0]}:{frm[1]} for {target_id.hex()} -> 0x37", flush=True)


def obfuscated_udp(ip, port):
    """The UDP obfuscation port: server-way datagrams from clients."""
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.bind((ip, port + OBF_UDP_OFFSET))
    while True:
        d, frm = u.recvfrom(2048)
        plain = decrypt_from_client(d, udp_key(frm[0]))
        if plain is None:
            print(f"  obfuscated port: {len(d)} bytes from {frm} not decrypted", flush=True)
        elif len(plain) >= 10 and plain[0] == OP_EDONKEYPROT and plain[1] == OP_NAT_CALLBACKREQUEST:
            nat_callback(plain, frm, u)
        elif len(plain) >= 6 and plain[0] == OP_EDONKEYPROT and plain[1] == OP_GLOBSERVSTATREQ:
            u.sendto(encrypt_to_client(status(struct.unpack("<I", plain[2:6])[0], udp_key(frm[0]), port),
                                       udp_key(frm[0])), frm)
        else:
            print(f"  obfuscated port: {plain[:2].hex()} from {frm}", flush=True)


def crypt_pings(ip, port):
    """The obfuscated status ping on port + 12: the challenge is the key."""
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.bind((ip, port + CRYPT_PING_OFFSET))
    while True:
        d, frm = u.recvfrom(2048)
        if len(d) < 4:
            continue
        (challenge,) = struct.unpack("<I", d[:4])
        u.sendto(encrypt_to_client(status(challenge, udp_key(frm[0]), port), challenge), frm)
        print(f"  crypt ping from {frm[0]}:{frm[1]}", flush=True)


def packet(opcode, payload=b""):
    return struct.pack("<BIB", OP_EDONKEYPROT, len(payload) + 1, opcode) + payload


def tag(tagtype, name, value):
    head = struct.pack("<BHB", tagtype, 1, name)
    if tagtype == TAGTYPE_STRING:
        raw = value.encode()
        return head + struct.pack("<H", len(raw)) + raw
    return head + struct.pack("<I", value)


def search_result():
    h, name, size = SEARCH_RESULT
    tags = [
        tag(TAGTYPE_STRING, FT_FILENAME, name),
        tag(TAGTYPE_UINT32, FT_FILESIZE, size),
        tag(TAGTYPE_UINT32, FT_SOURCES, 3),
    ]
    # One file: hash, a source's ID and port, its tags; then "no more".
    entry = h + struct.pack("<IHI", 0x0100007F, 4662, len(tags)) + b"".join(tags)
    return packet(OP_SEARCHRESULT, struct.pack("<I", 1) + entry + b"\x00")


# Sizes of the fixed-size tag types (TAGTYPE_*).
TAG_FIXED = {0x01: 16, 0x03: 4, 0x04: 4, 0x05: 1, 0x08: 2, 0x09: 1, 0x0B: 8}


def read_tags(data, pos, count):
    """Tags old or new style, as {name: value}: integers and strings kept,
    the rest skipped. Returns (tags, the position after them)."""
    tags = {}
    for _ in range(count):
        ttype = data[pos]
        pos += 1
        if ttype & 0x80:
            ttype &= 0x7F
            name = data[pos]
            pos += 1
        else:
            (nlen,) = struct.unpack_from("<H", data, pos)
            pos += 2
            name = data[pos] if nlen == 1 else data[pos:pos + nlen]
            pos += nlen
        if ttype in (0x03, 0x08, 0x09, 0x0B):
            size = TAG_FIXED[ttype]
            tags[name] = int.from_bytes(data[pos:pos + size], "little")
            pos += size
        elif ttype in TAG_FIXED:
            pos += TAG_FIXED[ttype]
        elif ttype == 0x02:
            (slen,) = struct.unpack_from("<H", data, pos)
            tags[name] = data[pos + 2:pos + 2 + slen].decode("utf-8", "replace")
            pos += 2 + slen
        elif 0x11 <= ttype <= 0x20:
            slen = ttype - 0x10
            tags[name] = data[pos:pos + slen].decode("utf-8", "replace")
            pos += slen
        elif ttype == 0x06:
            (bits,) = struct.unpack_from("<H", data, pos)
            pos += 2 + (bits + 7) // 8
        elif ttype == 0x07:
            (blen,) = struct.unpack_from("<I", data, pos)
            pos += 4 + blen
        elif ttype == 0x0A:
            pos += 1 + data[pos]
        else:
            raise ValueError(f"tag type {ttype:#04x}")
    return tags, pos


def login(conn, addr, body):
    """OP_LOGINREQUEST: <hash 16><id 4><port 2><tag count 4><tags>."""
    user_hash = body[1:17]
    (port,) = struct.unpack_from("<H", body, 21)
    (count,) = struct.unpack_from("<I", body, 23)
    try:
        tags, _ = read_tags(body, 27, count)
    except (ValueError, IndexError, struct.error) as e:
        # The login is answered all the same; only the flags are lost.
        print(f"  login tags: {e}", flush=True)
        tags = {}
    flags = tags.get(CT_SERVER_FLAGS, 0)
    crypt = 0
    for cap, bit in SRVCAP_CRYPT:
        if flags & cap:
            crypt |= bit
    with LOCK:
        # A Lugdunum gives a client that opted in an odd LowID.
        callback = NATCB and flags & SRVCAP_NAT_CALLBACK != 0
        if callback and NEXT_ID[0] % 2 == 0:
            NEXT_ID[0] += 1
        lowid = struct.pack("<I", NEXT_ID[0])
        NEXT_ID[0] += 1
        CLIENTS[conn] = {
            # Both modes stand for clients nobody can reach: LowIDs.
            "id": lowid if LOWID or NATCB else socket.inet_aton(addr[0]),
            "ip": socket.inet_aton(addr[0]),
            "udp": None,
            "port": port,
            "hash": user_hash,
            "crypt": crypt,
            "offered": set(),
            "callback": callback,
            "port_seen": addr[1],
        }
    print(f"  login: {user_hash.hex()} port {port} flags {flags:#x}", flush=True)
    return CLIENTS[conn]["id"]


def hole_punch(conn, body):
    """0x60 <target id 4><udp port 2>: a 0x61 to both, or a 0x62 back."""
    target_id = body[1:5]
    with LOCK:
        me = CLIENTS.get(conn)
        found = [(k, c) for k, c in CLIENTS.items() if c["id"] == target_id]
    if me is None:
        return
    if not found or found[0][1]["udp"] is None or me["udp"] is None:
        reason = 1 if not found else 4
        conn.sendall(packet(OP_HOLEPUNCH_FAIL, target_id + bytes([reason])))
        print(f"  -> 0x62 {target_id.hex()} reason {reason}", flush=True)
        return
    tconn, target = found[0]

    def info(peer, to, role):
        ip, udp = peer["udp"]
        body = (socket.inet_aton(ip) + struct.pack("<HH", peer["port"], udp)
                + peer["hash"] + bytes([role]) + peer["id"] + bytes([peer["crypt"]]))
        if INFO_LEN >= 36:
            # 0.9.88: the receiver's own UDP endpoint, as its 0x9F showed it.
            own_ip, own_udp = to["udp"]
            body += socket.inet_aton(own_ip) + struct.pack("<H", own_udp)
        return packet(OP_HOLEPUNCH_INFO, body)

    conn.sendall(info(target, me, 0))
    tconn.sendall(info(me, target, 1))
    print(f"  -> 0x61 {me['udp']} <-> {target['udp']}", flush=True)


def keepalives(ip, port):
    """UDP port + 4: 0x9F <user hash 16> from the session's own IP; the
    plain status ping; a plain 0xA6."""
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.bind((ip, port + 4))
    while True:
        d, frm = u.recvfrom(2048)
        if len(d) >= 6 and d[0] == OP_EDONKEYPROT and d[1] == OP_GLOBSERVSTATREQ:
            # The plain answer carries the key too, as ed2k-server's does.
            u.sendto(status(struct.unpack("<I", d[2:6])[0], udp_key(frm[0]), port), frm)
            print(f"  status ping from {frm[0]}:{frm[1]}", flush=True)
        elif len(d) >= 10 and d[0] == OP_EDONKEYPROT and d[1] == OP_NAT_CALLBACKREQUEST:
            nat_callback(d, frm)
        elif len(d) >= 18 and d[0] == OP_EDONKEYPROT and d[1] == OP_NATT_KEEPALIVE:
            h = d[2:18]
            with LOCK:
                for c in CLIENTS.values():
                    if c["hash"] == h and c["ip"] == socket.inet_aton(frm[0]):
                        if c["udp"] != frm:
                            print(f"  0x9F: {h.hex()} at {frm[0]}:{frm[1]}", flush=True)
                        c["udp"] = frm
        else:
            print(f"  udp {len(d)} bytes from {frm}: {d[:4].hex()}", flush=True)


def offer_files(conn, body):
    """OP_OFFERFILES: <count 4>(<hash 16><id 4><port 2><tag count 4><tags>)[count]."""
    (count,) = struct.unpack_from("<I", body, 1)
    pos = 5
    hashes = []
    for _ in range(count):
        hashes.append(body[pos:pos + 16])
        (ntags,) = struct.unpack_from("<I", body, pos + 22)
        _, pos = read_tags(body, pos + 26, ntags)
    with LOCK:
        if conn in CLIENTS:
            CLIENTS[conn]["offered"].update(hashes)
    print(f"  offered {count} files: {' '.join(h.hex() for h in hashes)}", flush=True)


def found_sources(conn, body, obfu):
    """OP_FOUNDSOURCES(_OBFU): <hash 16><count 1>(<id 4><port 2>[<crypt 1><hash 16>])[count]."""
    file_hash = body[1:17]
    with LOCK:
        others = [c for k, c in CLIENTS.items() if k is not conn and file_hash in c["offered"]]
    others = others[:255]
    entries = b""
    for c in others:
        entries += c["id"] + struct.pack("<H", c["port"])
        if obfu:
            # Bit 7: the user hash follows.
            entries += bytes([c["crypt"] | 0x80]) + c["hash"]
    opcode = OP_FOUNDSOURCES_OBFU if obfu else OP_FOUNDSOURCES
    conn.sendall(packet(opcode, file_hash + bytes([len(others)]) + entries))
    print(f"  -> {len(others)} sources of {file_hash.hex()}", flush=True)


def read_exact(conn, n):
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            return None
        buf += chunk
    return buf


def serve(conn, addr):
    print(f"client {addr[0]}:{addr[1]} connected", flush=True)
    try:
        while True:
            head = read_exact(conn, 5)
            if head is None:
                break
            proto, size = struct.unpack("<BI", head)
            body = read_exact(conn, size)
            if body is None or size == 0:
                break
            opcode = body[0]
            print(f"  <- {proto:#04x}/{opcode:#04x} {size - 1} bytes", flush=True)
            if proto == OP_PACKEDPROT:
                body = bytes([opcode]) + zlib.decompress(body[1:])
                proto = OP_EDONKEYPROT
            if proto == OP_EDONKEYPROT and opcode == OP_LOGINREQUEST:
                given = login(conn, addr, body)
                msg = b"remule interop test server"
                conn.sendall(packet(OP_SERVERMESSAGE, struct.pack("<H", len(msg)) + msg))
                conn.sendall(packet(OP_SERVERSTATUS, struct.pack("<II", 1, 0)))
                # The client's own address as its ID: first octet in the low byte.
                flags = TCP_FLAGS | (0x20000 if LOWID else 0) | (SRV_TCPFLG_NAT_CALLBACK if NATCB else 0)
                idchange = given + struct.pack("<I", flags)
                with LOCK:
                    me = CLIENTS.get(conn, {})
                if me.get("callback"):
                    # The 24-byte form answering an opt-in: <server port><reported
                    # ip><obfuscation port><your port>, the last the TCP port as
                    # seen (no NAT here: the one the login named).
                    idchange += struct.pack("<I", SERVER_PORT[0]) + socket.inet_aton(addr[0])
                    idchange += struct.pack("<II", 0, me["port"])
                elif LOWID:
                    # <aux port 4><reported ip 4><obfuscation port 4>: a LowID
                    # learns its public IP here, as from a real server.
                    idchange += struct.pack("<I", SERVER_PORT[0]) + socket.inet_aton(addr[0]) + struct.pack("<I", 0)
                conn.sendall(packet(OP_IDCHANGE, idchange))
                print(f"  -> ID {given.hex()}", flush=True)
            elif proto == OP_EDONKEYPROT and opcode == OP_HOLEPUNCH_REQUEST:
                hole_punch(conn, body)
            elif proto == OP_EDONKEYPROT and opcode == OP_SEARCHREQUEST:
                conn.sendall(search_result())
                print("  -> 1 search result", flush=True)
            elif proto == OP_EDONKEYPROT and opcode == OP_OFFERFILES:
                offer_files(conn, body)
            elif proto == OP_EDONKEYPROT and opcode in (OP_GETSOURCES, OP_GETSOURCES_OBFU):
                found_sources(conn, body, opcode == OP_GETSOURCES_OBFU)
    except (OSError, ValueError, IndexError, struct.error, zlib.error) as e:
        print(f"  {e}", flush=True)
    finally:
        with LOCK:
            CLIENTS.pop(conn, None)
        conn.close()
        print(f"client {addr[0]}:{addr[1]} gone", flush=True)


def main():
    ip, port = sys.argv[1], int(sys.argv[2])
    SERVER_PORT[0] = port
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((ip, port))
    s.listen(4)
    print(f"listening on {ip}:{port}", flush=True)
    if LOWID or NATCB:
        threading.Thread(target=keepalives, args=(ip, port), daemon=True).start()
    if NATCB:
        threading.Thread(target=obfuscated_udp, args=(ip, port), daemon=True).start()
        threading.Thread(target=crypt_pings, args=(ip, port), daemon=True).start()
    while True:
        conn, addr = s.accept()
        threading.Thread(target=serve, args=(conn, addr), daemon=True).start()


if __name__ == "__main__":
    main()
