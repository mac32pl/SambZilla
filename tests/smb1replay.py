"""smb1replay.py - minimalny klient SMB1 (dialekt NT LM 0.12, bez Unicode) do testow bramki SambZilla.
Odtwarza sekwencje zadan zaobserwowana u Windows 98. Uzycie: py -3 smb1replay.py [host] [port] [udzial]
"""
import socket, struct, sys, time

HOST = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 1139
SHARE = sys.argv[3] if len(sys.argv) > 3 else "DANE"

s = socket.create_connection((HOST, PORT), timeout=90)
mid = 0
tid = 0
uid = 0

def nb_send(data, typ=0):
    s.sendall(struct.pack(">BBH", typ, (len(data) >> 16) & 1, len(data) & 0xFFFF) + data)

def nb_recv():
    h = b""
    while len(h) < 4:
        c = s.recv(4 - len(h))
        if not c: raise EOFError("rozlaczono")
        h += c
    n = ((h[1] & 1) << 16) | (h[2] << 8) | h[3]
    d = b""
    while len(d) < n:
        c = s.recv(n - len(d))
        if not c: raise EOFError("rozlaczono")
        d += c
    return h[0], d

def smb(cmd, words=b"", data=b"", name=""):
    global mid
    mid += 1
    hdr = b"\xffSMB" + bytes([cmd]) + b"\0" * 4 + b"\x08" + struct.pack("<H", 0x0001) + b"\0" * 12 + struct.pack("<HHHH", tid, 0x1234, uid, mid)
    pkt = hdr + bytes([len(words) // 2]) + words + struct.pack("<H", len(data)) + data
    t0 = time.time()
    nb_send(pkt)
    typ, r = nb_recv()
    dt = time.time() - t0
    cls, code = r[5], struct.unpack("<H", r[7:9])[0]
    wc = r[32]
    w = r[33:33 + 2 * wc]
    bc = struct.unpack("<H", r[33 + 2 * wc:35 + 2 * wc])[0]
    b = r[35 + 2 * wc:35 + 2 * wc + bc]
    print("%-28s cmd 0x%02x -> %d/%d  wc %d bc %d  %.2fs" % (name or "", cmd, cls, code, wc, bc, dt))
    if dt > 5: print("   !!! WOLNA ODPOWIEDZ")
    return r, cls, code, w, b

def trans2(sub, params, data=b"", name=""):
    # parametry/dane umieszczone za naglowkiem: offset = 32 + 1 + 2*15 + 2 + pad
    base = 32 + 1 + 30 + 2
    pad1 = (4 - (base + 1) % 4) % 4          # 1 bajt nazwy (pusty NUL)
    poff = base + 1 + pad1
    doff = poff + len(params)
    pad2 = (4 - doff % 4) % 4
    doff += pad2
    words = struct.pack("<HHHHBBHIHHHHHBBH", len(params), len(data), 10, 16384, 0, 0, 0, 0, 0,
                        len(params), poff, len(data), doff if data else 0, 1, 0, sub)
    body = b"\0" + b"\0" * pad1 + params + b"\0" * pad2 + data
    r, cls, code, w, b = smb(0x32, words, body, name)
    if cls == 0 and len(w) >= 20:
        pc, po = struct.unpack("<HH", w[6:10])
        dc, do = struct.unpack("<HH", w[12:16])
        return cls, code, r[po:po + pc], r[do:do + dc]
    return cls, code, b"", b""

def find_first(pattern, level=0x104):
    p = struct.pack("<HHHHI", 0x16, 100, 0x06, level, 0) + pattern.encode("cp437") + b"\0"
    cls, code, par, dat = trans2(1, p, name="FIND_FIRST2 " + pattern)
    if cls == 0:
        sid, cnt, eos = struct.unpack("<HHH", par[:6])
        names = []
        off = 0
        for i in range(cnt):
            nxt, = struct.unpack("<I", dat[off:off + 4])
            nl, = struct.unpack("<I", dat[off + 60:off + 64])
            names.append(dat[off + 94:off + 94 + nl].decode("cp437"))
            if not nxt: break
            off += nxt
        print("   sid %d, %d wpisow, koniec=%d: %s" % (sid, cnt, eos, names))
        return sid, eos
    return None, 1

def qinfo(path):
    r = smb(0x08, b"", b"\x04" + path.encode("cp437") + b"\0", "QUERY_INFO '%s'" % path)
    if r[1] == 0: print("   attr 0x%02x utime %d size %d" % struct.unpack("<HII", r[3][:10]))
    return r

# --- sesja
nb_send(b"\x20" + b"CKFDENECFDEFFCFGEFFCCACACACACACA\0" + b"\x20" + b"EIDEFCDCFDDFCACACACACACACACACACA\0", 0x81)
print("sesja NetBIOS:", hex(nb_recv()[0]))
dial = b"".join(b"\x02" + d + b"\0" for d in [b"PC NETWORK PROGRAM 1.0", b"MICROSOFT NETWORKS 3.0", b"DOS LM1.2X002", b"DOS LANMAN2.1", b"Windows for Workgroups 3.1a", b"NT LM 0.12"])
smb(0x72, b"", dial, "NEGOTIATE")
ss = struct.pack("<BBHHHHIHHII", 0xFF, 0, 0, 4356, 10, 0, 0, 24, 0, 0, 0) + struct.pack("<H", 0)
r, cls, code, w, b = smb(0x73, ss[:26], b"\0" * 24 + b"USER\0WORKGROUP\0Windows 4.0\0\0", "SESSION_SETUP")
uid = struct.unpack("<H", r[28:30])[0]
tc = struct.pack("<BBHHH", 0xFF, 0, 0, 0, 1)
r, cls, code, w, b = smb(0x75, tc, b"\0" + ("\\\\SAMBZILLA\\" + SHARE).encode() + b"\0?????\0", "TREE_CONNECT")
tid = struct.unpack("<H", r[24:26])[0]

# --- sekwencja z Win98 (Eksplorator, otwarcie plik_ae.txt)
qinfo("")
qinfo("")
qinfo("\\DESKTOP.INI")
sid, eos = find_first("\\*.*")
if sid and not eos:
    trans2(2, struct.pack("<HHHIH", sid, 100, 0x104, 0, 0x06) + b"\0", name="FIND_NEXT2")
if sid: smb(0x34, struct.pack("<H", sid), b"", "FIND_CLOSE2")
sid, eos = find_first("\\PLIK_AE.TXT")
if sid: smb(0x34, struct.pack("<H", sid), b"", "FIND_CLOSE2")
qinfo("\\PLIK_AE.TXT")
qinfo("")
qinfo("")
print("koniec")
