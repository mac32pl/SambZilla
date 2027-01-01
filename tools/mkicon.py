# Generuje src/sambzilla.ico (16 kolorow, 32x32 i 16x16) - format czytelny dla Windows 95
import struct
PAL = [(0,0,0),(128,0,0),(0,128,0),(128,128,0),(0,0,128),(128,0,128),(0,128,128),(192,192,192),
       (128,128,128),(255,0,0),(0,255,0),(255,255,0),(0,0,255),(255,0,255),(0,255,255),(255,255,255)]
def draw32():
    T = -1
    g = [[T]*32 for _ in range(32)]
    for y in range(2, 30):
        for x in range(2, 30):
            corner = (x in (2, 29) and y in (2, 29))
            if corner: continue
            edge = x in (2, 29) or y in (2, 29)
            g[y][x] = 0 if edge else 4
    for y in range(3, 29):   # gradient: jasniejsza gora
        for x in range(3, 29):
            if y < 6: g[y][x] = 12
    def arrow(y0, color, right):
        for y in range(y0, y0 + 7):
            d = abs(y - (y0 + 3))
            for x in range(7, 25):
                head = (x >= 19) if right else (x <= 12)
                if head:
                    k = (x - 19) if right else (12 - x)
                    if k <= 3 - d + 2 and d <= 3: g[y][x] = color
                elif d <= 1: g[y][x] = color
    arrow(8, 11, True)
    arrow(18, 10, False)
    return g
def scale(g, n):
    f = len(g) // n
    return [[g[y * f + f // 2][x * f + f // 2] for x in range(n)] for y in range(n)]
def image(g):
    n = len(g)
    hdr = struct.pack('<IiiHHIIiiII', 40, n, n * 2, 1, 4, 0, 0, 0, 0, 16, 0)
    pal = b''.join(struct.pack('BBBB', b, gg, r, 0) for (r, gg, b) in PAL)
    xor = b''
    rowb = ((n * 4 + 31) // 32) * 4
    for y in reversed(range(n)):
        row = bytearray(rowb)
        for x in range(n):
            c = g[y][x] if g[y][x] >= 0 else 0
            row[x // 2] |= (c << 4) if x % 2 == 0 else c
        xor += bytes(row)
    andb = b''
    rowa = ((n + 31) // 32) * 4
    for y in reversed(range(n)):
        row = bytearray(rowa)
        for x in range(n):
            if g[y][x] < 0: row[x // 8] |= 0x80 >> (x % 8)
        andb += bytes(row)
    return hdr + pal + xor + andb
g32 = draw32(); g16 = scale(g32, 16)
imgs = [(32, image(g32)), (16, image(g16))]
out = struct.pack('<HHH', 0, 1, len(imgs))
off = 6 + 16 * len(imgs)
for n, im in imgs:
    out += struct.pack('<BBBBHHII', n, n, 16, 0, 1, 4, len(im), off); off += len(im)
for n, im in imgs: out += im
open('src/sambzilla.ico', 'wb').write(out)
print('ico', len(out))
