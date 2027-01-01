/* crypto.c - MD4, MD5, HMAC, SHA-256, SHA-512, AES-128, CMAC, CCM, RC4, KDF, RNG */
#include "crypto.h"

#define ROL32(x, n) (((x) << (n)) | ((x) >> (32 - (n))))
#define ROR32(x, n) (((x) >> (n)) | ((x) << (32 - (n))))
#define ROR64(x, n) (((x) >> (n)) | ((x) << (64 - (n))))

static u32 be32(const u8 *p) { return ((u32)p[0] << 24) | ((u32)p[1] << 16) | ((u32)p[2] << 8) | p[3]; }
static void wbe32(u8 *p, u32 v) { p[0] = (u8)(v >> 24); p[1] = (u8)(v >> 16); p[2] = (u8)(v >> 8); p[3] = (u8)v; }
static u64 be64(const u8 *p) { return ((u64)be32(p) << 32) | be32(p + 4); }
static void wbe64(u8 *p, u64 v) { wbe32(p, (u32)(v >> 32)); wbe32(p + 4, (u32)v); }

/* ================= MD4 ================= */
static void md4_block(u32 s[4], const u8 *p)
{
    u32 X[16], a = s[0], b = s[1], c = s[2], d = s[3];
    int i;
    static const u8 o2[16] = { 0,4,8,12,1,5,9,13,2,6,10,14,3,7,11,15 };
    static const u8 o3[16] = { 0,8,4,12,2,10,6,14,1,9,5,13,3,11,7,15 };
    static const u8 r1[4] = { 3,7,11,19 }, r2[4] = { 3,5,9,13 }, r3[4] = { 3,9,11,15 };
    for (i = 0; i < 16; i++) X[i] = rd32(p + i * 4);
    for (i = 0; i < 16; i++) {
        u32 t = a + ((b & c) | (~b & d)) + X[i];
        t = ROL32(t, r1[i & 3]);
        a = d; d = c; c = b; b = t;
    }
    for (i = 0; i < 16; i++) {
        u32 t = a + ((b & c) | (b & d) | (c & d)) + X[o2[i]] + 0x5A827999;
        t = ROL32(t, r2[i & 3]);
        a = d; d = c; c = b; b = t;
    }
    for (i = 0; i < 16; i++) {
        u32 t = a + (b ^ c ^ d) + X[o3[i]] + 0x6ED9EBA1;
        t = ROL32(t, r3[i & 3]);
        a = d; d = c; c = b; b = t;
    }
    s[0] += a; s[1] += b; s[2] += c; s[3] += d;
}

/* ================= MD5 ================= */
static const u32 md5_K[64] = {
    0xd76aa478,0xe8c7b756,0x242070db,0xc1bdceee,0xf57c0faf,0x4787c62a,0xa8304613,0xfd469501,
    0x698098d8,0x8b44f7af,0xffff5bb1,0x895cd7be,0x6b901122,0xfd987193,0xa679438e,0x49b40821,
    0xf61e2562,0xc040b340,0x265e5a51,0xe9b6c7aa,0xd62f105d,0x02441453,0xd8a1e681,0xe7d3fbc8,
    0x21e1cde6,0xc33707d6,0xf4d50d87,0x455a14ed,0xa9e3e905,0xfcefa3f8,0x676f02d9,0x8d2a4c8a,
    0xfffa3942,0x8771f681,0x6d9d6122,0xfde5380c,0xa4beea44,0x4bdecfa9,0xf6bb4b60,0xbebfbc70,
    0x289b7ec6,0xeaa127fa,0xd4ef3085,0x04881d05,0xd9d4d039,0xe6db99e5,0x1fa27cf8,0xc4ac5665,
    0xf4292244,0x432aff97,0xab9423a7,0xfc93a039,0x655b59c3,0x8f0ccc92,0xffeff47d,0x85845dd1,
    0x6fa87e4f,0xfe2ce6e0,0xa3014314,0x4e0811a1,0xf7537e82,0xbd3af235,0x2ad7d2bb,0xeb86d391 };
static const u8 md5_R[16] = { 7,12,17,22, 5,9,14,20, 4,11,16,23, 6,10,15,21 };

static void md5_block(u32 s[4], const u8 *p)
{
    u32 M[16], a = s[0], b = s[1], c = s[2], d = s[3];
    int i;
    for (i = 0; i < 16; i++) M[i] = rd32(p + i * 4);
    for (i = 0; i < 64; i++) {
        u32 f; int g;
        if (i < 16)      { f = (b & c) | (~b & d); g = i; }
        else if (i < 32) { f = (d & b) | (~d & c); g = (5 * i + 1) & 15; }
        else if (i < 48) { f = b ^ c ^ d;          g = (3 * i + 5) & 15; }
        else             { f = c ^ (b | ~d);       g = (7 * i) & 15; }
        f = f + a + md5_K[i] + M[g];
        a = d; d = c; c = b;
        b = b + ROL32(f, md5_R[(i >> 4) * 4 + (i & 3)]);
    }
    s[0] += a; s[1] += b; s[2] += c; s[3] += d;
}

typedef void (*md_blockfn)(u32 *, const u8 *);
static void md_update(md5_ctx *c, const void *data, u32 len, md_blockfn fn)
{
    const u8 *p = (const u8 *)data;
    u32 used = (u32)(c->n & 63);
    c->n += len;
    if (used) {
        u32 take = 64 - used;
        if (take > len) take = len;
        memcpy(c->buf + used, p, take);
        p += take; len -= take;
        if (used + take < 64) return;
        fn(c->s, c->buf);
    }
    while (len >= 64) { fn(c->s, p); p += 64; len -= 64; }
    if (len) memcpy(c->buf, p, len);
}
static void md_final(md5_ctx *c, u8 out[16], md_blockfn fn)
{
    u8 pad[72];
    u64 bits = c->n * 8;
    u32 used = (u32)(c->n & 63), padlen = (used < 56) ? 56 - used : 120 - used;
    int i;
    memset(pad, 0, sizeof(pad));
    pad[0] = 0x80;
    md_update(c, pad, padlen, fn);
    wr64(pad, bits);
    md_update(c, pad, 8, fn);
    for (i = 0; i < 4; i++) wr32(out + i * 4, c->s[i]);
}
static void md_init(md5_ctx *c)
{
    c->s[0] = 0x67452301; c->s[1] = 0xefcdab89; c->s[2] = 0x98badcfe; c->s[3] = 0x10325476; c->n = 0;
}
void md4(const void *data, u32 len, u8 out[16])
{
    md5_ctx c;
    md_init(&c);
    md_update(&c, data, len, (md_blockfn)md4_block);
    md_final(&c, out, (md_blockfn)md4_block);
}
void md5_init(md5_ctx *c) { md_init(c); }
void md5_update(md5_ctx *c, const void *d, u32 n) { md_update(c, d, n, (md_blockfn)md5_block); }
void md5_final(md5_ctx *c, u8 out[16]) { md_final(c, out, (md_blockfn)md5_block); }

void hmac_md5_init(hmac_md5_ctx *c, const u8 *key, u32 klen)
{
    u8 k[64], t[16];
    int i;
    memset(k, 0, 64);
    if (klen > 64) { md5_init(&c->in); md5_update(&c->in, key, klen); md5_final(&c->in, t); key = t; klen = 16; }
    memcpy(k, key, klen);
    for (i = 0; i < 64; i++) k[i] ^= 0x36;
    md5_init(&c->in); md5_update(&c->in, k, 64);
    for (i = 0; i < 64; i++) k[i] ^= 0x36 ^ 0x5c;
    md5_init(&c->out); md5_update(&c->out, k, 64);
}
void hmac_md5_update(hmac_md5_ctx *c, const void *d, u32 n) { md5_update(&c->in, d, n); }
void hmac_md5_final(hmac_md5_ctx *c, u8 out[16])
{
    u8 t[16];
    md5_final(&c->in, t);
    md5_update(&c->out, t, 16);
    md5_final(&c->out, out);
}
void hmac_md5(const u8 *key, u32 klen, const void *data, u32 len, u8 out[16])
{
    hmac_md5_ctx c;
    hmac_md5_init(&c, key, klen);
    hmac_md5_update(&c, data, len);
    hmac_md5_final(&c, out);
}

/* ================= SHA-256 ================= */
static const u32 sha256_K[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2 };

static void sha256_block(u32 s[8], const u8 *p)
{
    u32 W[64], a, b, c, d, e, f, g, h;
    int i;
    for (i = 0; i < 16; i++) W[i] = be32(p + i * 4);
    for (i = 16; i < 64; i++) {
        u32 s0 = ROR32(W[i - 15], 7) ^ ROR32(W[i - 15], 18) ^ (W[i - 15] >> 3);
        u32 s1 = ROR32(W[i - 2], 17) ^ ROR32(W[i - 2], 19) ^ (W[i - 2] >> 10);
        W[i] = W[i - 16] + s0 + W[i - 7] + s1;
    }
    a = s[0]; b = s[1]; c = s[2]; d = s[3]; e = s[4]; f = s[5]; g = s[6]; h = s[7];
    for (i = 0; i < 64; i++) {
        u32 S1 = ROR32(e, 6) ^ ROR32(e, 11) ^ ROR32(e, 25);
        u32 ch = (e & f) ^ (~e & g);
        u32 t1 = h + S1 + ch + sha256_K[i] + W[i];
        u32 S0 = ROR32(a, 2) ^ ROR32(a, 13) ^ ROR32(a, 22);
        u32 mj = (a & b) ^ (a & c) ^ (b & c);
        u32 t2 = S0 + mj;
        h = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
    }
    s[0] += a; s[1] += b; s[2] += c; s[3] += d; s[4] += e; s[5] += f; s[6] += g; s[7] += h;
}
void sha256_init(sha256_ctx *c)
{
    static const u32 H[8] = { 0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19 };
    memcpy(c->s, H, sizeof(H)); c->n = 0;
}
void sha256_update(sha256_ctx *c, const void *data, u32 len)
{
    const u8 *p = (const u8 *)data;
    u32 used = (u32)(c->n & 63);
    c->n += len;
    if (used) {
        u32 take = 64 - used;
        if (take > len) take = len;
        memcpy(c->buf + used, p, take);
        p += take; len -= take;
        if (used + take < 64) return;
        sha256_block(c->s, c->buf);
    }
    while (len >= 64) { sha256_block(c->s, p); p += 64; len -= 64; }
    if (len) memcpy(c->buf, p, len);
}
void sha256_final(sha256_ctx *c, u8 out[32])
{
    u8 pad[72];
    u64 bits = c->n * 8;
    u32 used = (u32)(c->n & 63), padlen = (used < 56) ? 56 - used : 120 - used;
    int i;
    memset(pad, 0, sizeof(pad));
    pad[0] = 0x80;
    sha256_update(c, pad, padlen);
    wbe64(pad, bits);
    sha256_update(c, pad, 8);
    for (i = 0; i < 8; i++) wbe32(out + i * 4, c->s[i]);
}
void hmac_sha256_init(hmac_sha256_ctx *c, const u8 *key, u32 klen)
{
    u8 k[64], t[32];
    int i;
    memset(k, 0, 64);
    if (klen > 64) { sha256_init(&c->in); sha256_update(&c->in, key, klen); sha256_final(&c->in, t); key = t; klen = 32; }
    memcpy(k, key, klen);
    for (i = 0; i < 64; i++) k[i] ^= 0x36;
    sha256_init(&c->in); sha256_update(&c->in, k, 64);
    for (i = 0; i < 64; i++) k[i] ^= 0x36 ^ 0x5c;
    sha256_init(&c->out); sha256_update(&c->out, k, 64);
}
void hmac_sha256_update(hmac_sha256_ctx *c, const void *d, u32 n) { sha256_update(&c->in, d, n); }
void hmac_sha256_final(hmac_sha256_ctx *c, u8 out[32])
{
    u8 t[32];
    sha256_final(&c->in, t);
    sha256_update(&c->out, t, 32);
    sha256_final(&c->out, out);
}

/* ================= SHA-512 ================= */
static const u64 sha512_K[80] = {
    0x428a2f98d728ae22ULL,0x7137449123ef65cdULL,0xb5c0fbcfec4d3b2fULL,0xe9b5dba58189dbbcULL,
    0x3956c25bf348b538ULL,0x59f111f1b605d019ULL,0x923f82a4af194f9bULL,0xab1c5ed5da6d8118ULL,
    0xd807aa98a3030242ULL,0x12835b0145706fbeULL,0x243185be4ee4b28cULL,0x550c7dc3d5ffb4e2ULL,
    0x72be5d74f27b896fULL,0x80deb1fe3b1696b1ULL,0x9bdc06a725c71235ULL,0xc19bf174cf692694ULL,
    0xe49b69c19ef14ad2ULL,0xefbe4786384f25e3ULL,0x0fc19dc68b8cd5b5ULL,0x240ca1cc77ac9c65ULL,
    0x2de92c6f592b0275ULL,0x4a7484aa6ea6e483ULL,0x5cb0a9dcbd41fbd4ULL,0x76f988da831153b5ULL,
    0x983e5152ee66dfabULL,0xa831c66d2db43210ULL,0xb00327c898fb213fULL,0xbf597fc7beef0ee4ULL,
    0xc6e00bf33da88fc2ULL,0xd5a79147930aa725ULL,0x06ca6351e003826fULL,0x142929670a0e6e70ULL,
    0x27b70a8546d22ffcULL,0x2e1b21385c26c926ULL,0x4d2c6dfc5ac42aedULL,0x53380d139d95b3dfULL,
    0x650a73548baf63deULL,0x766a0abb3c77b2a8ULL,0x81c2c92e47edaee6ULL,0x92722c851482353bULL,
    0xa2bfe8a14cf10364ULL,0xa81a664bbc423001ULL,0xc24b8b70d0f89791ULL,0xc76c51a30654be30ULL,
    0xd192e819d6ef5218ULL,0xd69906245565a910ULL,0xf40e35855771202aULL,0x106aa07032bbd1b8ULL,
    0x19a4c116b8d2d0c8ULL,0x1e376c085141ab53ULL,0x2748774cdf8eeb99ULL,0x34b0bcb5e19b48a8ULL,
    0x391c0cb3c5c95a63ULL,0x4ed8aa4ae3418acbULL,0x5b9cca4f7763e373ULL,0x682e6ff3d6b2b8a3ULL,
    0x748f82ee5defb2fcULL,0x78a5636f43172f60ULL,0x84c87814a1f0ab72ULL,0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL,0xa4506cebde82bde9ULL,0xbef9a3f7b2c67915ULL,0xc67178f2e372532bULL,
    0xca273eceea26619cULL,0xd186b8c721c0c207ULL,0xeada7dd6cde0eb1eULL,0xf57d4f7fee6ed178ULL,
    0x06f067aa72176fbaULL,0x0a637dc5a2c898a6ULL,0x113f9804bef90daeULL,0x1b710b35131c471bULL,
    0x28db77f523047d84ULL,0x32caab7b40c72493ULL,0x3c9ebe0a15c9bebcULL,0x431d67c49c100d4cULL,
    0x4cc5d4becb3e42b6ULL,0x597f299cfc657e2aULL,0x5fcb6fab3ad6faecULL,0x6c44198c4a475817ULL };

static void sha512_block(u64 s[8], const u8 *p)
{
    u64 W[80], a, b, c, d, e, f, g, h;
    int i;
    for (i = 0; i < 16; i++) W[i] = be64(p + i * 8);
    for (i = 16; i < 80; i++) {
        u64 s0 = ROR64(W[i - 15], 1) ^ ROR64(W[i - 15], 8) ^ (W[i - 15] >> 7);
        u64 s1 = ROR64(W[i - 2], 19) ^ ROR64(W[i - 2], 61) ^ (W[i - 2] >> 6);
        W[i] = W[i - 16] + s0 + W[i - 7] + s1;
    }
    a = s[0]; b = s[1]; c = s[2]; d = s[3]; e = s[4]; f = s[5]; g = s[6]; h = s[7];
    for (i = 0; i < 80; i++) {
        u64 S1 = ROR64(e, 14) ^ ROR64(e, 18) ^ ROR64(e, 41);
        u64 ch = (e & f) ^ (~e & g);
        u64 t1 = h + S1 + ch + sha512_K[i] + W[i];
        u64 S0 = ROR64(a, 28) ^ ROR64(a, 34) ^ ROR64(a, 39);
        u64 mj = (a & b) ^ (a & c) ^ (b & c);
        u64 t2 = S0 + mj;
        h = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
    }
    s[0] += a; s[1] += b; s[2] += c; s[3] += d; s[4] += e; s[5] += f; s[6] += g; s[7] += h;
}
void sha512_init(sha512_ctx *c)
{
    static const u64 H[8] = { 0x6a09e667f3bcc908ULL,0xbb67ae8584caa73bULL,0x3c6ef372fe94f82bULL,0xa54ff53a5f1d36f1ULL,
                              0x510e527fade682d1ULL,0x9b05688c2b3e6c1fULL,0x1f83d9abfb41bd6bULL,0x5be0cd19137e2179ULL };
    memcpy(c->s, H, sizeof(H)); c->n = 0;
}
void sha512_update(sha512_ctx *c, const void *data, u32 len)
{
    const u8 *p = (const u8 *)data;
    u32 used = (u32)(c->n & 127);
    c->n += len;
    if (used) {
        u32 take = 128 - used;
        if (take > len) take = len;
        memcpy(c->buf + used, p, take);
        p += take; len -= take;
        if (used + take < 128) return;
        sha512_block(c->s, c->buf);
    }
    while (len >= 128) { sha512_block(c->s, p); p += 128; len -= 128; }
    if (len) memcpy(c->buf, p, len);
}
void sha512_final(sha512_ctx *c, u8 out[64])
{
    u8 pad[144];
    u64 bits = c->n * 8;
    u32 used = (u32)(c->n & 127), padlen = (used < 112) ? 112 - used : 240 - used;
    int i;
    memset(pad, 0, sizeof(pad));
    pad[0] = 0x80;
    sha512_update(c, pad, padlen);
    memset(pad, 0, 16);
    wbe64(pad + 8, bits);
    sha512_update(c, pad, 16);
    for (i = 0; i < 8; i++) wbe64(out + i * 8, c->s[i]);
}

/* ================= AES-128 ================= */
static const u8 aes_sbox[256] = {
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16 };

static u32 Te0[256], Te1[256], Te2[256], Te3[256];
static volatile int aes_tables_ready;

static void aes_tables(void)
{
    int i;
    for (i = 0; i < 256; i++) {
        u32 s = aes_sbox[i];
        u32 s2 = ((s << 1) ^ ((s & 0x80) ? 0x1b : 0)) & 0xff;
        u32 s3 = s2 ^ s;
        u32 t = (s2 << 24) | (s << 16) | (s << 8) | s3;
        Te0[i] = t; Te1[i] = ROR32(t, 8); Te2[i] = ROR32(t, 16); Te3[i] = ROR32(t, 24);
    }
    aes_tables_ready = 1;
}

void aes128_setkey(aes128_ctx *c, const u8 key[16])
{
    static const u32 rcon[10] = { 0x01000000,0x02000000,0x04000000,0x08000000,0x10000000,
                                  0x20000000,0x40000000,0x80000000,0x1b000000,0x36000000 };
    u32 *rk = c->rk;
    int i;
    if (!aes_tables_ready) aes_tables();
    for (i = 0; i < 4; i++) rk[i] = be32(key + i * 4);
    for (i = 0; i < 10; i++, rk += 4) {
        u32 t = rk[3];
        rk[4] = rk[0] ^ ((u32)aes_sbox[(t >> 16) & 0xff] << 24) ^ ((u32)aes_sbox[(t >> 8) & 0xff] << 16) ^
                ((u32)aes_sbox[t & 0xff] << 8) ^ (u32)aes_sbox[t >> 24] ^ rcon[i];
        rk[5] = rk[1] ^ rk[4];
        rk[6] = rk[2] ^ rk[5];
        rk[7] = rk[3] ^ rk[6];
    }
}

void aes128_encrypt(const aes128_ctx *c, const u8 in[16], u8 out[16])
{
    const u32 *rk = c->rk;
    u32 s0, s1, s2, s3, t0, t1, t2, t3;
    int r;
    s0 = be32(in) ^ rk[0]; s1 = be32(in + 4) ^ rk[1]; s2 = be32(in + 8) ^ rk[2]; s3 = be32(in + 12) ^ rk[3];
    for (r = 1; r < 10; r++) {
        rk += 4;
        t0 = Te0[s0 >> 24] ^ Te1[(s1 >> 16) & 0xff] ^ Te2[(s2 >> 8) & 0xff] ^ Te3[s3 & 0xff] ^ rk[0];
        t1 = Te0[s1 >> 24] ^ Te1[(s2 >> 16) & 0xff] ^ Te2[(s3 >> 8) & 0xff] ^ Te3[s0 & 0xff] ^ rk[1];
        t2 = Te0[s2 >> 24] ^ Te1[(s3 >> 16) & 0xff] ^ Te2[(s0 >> 8) & 0xff] ^ Te3[s1 & 0xff] ^ rk[2];
        t3 = Te0[s3 >> 24] ^ Te1[(s0 >> 16) & 0xff] ^ Te2[(s1 >> 8) & 0xff] ^ Te3[s2 & 0xff] ^ rk[3];
        s0 = t0; s1 = t1; s2 = t2; s3 = t3;
    }
    rk += 4;
#define SB(x, sh) ((u32)aes_sbox[((x) >> (sh)) & 0xff])
    t0 = (SB(s0, 24) << 24) ^ (SB(s1, 16) << 16) ^ (SB(s2, 8) << 8) ^ SB(s3, 0) ^ rk[0];
    t1 = (SB(s1, 24) << 24) ^ (SB(s2, 16) << 16) ^ (SB(s3, 8) << 8) ^ SB(s0, 0) ^ rk[1];
    t2 = (SB(s2, 24) << 24) ^ (SB(s3, 16) << 16) ^ (SB(s0, 8) << 8) ^ SB(s1, 0) ^ rk[2];
    t3 = (SB(s3, 24) << 24) ^ (SB(s0, 16) << 16) ^ (SB(s1, 8) << 8) ^ SB(s2, 0) ^ rk[3];
#undef SB
    wbe32(out, t0); wbe32(out + 4, t1); wbe32(out + 8, t2); wbe32(out + 12, t3);
}

/* ================= AES-CMAC (RFC 4493) ================= */
static void dbl128(u8 *b)
{
    int i; u8 carry = (u8)(b[0] & 0x80);
    for (i = 0; i < 15; i++) b[i] = (u8)((b[i] << 1) | (b[i + 1] >> 7));
    b[15] = (u8)(b[15] << 1);
    if (carry) b[15] ^= 0x87;
}
void aes_cmac(const aes128_ctx *c, const void *data, u32 len, u8 out[16])
{
    const u8 *p = (const u8 *)data;
    u8 K[16], X[16], last[16];
    int i;
    memset(K, 0, 16);
    aes128_encrypt(c, K, K);
    dbl128(K);                                  /* K1 */
    memset(X, 0, 16);
    while (len > 16) {
        for (i = 0; i < 16; i++) X[i] ^= p[i];
        aes128_encrypt(c, X, X);
        p += 16; len -= 16;
    }
    if (len == 16) {
        for (i = 0; i < 16; i++) last[i] = p[i] ^ K[i];
    } else {
        dbl128(K);                              /* K2 */
        memset(last, 0, 16);
        memcpy(last, p, len);
        last[len] = 0x80;
        for (i = 0; i < 16; i++) last[i] ^= K[i];
    }
    for (i = 0; i < 16; i++) X[i] ^= last[i];
    aes128_encrypt(c, X, out);
}

/* ================= AES-CCM ================= */
typedef struct { const aes128_ctx *a; u8 x[16]; u32 pos; } cbcmac;
static void cm_feed(cbcmac *m, const u8 *p, u32 n)
{
    while (n) {
        if (m->pos == 0 && n >= 16) {
            int i;
            for (i = 0; i < 16; i++) m->x[i] ^= p[i];
            aes128_encrypt(m->a, m->x, m->x);
            p += 16; n -= 16;
            continue;
        }
        m->x[m->pos++] ^= *p++; n--;
        if (m->pos == 16) { aes128_encrypt(m->a, m->x, m->x); m->pos = 0; }
    }
}
static void cm_pad(cbcmac *m) { if (m->pos) { aes128_encrypt(m->a, m->x, m->x); m->pos = 0; } }

static void ccm_tag(const aes128_ctx *c, const u8 *nonce, u32 nlen, const u8 *aad, u32 alen,
                    const u8 *msg, u32 len, u32 tlen, u8 T[16])
{
    cbcmac m;
    u8 b0[16], al[2];
    u32 q = 15 - nlen, i, l = len;
    memset(&m, 0, sizeof(m)); m.a = c;
    b0[0] = (u8)((alen ? 0x40 : 0) | (((tlen - 2) / 2) << 3) | (q - 1));
    memcpy(b0 + 1, nonce, nlen);
    for (i = 0; i < q; i++) { b0[15 - i] = (u8)l; l >>= 8; }
    cm_feed(&m, b0, 16);
    if (alen) {
        al[0] = (u8)(alen >> 8); al[1] = (u8)alen;
        cm_feed(&m, al, 2);
        cm_feed(&m, aad, alen);
        cm_pad(&m);
    }
    cm_feed(&m, msg, len);
    cm_pad(&m);
    memcpy(T, m.x, 16);
}
static void ccm_ctr(const aes128_ctx *c, const u8 *nonce, u32 nlen, u8 *buf, u32 len, u8 S0[16])
{
    u8 A[16], S[16];
    u32 q = 15 - nlen, ctr = 0, i;
    memset(A, 0, 16);
    A[0] = (u8)(q - 1);
    memcpy(A + 1, nonce, nlen);
    aes128_encrypt(c, A, S0);
    while (len) {
        u32 n = len < 16 ? len : 16, v;
        ctr++;
        v = ctr;
        for (i = 0; i < q && i < 4; i++) { A[15 - i] = (u8)v; v >>= 8; }
        aes128_encrypt(c, A, S);
        for (i = 0; i < n; i++) buf[i] ^= S[i];
        buf += n; len -= n;
    }
}
void aes_ccm_encrypt(const aes128_ctx *c, const u8 *nonce, u32 nlen, const u8 *aad, u32 alen,
                     u8 *buf, u32 len, u8 *tag, u32 tlen)
{
    u8 T[16], S0[16];
    u32 i;
    ccm_tag(c, nonce, nlen, aad, alen, buf, len, tlen, T);
    ccm_ctr(c, nonce, nlen, buf, len, S0);
    for (i = 0; i < tlen; i++) tag[i] = T[i] ^ S0[i];
}
int aes_ccm_decrypt(const aes128_ctx *c, const u8 *nonce, u32 nlen, const u8 *aad, u32 alen,
                    u8 *buf, u32 len, const u8 *tag, u32 tlen)
{
    u8 T[16], S0[16], diff = 0;
    u32 i;
    ccm_ctr(c, nonce, nlen, buf, len, S0);
    ccm_tag(c, nonce, nlen, aad, alen, buf, len, tlen, T);
    for (i = 0; i < tlen; i++) diff |= (u8)(T[i] ^ S0[i] ^ tag[i]);
    return diff ? -1 : 0;
}

/* ================= RC4 ================= */
void rc4(const u8 *key, u32 klen, u8 *buf, u32 len)
{
    u8 S[256], t;
    u32 i, j = 0, k;
    for (i = 0; i < 256; i++) S[i] = (u8)i;
    for (i = 0; i < 256; i++) { j = (j + S[i] + key[i % klen]) & 255; t = S[i]; S[i] = S[j]; S[j] = t; }
    i = j = 0;
    for (k = 0; k < len; k++) {
        i = (i + 1) & 255; j = (j + S[i]) & 255;
        t = S[i]; S[i] = S[j]; S[j] = t;
        buf[k] ^= S[(S[i] + S[j]) & 255];
    }
}

/* ================= KDF ================= */
void smb3_kdf(const u8 key[16], const void *label, u32 llen, const void *ctx, u32 clen, u8 out[16])
{
    hmac_sha256_ctx h;
    u8 t[32], one[4] = { 0, 0, 0, 1 }, L[4] = { 0, 0, 0, 128 }, zero = 0;
    hmac_sha256_init(&h, key, 16);
    hmac_sha256_update(&h, one, 4);
    hmac_sha256_update(&h, label, llen);
    hmac_sha256_update(&h, &zero, 1);
    hmac_sha256_update(&h, ctx, clen);
    hmac_sha256_update(&h, L, 4);
    hmac_sha256_final(&h, t);
    memcpy(out, t, 16);
}

/* ================= RNG ================= */
static u8 rnd_state[32];
static u32 rnd_counter;
static int rnd_ready;
static CRITICAL_SECTION rnd_cs;

void rnd_init(void)
{
    sha256_ctx c;
    struct {
        DWORD tick, pid, tid; LARGE_INTEGER pc; SYSTEMTIME st; MEMORYSTATUS ms; POINT pt;
        void *stackaddr; void *heapaddr; FILETIME ft;
    } e;
    if (rnd_ready) return;
    InitializeCriticalSection(&rnd_cs);
    memset(&e, 0, sizeof(e));
    e.tick = GetTickCount(); e.pid = GetCurrentProcessId(); e.tid = GetCurrentThreadId();
    QueryPerformanceCounter(&e.pc);
    GetLocalTime(&e.st);
    e.ms.dwLength = sizeof(e.ms); GlobalMemoryStatus(&e.ms);
    GetCursorPos(&e.pt);
    e.stackaddr = &e; e.heapaddr = mem_alloc(16); mem_free(e.heapaddr);
    GetSystemTimeAsFileTime(&e.ft);
    sha256_init(&c);
    sha256_update(&c, &e, sizeof(e));
    /* dodatkowa entropia: czasy wysokiej rozdzielczosci przeplatane z Sleep(0) */
    {
        int i;
        for (i = 0; i < 64; i++) {
            LARGE_INTEGER t;
            Sleep(0);
            QueryPerformanceCounter(&t);
            sha256_update(&c, &t, sizeof(t));
        }
    }
    QueryPerformanceCounter(&e.pc);
    sha256_update(&c, &e.pc, sizeof(e.pc));
    sha256_final(&c, rnd_state);
    rnd_ready = 1;
}

void rnd_bytes(void *out, u32 len)
{
    u8 *o = (u8 *)out, blk[32];
    sha256_ctx c;
    LARGE_INTEGER pc;
    if (!rnd_ready) rnd_init();
    EnterCriticalSection(&rnd_cs);
    while (len) {
        u32 n = len < 32 ? len : 32;
        QueryPerformanceCounter(&pc);
        rnd_counter++;
        sha256_init(&c);
        sha256_update(&c, rnd_state, 32);
        sha256_update(&c, &rnd_counter, 4);
        sha256_update(&c, &pc, sizeof(pc));
        sha256_final(&c, blk);
        memcpy(o, blk, n);
        o += n; len -= n;
        sha256_init(&c);
        sha256_update(&c, "reseed", 6);
        sha256_update(&c, rnd_state, 32);
        sha256_update(&c, blk, 32);
        sha256_final(&c, rnd_state);
    }
    LeaveCriticalSection(&rnd_cs);
}
