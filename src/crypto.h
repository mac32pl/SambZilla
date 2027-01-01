/* crypto.h - kryptografia potrzebna dla NTLMv2 i SMB 2/3 */
#ifndef CRYPTO_H
#define CRYPTO_H
#include "rt.h"

/* MD4 / MD5 */
typedef struct { u32 s[4]; u64 n; u8 buf[64]; } md5_ctx;
void md4(const void *data, u32 len, u8 out[16]);
void md5_init(md5_ctx *c);
void md5_update(md5_ctx *c, const void *data, u32 len);
void md5_final(md5_ctx *c, u8 out[16]);

typedef struct { md5_ctx in; md5_ctx out; } hmac_md5_ctx;
void hmac_md5_init(hmac_md5_ctx *c, const u8 *key, u32 klen);
void hmac_md5_update(hmac_md5_ctx *c, const void *data, u32 len);
void hmac_md5_final(hmac_md5_ctx *c, u8 out[16]);
void hmac_md5(const u8 *key, u32 klen, const void *data, u32 len, u8 out[16]);

/* SHA-256 */
typedef struct { u32 s[8]; u64 n; u8 buf[64]; } sha256_ctx;
void sha256_init(sha256_ctx *c);
void sha256_update(sha256_ctx *c, const void *data, u32 len);
void sha256_final(sha256_ctx *c, u8 out[32]);

typedef struct { sha256_ctx in; sha256_ctx out; } hmac_sha256_ctx;
void hmac_sha256_init(hmac_sha256_ctx *c, const u8 *key, u32 klen);
void hmac_sha256_update(hmac_sha256_ctx *c, const void *data, u32 len);
void hmac_sha256_final(hmac_sha256_ctx *c, u8 out[32]);

/* SHA-512 */
typedef struct { u64 s[8]; u64 n; u8 buf[128]; } sha512_ctx;
void sha512_init(sha512_ctx *c);
void sha512_update(sha512_ctx *c, const void *data, u32 len);
void sha512_final(sha512_ctx *c, u8 out[64]);

/* AES-128 (tylko szyfrowanie - wystarcza dla CMAC i CCM) */
typedef struct { u32 rk[44]; } aes128_ctx;
void aes128_setkey(aes128_ctx *c, const u8 key[16]);
void aes128_encrypt(const aes128_ctx *c, const u8 in[16], u8 out[16]);

void aes_cmac(const aes128_ctx *c, const void *data, u32 len, u8 out[16]);
/* CCM: nlen 7..13, tlen 4..16, alen < 65280 */
void aes_ccm_encrypt(const aes128_ctx *c, const u8 *nonce, u32 nlen, const u8 *aad, u32 alen,
                     u8 *buf, u32 len, u8 *tag, u32 tlen);
int  aes_ccm_decrypt(const aes128_ctx *c, const u8 *nonce, u32 nlen, const u8 *aad, u32 alen,
                     u8 *buf, u32 len, const u8 *tag, u32 tlen); /* 0 = OK */

void rc4(const u8 *key, u32 klen, u8 *buf, u32 len);

/* SP800-108 KDF (HMAC-SHA256, tryb licznika), 128 bitow wyjscia - jak w MS-SMB2 3.1.4.2 */
void smb3_kdf(const u8 key[16], const void *label, u32 llen, const void *ctx, u32 clen, u8 out[16]);

/* generator losowy */
void rnd_init(void);
void rnd_bytes(void *out, u32 len);

#endif
