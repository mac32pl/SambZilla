/* auth.c - NTLMv2 (MS-NLMP) + SPNEGO (RFC 4178) */
#include "auth.h"
#include "crypto.h"

#define NTLMSSP_NEGOTIATE_UNICODE        0x00000001
#define NTLMSSP_REQUEST_TARGET           0x00000004
#define NTLMSSP_NEGOTIATE_SIGN           0x00000010
#define NTLMSSP_NEGOTIATE_SEAL           0x00000020
#define NTLMSSP_NEGOTIATE_NTLM           0x00000200
#define NTLMSSP_NEGOTIATE_ANONYMOUS      0x00000800
#define NTLMSSP_NEGOTIATE_ALWAYS_SIGN    0x00008000
#define NTLMSSP_NEGOTIATE_EXTENDED_SS    0x00080000
#define NTLMSSP_NEGOTIATE_TARGET_INFO    0x00800000
#define NTLMSSP_NEGOTIATE_128            0x20000000
#define NTLMSSP_NEGOTIATE_KEY_EXCH       0x40000000
#define NTLMSSP_NEGOTIATE_56             0x80000000

#define OUR_FLAGS (NTLMSSP_NEGOTIATE_UNICODE | NTLMSSP_REQUEST_TARGET | NTLMSSP_NEGOTIATE_SIGN | \
                   NTLMSSP_NEGOTIATE_SEAL | NTLMSSP_NEGOTIATE_NTLM | NTLMSSP_NEGOTIATE_ALWAYS_SIGN | \
                   NTLMSSP_NEGOTIATE_EXTENDED_SS | NTLMSSP_NEGOTIATE_TARGET_INFO | NTLMSSP_NEGOTIATE_128 | \
                   NTLMSSP_NEGOTIATE_KEY_EXCH | NTLMSSP_NEGOTIATE_56)

static const u8 OID_SPNEGO[] = { 0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02 };
static const u8 OID_NTLMSSP[] = { 0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a };

/* ---------- pomocnicze ---------- */
static u8 *utf16(const char *s, u32 *bytes)
{
    WCHAR *w = a2w(s);
    *bytes = w_len(w) * 2;
    return (u8 *)w;
}

void ntowfv2(const char *pass, const char *user, const char *domain, u8 out[16])
{
    u8 nt[16];
    u32 n;
    u8 *pw = utf16(pass, &n);
    char *ud;
    u8 *w;
    u32 ul = str_len(user);
    md4(pw, n, nt);
    mem_wipe(pw, n); mem_free(pw);
    ud = (char *)mem_alloc(ul + str_len(domain) + 1);
    str_ncpy(ud, user, ul + 1);
    CharUpperBuffA(ud, ul);
    str_ncat(ud, domain, ul + str_len(domain) + 1);
    w = utf16(ud, &n);
    hmac_md5(nt, 16, w, n, out);
    mem_wipe(nt, 16);
    mem_free(w); mem_free(ud);
}

/* DER: naglowek + zawartosc */
static u32 der_hdr(u8 *o, u8 tag, u32 len)
{
    o[0] = tag;
    if (len < 0x80) { o[1] = (u8)len; return 2; }
    if (len < 0x100) { o[1] = 0x81; o[2] = (u8)len; return 3; }
    o[1] = 0x82; o[2] = (u8)(len >> 8); o[3] = (u8)len; return 4;
}
static u8 *der_wrap(u8 tag, const u8 *in, u32 len, u32 *olen)
{
    u8 *o = (u8 *)mem_alloc(len + 4);
    u32 h = der_hdr(o, tag, len);
    memcpy(o + h, in, len);
    *olen = h + len;
    return o;
}
static u8 *cat2(const u8 *a, u32 al, const u8 *b, u32 bl, u32 *olen)
{
    u8 *o = (u8 *)mem_alloc(al + bl);
    memcpy(o, a, al); memcpy(o + al, b, bl);
    *olen = al + bl;
    return o;
}
static const u8 *der_read(const u8 *p, const u8 *end, u8 *tag, u32 *clen)
{
    u32 l;
    if (end - p < 2) return 0;
    *tag = p[0];
    l = p[1]; p += 2;
    if (l & 0x80) {
        u32 nb = l & 0x7f, i;
        if (nb == 0 || nb > 3 || (u32)(end - p) < nb) return 0;
        for (l = 0, i = 0; i < nb; i++) l = (l << 8) | *p++;
    }
    if ((u32)(end - p) < l) return 0;
    *clen = l;
    return p;
}

/* wyciaga token NTLMSSP z odpowiedzi SPNEGO serwera */
static const u8 *spnego_token(const u8 *blob, u32 blen, u32 *tlen)
{
    const u8 *end = blob + blen, *p, *q;
    u8 tag; u32 l, i;
    if (blen >= 8 && memcmp(blob, "NTLMSSP", 8) == 0) { *tlen = blen; return blob; }
    p = der_read(blob, end, &tag, &l);
    if (p && tag == 0xa1) {
        const u8 *seq_end;
        p = der_read(p, p + l, &tag, &l);
        if (p && tag == 0x30) {
            seq_end = p + l;
            while (p < seq_end) {
                const u8 *c = der_read(p, seq_end, &tag, &l);
                if (!c) break;
                if (tag == 0xa2) {
                    u8 t2; u32 l2;
                    q = der_read(c, c + l, &t2, &l2);
                    if (q && t2 == 0x04) { *tlen = l2; return q; }
                }
                p = c + l;
            }
        }
    }
    /* awaryjnie: szukaj sygnatury */
    for (i = 0; i + 8 <= blen; i++)
        if (memcmp(blob + i, "NTLMSSP", 8) == 0) { *tlen = blen - i; return blob + i; }
    return 0;
}

/* ---------- wiadomosci ---------- */
u8 *auth_first(ntlm_state *st, u32 *len)
{
    u8 nego[32];
    u8 *t1, *t2, *t3, *t4, *t5, *t6, *t7;
    u32 l1, l2, l3, l4, l5, l6, l7;
    memset(nego, 0, sizeof(nego));
    memcpy(nego, "NTLMSSP", 8);
    wr32(nego + 8, 1);
    wr32(nego + 12, OUR_FLAGS | (st->anonymous ? NTLMSSP_NEGOTIATE_ANONYMOUS : 0));
    mem_free(st->nego);
    st->nego = (u8 *)mem_alloc(32); memcpy(st->nego, nego, 32); st->nego_len = 32;

    t1 = der_wrap(0x04, nego, 32, &l1);                         /* OCTET STRING */
    t2 = der_wrap(0xa2, t1, l1, &l2);                           /* [2] mechToken */
    t3 = der_wrap(0x30, OID_NTLMSSP, sizeof(OID_NTLMSSP), &l3); /* MechTypeList */
    t4 = der_wrap(0xa0, t3, l3, &l4);                           /* [0] mechTypes */
    t5 = cat2(t4, l4, t2, l2, &l5);
    t6 = der_wrap(0x30, t5, l5, &l6);                           /* NegTokenInit */
    mem_free(t1); mem_free(t2); mem_free(t3); mem_free(t5);
    t1 = der_wrap(0xa0, t6, l6, &l1);
    t2 = cat2(OID_SPNEGO, sizeof(OID_SPNEGO), t1, l1, &l2);
    t7 = der_wrap(0x60, t2, l2, &l7);                           /* [APPLICATION 0] */
    mem_free(t1); mem_free(t2); mem_free(t4); mem_free(t6);
    *len = l7;
    return t7;
}

static void put_field(u8 *msg, u32 fieldoff, u32 *payoff, const u8 *data, u32 len)
{
    wr16(msg + fieldoff, (u16)len);
    wr16(msg + fieldoff + 2, (u16)len);
    wr32(msg + fieldoff + 4, *payoff);
    if (len) memcpy(msg + *payoff, data, len);
    *payoff += len;
}

u8 *auth_second(ntlm_state *st, const u8 *blob, u32 blen, u32 *len)
{
    const u8 *ch;
    u32 chlen, flags, ti_len = 0, ti_off;
    const u8 *ti = 0;
    u8 server_chal[8], client_chal[8], ts[8];
    int have_ts = 0;
    u8 ntv2[16], proof[16], basekey[16], lm[24], enckey[16];
    u8 *ntresp = 0, *msg, *t1, *t2, *t3;
    u32 ntlen = 0, lmlen = 0, l1, l2, l3;
    u8 *wdom = 0, *wuser = 0, *wws = 0;
    u32 ldom, luser, lws, payoff, total;
    char domain[128], ws[64];
    DWORD wsl = sizeof(ws);

    ch = spnego_token(blob, blen, &chlen);
    if (!ch || chlen < 32 || memcmp(ch, "NTLMSSP", 8) != 0 || rd32(ch + 8) != 2) return 0;
    flags = rd32(ch + 20);
    memcpy(server_chal, ch + 24, 8);
    if (chlen >= 48) {
        ti_len = rd16(ch + 40);
        ti_off = rd32(ch + 44);
        if (ti_off + ti_len <= chlen) ti = ch + ti_off; else ti_len = 0;
    }
    /* przegladaj AV pary */
    st->server_domain[0] = 0;
    if (ti) {
        u32 p = 0;
        while (p + 4 <= ti_len) {
            u16 id = rd16(ti + p), l = rd16(ti + p + 2);
            if (id == 0 || p + 4 + l > ti_len) break;
            if (id == 7 && l == 8) { memcpy(ts, ti + p + 4, 8); have_ts = 1; }
            if (id == 2) {
                char *a = w2a((const WCHAR *)(ti + p + 4), l / 2);
                str_ncpy(st->server_domain, a, sizeof(st->server_domain));
                mem_free(a);
            }
            p += 4 + l;
        }
    }
    flags &= OUR_FLAGS | NTLMSSP_NEGOTIATE_UNICODE;
    flags |= NTLMSSP_NEGOTIATE_UNICODE | NTLMSSP_NEGOTIATE_NTLM;

    str_ncpy(domain, st->domain, sizeof(domain));
    if (!domain[0] && !st->anonymous) str_ncpy(domain, st->server_domain, sizeof(domain));
    if (!GetComputerNameA(ws, &wsl)) str_ncpy(ws, "SAMBZILLA", sizeof(ws));

    st->have_key = 0;
    if (st->anonymous) {
        flags |= NTLMSSP_NEGOTIATE_ANONYMOUS;
        flags &= ~NTLMSSP_NEGOTIATE_KEY_EXCH;
        memset(lm, 0, sizeof(lm)); lmlen = 1;
        ntlen = 0;
        domain[0] = 0;
    } else {
        u32 tlen;
        u8 *temp;
        hmac_md5_ctx h;
        rnd_bytes(client_chal, 8);
        if (!have_ts) {
            FILETIME ft;
            GetSystemTimeAsFileTime(&ft);
            wr32(ts, ft.dwLowDateTime); wr32(ts + 4, ft.dwHighDateTime);
        }
        ntowfv2(st->pass, st->user, domain, ntv2);
        /* temp = 0x01 0x01 Z(6) time(8) clientchal(8) Z(4) avpairs Z(4) */
        tlen = 28 + ti_len + 4;
        temp = (u8 *)mem_alloc(tlen);
        temp[0] = 1; temp[1] = 1;
        memcpy(temp + 8, ts, 8);
        memcpy(temp + 16, client_chal, 8);
        if (ti_len) memcpy(temp + 28, ti, ti_len);
        hmac_md5_init(&h, ntv2, 16);
        hmac_md5_update(&h, server_chal, 8);
        hmac_md5_update(&h, temp, tlen);
        hmac_md5_final(&h, proof);
        ntlen = 16 + tlen;
        ntresp = (u8 *)mem_alloc(ntlen);
        memcpy(ntresp, proof, 16);
        memcpy(ntresp + 16, temp, tlen);
        mem_free(temp);
        hmac_md5(ntv2, 16, proof, 16, basekey);
        /* LMv2 */
        if (have_ts) memset(lm, 0, 24);
        else {
            hmac_md5_init(&h, ntv2, 16);
            hmac_md5_update(&h, server_chal, 8);
            hmac_md5_update(&h, client_chal, 8);
            hmac_md5_final(&h, lm);
            memcpy(lm + 16, client_chal, 8);
        }
        lmlen = 24;
        if (flags & NTLMSSP_NEGOTIATE_KEY_EXCH) {
            rnd_bytes(st->session_key, 16);
            memcpy(enckey, st->session_key, 16);
            rc4(basekey, 16, enckey, 16);
        } else {
            memcpy(st->session_key, basekey, 16);
        }
        st->have_key = 1;
        mem_wipe(ntv2, 16);
    }

    wdom = utf16(domain, &ldom);
    wuser = utf16(st->anonymous ? "" : st->user, &luser);
    wws = utf16(ws, &lws);
    total = 64 + lmlen + ntlen + ldom + luser + lws + 16;
    msg = (u8 *)mem_alloc(total);
    memcpy(msg, "NTLMSSP", 8);
    wr32(msg + 8, 3);
    payoff = 64;
    put_field(msg, 28, &payoff, wdom, ldom);
    put_field(msg, 36, &payoff, wuser, luser);
    put_field(msg, 44, &payoff, wws, lws);
    put_field(msg, 12, &payoff, lm, lmlen);
    put_field(msg, 20, &payoff, ntresp, ntlen);
    put_field(msg, 52, &payoff, enckey, (st->have_key && (flags & NTLMSSP_NEGOTIATE_KEY_EXCH)) ? 16 : 0);
    wr32(msg + 60, flags);
    mem_free(wdom); mem_free(wuser); mem_free(wws); mem_free(ntresp);

    /* NegTokenResp { [2] responseToken } */
    t1 = der_wrap(0x04, msg, payoff, &l1);
    t2 = der_wrap(0xa2, t1, l1, &l2);
    mem_free(t1);
    t1 = der_wrap(0x30, t2, l2, &l1);
    t3 = der_wrap(0xa1, t1, l1, &l3);
    mem_free(t1); mem_free(t2); mem_free(msg);
    *len = l3;
    return t3;
}

void auth_free(ntlm_state *st)
{
    mem_free(st->nego); st->nego = 0;
    mem_wipe(st->pass, sizeof(st->pass));
}
