/* smb2.c - implementacja klienta SMB2/SMB3 (MS-SMB2) + enumeracja udzialow (MS-SRVS przez DCE/RPC) */
#include "smb2.h"
#include "lang.h"
#include "auth.h"

#define CMD_NEGOTIATE       0
#define CMD_SESSION_SETUP   1
#define CMD_LOGOFF          2
#define CMD_TREE_CONNECT    3
#define CMD_TREE_DISCONNECT 4
#define CMD_CREATE          5
#define CMD_CLOSE           6
#define CMD_READ            8
#define CMD_WRITE           9
#define CMD_QUERY_DIRECTORY 14
#define CMD_QUERY_INFO      16
#define CMD_SET_INFO        17

#define FLAG_RESPONSE 0x00000001
#define FLAG_ASYNC    0x00000002
#define FLAG_SIGNED   0x00000008

#define SESS_GUEST   0x0001
#define SESS_NULL    0x0002
#define SESS_ENCRYPT 0x0004
#define SHAREFLAG_ENCRYPT 0x00008000
#define CAP_ENCRYPTION 0x00000040

#define MSG_OFF 56          /* NBT(4) + naglowek transformacji(52) */
#define HDR 64

/* ------------------------------------------------------------------ */
static void slog(smb_conn *c, int lvl, const char *msg)
{
    if (c->log) c->log(c->log_ud, lvl, T(msg));
}

int smb_net_init(void)
{
    WSADATA wd;
    return WSAStartup(MAKEWORD(1, 1), &wd) == 0;
}

void smb_init(smb_conn *c)
{
    memset(c, 0, sizeof(*c));
    c->s = INVALID_SOCKET;
    c->timeout_ms = 30000;
}

static int ensure(u8 **buf, u32 *size, u32 need)
{
    if (*size >= need) return 1;
    need = (need + 0xFFFF) & ~0xFFFFu;
    *buf = (u8 *)mem_realloc(*buf, need);
    if (!*buf) { *size = 0; return 0; }
    *size = need;
    return 1;
}

/* ---------------- transport ---------------- */
static int wait_sock(smb_conn *c, int forwrite)
{
    fd_set fs; struct timeval tv;
    u32 left = c->timeout_ms;
    for (;;) {
        u32 step = left > 500 ? 500 : left;
        int r;
        FD_ZERO(&fs); FD_SET(c->s, &fs);
        tv.tv_sec = step / 1000; tv.tv_usec = (step % 1000) * 1000;
        r = select(0, forwrite ? NULL : &fs, forwrite ? &fs : NULL, NULL, &tv);
        if (r > 0) {
            if (left + 1000 < c->timeout_ms) {        /* dlugie czekanie: do dziennika diagnostycznego */
                char b[80];
                fmt(b, sizeof(b), T("SMB: czekano %u ms na %s"), c->timeout_ms - left, forwrite ? T("zapis") : T("odpowiedź"));
                slog(c, 2, b);
            }
            return 1;
        }
        if (r < 0) return 0;
        left -= step;
        if (!left) return 0;
    }
}
static int send_all(smb_conn *c, const u8 *p, u32 n)
{
    while (n) {
        int r;
        if (!wait_sock(c, 1)) return 0;
        r = send(c->s, (const char *)p, n > 65536 ? 65536 : (int)n, 0);
        if (r <= 0) return 0;
        p += r; n -= r;
    }
    return 1;
}
static int recv_all(smb_conn *c, u8 *p, u32 n)
{
    while (n) {
        int r;
        if (!wait_sock(c, 0)) return 0;
        r = recv(c->s, (char *)p, (int)n, 0);
        if (r <= 0) return 0;
        p += r; n -= r;
    }
    return 1;
}
static u32 net_fail(smb_conn *c)
{
    if (c->s != INVALID_SOCKET) { closesocket(c->s); c->s = INVALID_SOCKET; }
    c->connected = 0;
    return SMBE_NET;
}

/* odbior jednej wiadomosci; c->resp wskazuje naglowek SMB2 */
static u32 recv_msg(smb_conn *c)
{
    u8 nb[4];
    u32 len;
    for (;;) {
        if (!recv_all(c, nb, 4)) return net_fail(c);
        len = ((u32)nb[1] << 16) | ((u32)nb[2] << 8) | nb[3];
        if (nb[0] != 0) {             /* np. keepalive NetBIOS - pomin */
            if (len && (!ensure(&c->rbuf, &c->rsize, len) || !recv_all(c, c->rbuf, len))) return net_fail(c);
            continue;
        }
        if (len < 4) return net_fail(c);
        if (!ensure(&c->rbuf, &c->rsize, len + 16)) return net_fail(c);
        if (!recv_all(c, c->rbuf, len)) return net_fail(c);
        break;
    }
    if (c->rbuf[0] == 0xFD && memcmp(c->rbuf + 1, "SMB", 3) == 0) {
        u32 olen;
        if (len < 52 + HDR || !c->can_encrypt) return SMBE_PROTO;
        olen = rd32(c->rbuf + 36);
        if (olen > len - 52) return SMBE_PROTO;
        if (rd64(c->rbuf + 44) != c->sess_id) return SMBE_PROTO;
        if (aes_ccm_decrypt(&c->dec_aes, c->rbuf + 20, 11, c->rbuf + 20, 32, c->rbuf + 52, olen, c->rbuf + 4, 16) != 0) {
            slog(c, 1, "Błąd odszyfrowania odpowiedzi (nieprawidłowy znacznik CCM)");
            return SMBE_CRYPTO;
        }
        c->resp = c->rbuf + 52; c->resp_len = olen;
    } else {
        c->resp = c->rbuf; c->resp_len = len;
    }
    if (c->resp_len < HDR) return SMBE_PROTO;
    if (c->resp[0] == 0xFF && memcmp(c->resp + 1, "SMB", 3) == 0) {
        slog(c, 1, "Serwer odpowiedział w SMB1 - nie obsługuje SMB2/3");
        return SMBE_NOTSUP;
    }
    if (c->resp[0] != 0xFE || memcmp(c->resp + 1, "SMB", 3) != 0) return SMBE_PROTO;
    return ST_OK;
}

/* ---------------- budowa zadan ---------------- */
static u8 *req_begin(smb_conn *c, u16 cmd, u32 tid, u32 body_max)
{
    u8 *h;
    if (!ensure(&c->sbuf, &c->ssize, MSG_OFF + HDR + body_max + 16)) return 0;
    h = c->sbuf + MSG_OFF;
    memset(h, 0, HDR + body_max);
    h[0] = 0xFE; h[1] = 'S'; h[2] = 'M'; h[3] = 'B';
    wr16(h + 4, HDR);
    wr16(h + 6, (u16)((c->dialect == 0 || c->dialect == 0x0202) ? 0 : 1));
    wr16(h + 12, cmd);
    wr16(h + 14, 64);                     /* prosimy o kredyty */
    wr64(h + 24, c->msg_id);
    wr32(h + 32, 0xFEFF);
    wr32(h + 36, tid);
    wr64(h + 40, c->sess_id);
    return h + HDR;
}

static int tree_encrypted(smb_conn *c, u32 tid)
{
    int i;
    for (i = 0; i < c->ntrees; i++) if (c->trees[i].tid == tid) return c->trees[i].encrypt;
    return 0;
}

static void sign_msg(smb_conn *c, u8 *m, u32 len)
{
    u8 mac[32];
    wr32(m + 16, rd32(m + 16) | FLAG_SIGNED);
    memset(m + 48, 0, 16);
    if (c->dialect >= 0x0300) aes_cmac(&c->sign_aes, m, len, mac);
    else {
        hmac_sha256_ctx h;
        hmac_sha256_init(&h, c->sign_key, 16);
        hmac_sha256_update(&h, m, len);
        hmac_sha256_final(&h, mac);
    }
    memcpy(m + 48, mac, 16);
}

/* wysyla zadanie (body_len bajtow ciala) i czeka na ostateczna odpowiedz; zwraca NTSTATUS */
static u32 transact(smb_conn *c, u32 body_len)
{
    u8 *m = c->sbuf + MSG_OFF;
    u32 total = HDR + body_len, st;
    u16 cmd = rd16(m + 12);
    u32 tid = rd32(m + 36);
    u64 mid = rd64(m + 24);
    int enc;
    u32 t0 = ms_now(), t1;
    if (c->s == INVALID_SOCKET) return SMBE_NET;
    if (c->cancel && *c->cancel) return SMBE_CANCEL;
    c->msg_id++;
    enc = c->sess_id && cmd != CMD_NEGOTIATE && cmd != CMD_SESSION_SETUP && c->can_encrypt &&
          (c->encrypt_all || tree_encrypted(c, tid));
    if (enc) {
        u8 *t = c->sbuf + 4;
        memset(t, 0, 52);
        t[0] = 0xFD; t[1] = 'S'; t[2] = 'M'; t[3] = 'B';
        memcpy(t + 20, c->nonce_prefix, 3);
        wr64(t + 23, ++c->nonce_ctr);
        wr32(t + 36, total);
        wr16(t + 42, 1);
        wr64(t + 44, c->sess_id);
        aes_ccm_encrypt(&c->enc_aes, t + 20, 11, t + 20, 32, m, total, t + 4, 16);
        c->sbuf[0] = 0; c->sbuf[1] = (u8)((52 + total) >> 16); c->sbuf[2] = (u8)((52 + total) >> 8); c->sbuf[3] = (u8)(52 + total);
        if (!send_all(c, c->sbuf, 4 + 52 + total)) return net_fail(c);
    } else {
        u8 *nb = m - 4;
        if (c->signing && cmd != CMD_NEGOTIATE && cmd != CMD_SESSION_SETUP) sign_msg(c, m, total);
        nb[0] = 0; nb[1] = (u8)(total >> 16); nb[2] = (u8)(total >> 8); nb[3] = (u8)total;
        if (!send_all(c, nb, 4 + total)) return net_fail(c);
    }
    t1 = ms_now();
    for (;;) {
        st = recv_msg(c);
        if (st != ST_OK) return st;
        if (rd64(c->resp + 24) != mid) continue;            /* np. powiadomienie o oplocku */
        st = rd32(c->resp + 8);
        if (st == ST_PENDING && (rd32(c->resp + 16) & FLAG_ASYNC)) continue;
        if (ms_now() - t0 > 1000) {
            char b[100];
            fmt(b, sizeof(b), T("SMB: komenda %u trwała %u ms (wysyłanie %u ms)"), cmd, ms_now() - t0, t1 - t0);
            slog(c, 2, b);
        }
        return st;
    }
}

/* ---------------- NEGOTIATE ---------------- */
static const u16 dialects[] = { 0x0202, 0x0210, 0x0300, 0x0302, 0x0311 };

static void preauth_update(u8 hash[64], const u8 *msg, u32 len)
{
    sha512_ctx s;
    sha512_init(&s);
    sha512_update(&s, hash, 64);
    sha512_update(&s, msg, len);
    sha512_final(&s, hash);
}

static u32 negotiate(smb_conn *c, const smb_opts *o)
{
    u8 *b, guid[16], salt[32];
    u32 st, i, nd = 0, off, ctxoff;
    u16 list[8];
    for (i = 0; i < sizeof(dialects) / 2; i++)
        if (!o->min_dialect || dialects[i] >= o->min_dialect) list[nd++] = dialects[i];
    b = req_begin(c, CMD_NEGOTIATE, 0, 256);
    if (!b) return SMBE_PROTO;
    rnd_bytes(guid, 16);
    rnd_bytes(salt, 32);
    wr16(b, 36);
    wr16(b + 2, (u16)nd);
    wr16(b + 4, 1);                           /* podpisywanie wlaczone */
    wr32(b + 8, CAP_ENCRYPTION);
    memcpy(b + 12, guid, 16);
    for (i = 0; i < nd; i++) wr16(b + 36 + i * 2, list[i]);
    off = 36 + nd * 2;
    /* konteksty negocjacji (tylko 3.1.1) */
    ctxoff = (HDR + off + 7) & ~7u;
    off = ctxoff - HDR;
    wr32(b + 28, ctxoff);
    wr16(b + 32, 2);
    /* PREAUTH_INTEGRITY: SHA-512 */
    wr16(b + off, 1); wr16(b + off + 2, 38);
    wr16(b + off + 8, 1); wr16(b + off + 10, 32); wr16(b + off + 12, 1);
    memcpy(b + off + 14, salt, 32);
    off += 8 + 38;
    off = ((HDR + off + 7) & ~7u) - HDR;
    /* ENCRYPTION: AES-128-CCM */
    wr16(b + off, 2); wr16(b + off + 2, 4);
    wr16(b + off + 8, 1); wr16(b + off + 10, 1);
    off += 8 + 4;

    memset(c->preauth, 0, 64);
    preauth_update(c->preauth, c->sbuf + MSG_OFF, HDR + off);
    st = transact(c, off);
    if (st != ST_OK) return st;
    if (c->resp_len < HDR + 64) return SMBE_PROTO;
    preauth_update(c->preauth, c->resp, c->resp_len);
    b = c->resp + HDR;
    c->server_secmode = rd16(b + 2);
    c->dialect = rd16(b + 4);
    c->server_caps = rd32(b + 24);
    c->max_trans = rd32(b + 28);
    c->max_read = rd32(b + 32);
    c->max_write = rd32(b + 36);
    c->cipher = 0;
    for (i = 0; i < nd; i++) if (list[i] == c->dialect) break;
    if (i == nd) return SMBE_NOTSUP;
    if (c->dialect == 0x0311) {
        u32 cnt = rd16(b + 6), p = rd32(b + 60), k;
        for (k = 0; k < cnt && p + 8 <= c->resp_len; k++) {
            u16 type = rd16(c->resp + p), dl = rd16(c->resp + p + 2);
            if (p + 8 + dl > c->resp_len) break;
            if (type == 2 && dl >= 4 && rd16(c->resp + p + 8) >= 1) c->cipher = rd16(c->resp + p + 10);
            p = (p + 8 + dl + 7) & ~7u;
        }
        c->can_encrypt = (c->cipher == 1);
    } else if (c->dialect >= 0x0300) {
        c->can_encrypt = (c->server_caps & CAP_ENCRYPTION) != 0;
        if (c->can_encrypt) c->cipher = 1;
    } else {
        c->can_encrypt = 0;
    }
    return ST_OK;
}

/* ---------------- SESSION SETUP ---------------- */
static u32 session_setup_msg(smb_conn *c, const u8 *blob, u32 blen, u8 *hash)
{
    u8 *b = req_begin(c, CMD_SESSION_SETUP, 0, 24 + blen);
    u32 st;
    if (!b) return SMBE_PROTO;
    wr16(b, 25);
    b[3] = 1;
    wr16(b + 12, HDR + 24);
    wr16(b + 14, (u16)blen);
    memcpy(b + 24, blob, blen);
    if (hash) preauth_update(hash, c->sbuf + MSG_OFF, HDR + 24 + blen);
    st = transact(c, 24 + blen);
    return st;
}

static void derive_keys(smb_conn *c, const u8 *sesshash)
{
    u8 k[16];
    if (c->dialect >= 0x0311) {
        smb3_kdf(c->sess_key, "SMBSigningKey", 14, sesshash, 64, c->sign_key);
        aes128_setkey(&c->sign_aes, c->sign_key);
        smb3_kdf(c->sess_key, "SMBC2SCipherKey", 16, sesshash, 64, k);
        aes128_setkey(&c->enc_aes, k);
        smb3_kdf(c->sess_key, "SMBS2CCipherKey", 16, sesshash, 64, k);
        aes128_setkey(&c->dec_aes, k);
    } else if (c->dialect >= 0x0300) {
        smb3_kdf(c->sess_key, "SMB2AESCMAC", 12, "SmbSign", 8, c->sign_key);
        aes128_setkey(&c->sign_aes, c->sign_key);
        smb3_kdf(c->sess_key, "SMB2AESCCM", 11, "ServerIn ", 10, k);
        aes128_setkey(&c->enc_aes, k);
        smb3_kdf(c->sess_key, "SMB2AESCCM", 11, "ServerOut", 10, k);
        aes128_setkey(&c->dec_aes, k);
    } else {
        memcpy(c->sign_key, c->sess_key, 16);
    }
    mem_wipe(k, 16);
}

static u32 session_setup(smb_conn *c, const smb_opts *o)
{
    ntlm_state ns;
    u8 *blob, sesshash[64];
    u32 blen, st;
    u8 *hash = (c->dialect == 0x0311) ? sesshash : 0;
    memset(&ns, 0, sizeof(ns));
    str_ncpy(ns.user, o->user, sizeof(ns.user));
    str_ncpy(ns.domain, o->domain, sizeof(ns.domain));
    str_ncpy(ns.pass, o->pass, sizeof(ns.pass));
    ns.anonymous = !ns.user[0] && !ns.pass[0];
    memcpy(sesshash, c->preauth, 64);

    blob = auth_first(&ns, &blen);
    st = session_setup_msg(c, blob, blen, hash);
    mem_free(blob);
    if (st != ST_MORE_PROCESSING) { auth_free(&ns); return st == ST_OK ? SMBE_PROTO : st; }
    c->sess_id = rd64(c->resp + 40);
    if (hash) preauth_update(hash, c->resp, c->resp_len);
    {
        u8 *b = c->resp + HDR;
        u32 so = rd16(b + 4), sl = rd16(b + 6);
        if (so + sl > c->resp_len) { auth_free(&ns); return SMBE_PROTO; }
        blob = auth_second(&ns, c->resp + so, sl, &blen);
    }
    str_ncpy(c->server_domain, ns.server_domain, sizeof(c->server_domain));
    if (!blob) { auth_free(&ns); return SMBE_PROTO; }
    st = session_setup_msg(c, blob, blen, hash);
    mem_free(blob);
    if (st != ST_OK) { auth_free(&ns); return st; }
    c->sess_flags = rd16(c->resp + HDR + 2);
    memcpy(c->sess_key, ns.session_key, 16);
    auth_free(&ns);
    if ((c->sess_flags & (SESS_GUEST | SESS_NULL)) || !ns.have_key) {
        c->signing = 0;
        c->can_encrypt = 0;
    } else {
        derive_keys(c, sesshash);
        c->signing = 1;
    }
    mem_wipe(&ns, sizeof(ns));
    return ST_OK;
}

u32 smb_connect(smb_conn *c, const smb_opts *o)
{
    struct sockaddr_in sa;
    u32 st, ip;
    char buf[256];
    int one = 1;
    smb_disconnect(c);
    c->msg_id = 0; c->sess_id = 0; c->dialect = 0; c->signing = 0; c->encrypt_all = 0; c->can_encrypt = 0;
    c->ntrees = 0; c->nonce_ctr = 0;
    rnd_bytes(c->nonce_prefix, 3);
    {
        WCHAR *w = a2w(o->host);
        w_ncpy(c->host, w, 256);
        mem_free(w);
    }
    ip = inet_addr(o->host);
    if (ip == INADDR_NONE) {
        struct hostent *he = gethostbyname(o->host);
        if (!he || !he->h_addr_list || !he->h_addr_list[0]) return SMBE_RESOLVE;
        memcpy(&ip, he->h_addr_list[0], 4);
    }
    {
        u8 *a = (u8 *)&ip;
        fmt(buf, sizeof(buf), T("Łączenie z %d.%d.%d.%d:%d..."), a[0], a[1], a[2], a[3], o->port ? o->port : 445);
        slog(c, 0, buf);
    }
    c->s = socket(AF_INET, SOCK_STREAM, 0);
    if (c->s == INVALID_SOCKET) return SMBE_NET;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(o->port ? o->port : 445);
    sa.sin_addr.s_addr = ip;
    {
        /* connect z limitem czasu (tryb nieblokujacy) */
        u_long nb = 1;
        ioctlsocket(c->s, FIONBIO, &nb);
        if (connect(c->s, (struct sockaddr *)&sa, sizeof(sa)) != 0 && WSAGetLastError() != WSAEWOULDBLOCK) return net_fail(c);
        {
            fd_set wf, ef; struct timeval tv;
            FD_ZERO(&wf); FD_SET(c->s, &wf); FD_ZERO(&ef); FD_SET(c->s, &ef);
            tv.tv_sec = 15; tv.tv_usec = 0;
            if (select(0, NULL, &wf, &ef, &tv) <= 0 || FD_ISSET(c->s, &ef)) return net_fail(c);
        }
        nb = 0;
        ioctlsocket(c->s, FIONBIO, &nb);
    }
    setsockopt(c->s, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof(one));
    c->connected = 1;

    st = negotiate(c, o);
    if (st != ST_OK) { smb_disconnect(c); return st; }
    fmt(buf, sizeof(buf), T("Wynegocjowano %s%s%s"), smb_dialect_name(c->dialect),
              (c->server_secmode & 2) ? T(", serwer wymaga podpisywania") : "",
              c->can_encrypt ? T(", szyfrowanie dostępne (AES-128-CCM)") : "");
    slog(c, 0, buf);
    if (o->require_encryption && !c->can_encrypt) {
        slog(c, 1, "Serwer nie obsługuje szyfrowania SMB3 (AES-128-CCM), a jest ono wymagane");
        smb_disconnect(c);
        return SMBE_NOTSUP;
    }
    st = session_setup(c, o);
    if (st != ST_OK) { smb_disconnect(c); return st; }
    if (c->sess_flags & SESS_GUEST) slog(c, 0, "Zalogowano jako gość");
    else if (c->sess_flags & SESS_NULL) slog(c, 0, "Zalogowano anonimowo");
    if (c->sess_flags & SESS_ENCRYPT) c->encrypt_all = 1;
    if (o->require_encryption) {
        if (!c->can_encrypt) {
            slog(c, 1, "Sesja gościa/anonimowa nie może być szyfrowana");
            smb_disconnect(c);
            return SMBE_NOTSUP;
        }
        c->encrypt_all = 1;
    }
    fmt(buf, sizeof(buf), T("Sesja ustanowiona: %s%s"), c->signing ? T("podpisywanie ") : "",
              c->encrypt_all ? T("+ szyfrowanie") : "");
    slog(c, 0, buf);
    return ST_OK;
}

void smb_disconnect(smb_conn *c)
{
    if (c->s != INVALID_SOCKET) {
        if (c->sess_id && c->connected) {
            u8 *b = req_begin(c, CMD_LOGOFF, 0, 4);
            u32 old = c->timeout_ms;
            if (b) { wr16(b, 4); c->timeout_ms = 2000; transact(c, 4); c->timeout_ms = old; }
        }
        if (c->s != INVALID_SOCKET) closesocket(c->s);
    }
    c->s = INVALID_SOCKET;
    c->connected = 0;
    c->sess_id = 0;
    c->ntrees = 0;
    mem_wipe(c->sess_key, 16);
    mem_wipe(c->sign_key, 16);
}

/* ---------------- operacje na drzewach i plikach ---------------- */
static int w_ieq(const WCHAR *a, const WCHAR *b)
{
    for (;; a++, b++) {
        WCHAR x = *a, y = *b;
        if (x >= 'a' && x <= 'z') x -= 32;
        if (y >= 'a' && y <= 'z') y -= 32;
        if (x != y) return 0;
        if (!x) return 1;
    }
}

u32 smb_tree_connect(smb_conn *c, const WCHAR *share, u32 *tid)
{
    WCHAR path[400];
    u8 *b;
    u32 st, plen, flags;
    int i;
    for (i = 0; i < c->ntrees; i++)
        if (w_ieq(c->trees[i].name, share)) { *tid = c->trees[i].tid; return ST_OK; }
    w_ncpy(path, L"\\\\", 400);
    w_ncat(path, c->host, 400);
    w_ncat(path, L"\\", 400);
    w_ncat(path, share, 400);
    plen = w_len(path) * 2;
    b = req_begin(c, CMD_TREE_CONNECT, 0, 8 + plen);
    if (!b) return SMBE_PROTO;
    wr16(b, 9);
    wr16(b + 4, HDR + 8);
    wr16(b + 6, (u16)plen);
    memcpy(b + 8, path, plen);
    st = transact(c, 8 + plen);
    if (st != ST_OK) return st;
    *tid = rd32(c->resp + 36);
    flags = rd32(c->resp + HDR + 4);
    if (c->ntrees == 16) c->ntrees = 0;      /* proste - wypelniona pamiec podreczna */
    w_ncpy(c->trees[c->ntrees].name, share, 96);
    c->trees[c->ntrees].tid = *tid;
    c->trees[c->ntrees].flags = flags;
    c->trees[c->ntrees].encrypt = (flags & SHAREFLAG_ENCRYPT) ? 1 : 0;
    if ((flags & SHAREFLAG_ENCRYPT) && !c->can_encrypt) slog(c, 1, "Udział wymaga szyfrowania, którego sesja nie obsługuje");
    c->ntrees++;
    return ST_OK;
}

static u32 norm_path(const WCHAR *path, WCHAR *out, u32 max)
{
    u32 i = 0, j = 0;
    if (path) {
        while (path[i] == '/' || path[i] == '\\') i++;
        for (; path[i] && j + 1 < max; i++) out[j++] = (path[i] == '/') ? '\\' : path[i];
    }
    while (j && out[j - 1] == '\\') j--;
    out[j] = 0;
    return j;
}

u32 smb_create(smb_conn *c, u32 tid, const WCHAR *path, u32 access, u32 share, u32 disp, u32 opts, u32 attrs,
               u8 fid[16], smb_fileinfo *fi)
{
    WCHAR np[1024];
    u32 nlen = norm_path(path, np, 1024) * 2, st, blen;
    u8 *b = req_begin(c, CMD_CREATE, tid, 56 + nlen + 8);
    if (!b) return SMBE_PROTO;
    wr16(b, 57);
    wr32(b + 4, 2);                            /* Impersonation */
    wr32(b + 24, access);
    wr32(b + 28, attrs);
    wr32(b + 32, share);
    wr32(b + 36, disp);
    wr32(b + 40, opts);
    wr16(b + 44, HDR + 56);
    wr16(b + 46, (u16)nlen);
    memcpy(b + 56, np, nlen);
    blen = 56 + (nlen ? nlen : 1);
    st = transact(c, blen);
    if (st != ST_OK) return st;
    b = c->resp + HDR;
    if (c->resp_len < HDR + 88) return SMBE_PROTO;
    c->create_action = rd32(b + 4);
    memcpy(fid, b + 64, 16);
    if (fi) {
        fi->ctime = rd64(b + 8); fi->atime = rd64(b + 16); fi->mtime = rd64(b + 24); fi->chtime = rd64(b + 32);
        fi->alloc = rd64(b + 40); fi->size = rd64(b + 48); fi->attr = rd32(b + 56);
    }
    return ST_OK;
}

u32 smb_close(smb_conn *c, u32 tid, const u8 fid[16])
{
    u8 *b = req_begin(c, CMD_CLOSE, tid, 24);
    if (!b) return SMBE_PROTO;
    wr16(b, 24);
    memcpy(b + 8, fid, 16);
    return transact(c, 24);
}

u32 smb_chunk(smb_conn *c)
{
    u32 n = 65536;
    if (c->max_read && c->max_read < n) n = c->max_read;
    if (c->max_write && c->max_write < n) n = c->max_write;
    return n;
}

u32 smb_read(smb_conn *c, u32 tid, const u8 fid[16], u64 off, u32 len, u8 *buf, u32 *got)
{
    u8 *b = req_begin(c, CMD_READ, tid, 49);
    u32 st, doff, dlen;
    *got = 0;
    if (!b) return SMBE_PROTO;
    wr16(b, 49);
    b[2] = 0x50;
    wr32(b + 4, len);
    wr64(b + 8, off);
    memcpy(b + 16, fid, 16);
    st = transact(c, 49);
    if (st != ST_OK && st != ST_BUFFER_OVERFLOW) return st;
    b = c->resp + HDR;
    doff = b[2]; dlen = rd32(b + 4);
    if (doff + dlen > c->resp_len || dlen > len) return SMBE_PROTO;
    memcpy(buf, c->resp + doff, dlen);
    *got = dlen;
    return st;
}

u32 smb_write(smb_conn *c, u32 tid, const u8 fid[16], u64 off, const u8 *buf, u32 len, u32 *wrote)
{
    u8 *b = req_begin(c, CMD_WRITE, tid, 48 + len);
    u32 st;
    *wrote = 0;
    if (!b) return SMBE_PROTO;
    wr16(b, 49);
    wr16(b + 2, HDR + 48);
    wr32(b + 4, len);
    wr64(b + 8, off);
    memcpy(b + 16, fid, 16);
    memcpy(b + 48, buf, len);
    st = transact(c, 48 + len);
    if (st != ST_OK) return st;
    *wrote = rd32(c->resp + HDR + 4);
    return ST_OK;
}

u32 smb_set_info(smb_conn *c, u32 tid, const u8 fid[16], u8 cls, const void *buf, u32 len)
{
    u8 *b = req_begin(c, CMD_SET_INFO, tid, 32 + len);
    if (!b) return SMBE_PROTO;
    wr16(b, 33);
    b[2] = 1;                  /* SMB2_0_INFO_FILE */
    b[3] = cls;
    wr32(b + 4, len);
    wr16(b + 8, HDR + 32);
    memcpy(b + 16, fid, 16);
    memcpy(b + 32, buf, len);
    return transact(c, 32 + len);
}

u32 smb_query_dir(smb_conn *c, u32 tid, const WCHAR *path, smb_dir_fn cb, void *ud)
{
    u8 fid[16];
    u32 st, outlen = 65536, first = 1;
    int stop = 0;
    if (c->max_trans && c->max_trans < outlen) outlen = c->max_trans;
    st = smb_create(c, tid, path, FA_READ_DATA | FA_READ_ATTRIBUTES | FA_SYNCHRONIZE, SHARE_ALL, DISP_OPEN,
                    OPT_DIRECTORY, 0, fid, 0);
    if (st != ST_OK) return st;
    while (!stop) {
        u8 *b = req_begin(c, CMD_QUERY_DIRECTORY, tid, 34);
        u32 oo, ol, p;
        if (!b) { st = SMBE_PROTO; break; }
        wr16(b, 33);
        b[2] = 0x01;                          /* FileDirectoryInformation */
        b[3] = first ? 0x01 : 0;               /* RESTART_SCANS */
        memcpy(b + 8, fid, 16);
        wr16(b + 24, HDR + 32);
        wr16(b + 26, 2);
        wr32(b + 28, outlen);
        b[32] = '*'; b[33] = 0;
        first = 0;
        st = transact(c, 34);
        if (st == ST_NO_MORE_FILES) { st = ST_OK; break; }
        if (st != ST_OK) break;
        b = c->resp + HDR;
        oo = rd16(b + 2); ol = rd32(b + 4);
        if (oo + ol > c->resp_len) { st = SMBE_PROTO; break; }
        p = oo;
        for (;;) {
            u8 *e = c->resp + p;
            u32 next, nl;
            smb_fileinfo fi;
            if (p + 64 > oo + ol) break;
            next = rd32(e); nl = rd32(e + 60);
            if (p + 64 + nl > oo + ol) break;
            fi.ctime = rd64(e + 8); fi.atime = rd64(e + 16); fi.mtime = rd64(e + 24); fi.chtime = rd64(e + 32);
            fi.size = rd64(e + 40); fi.alloc = rd64(e + 48); fi.attr = rd32(e + 56);
            {
                const WCHAR *nm = (const WCHAR *)(e + 64);
                u32 n = nl / 2;
                if (!((n == 1 && nm[0] == '.') || (n == 2 && nm[0] == '.' && nm[1] == '.')))
                    if (cb(ud, nm, n, &fi)) { stop = 1; break; }
            }
            if (!next) break;
            p += next;
        }
    }
    smb_close(c, tid, fid);
    return st;
}

u32 smb_stat(smb_conn *c, u32 tid, const WCHAR *path, smb_fileinfo *fi)
{
    u8 fid[16];
    u32 st = smb_create(c, tid, path, FA_READ_ATTRIBUTES | FA_SYNCHRONIZE, SHARE_ALL, DISP_OPEN, 0, 0, fid, fi);
    if (st == ST_OK) smb_close(c, tid, fid);
    return st;
}

u32 smb_mkdir(smb_conn *c, u32 tid, const WCHAR *path)
{
    u8 fid[16];
    u32 st = smb_create(c, tid, path, FA_READ_DATA | FA_READ_ATTRIBUTES | FA_SYNCHRONIZE, SHARE_ALL, DISP_CREATE,
                        OPT_DIRECTORY, 0, fid, 0);
    if (st == ST_OK) smb_close(c, tid, fid);
    return st;
}

u32 smb_delete(smb_conn *c, u32 tid, const WCHAR *path, int isdir)
{
    /* FileDispositionInformation zamiast DELETE_ON_CLOSE - zwraca np. DIRECTORY_NOT_EMPTY od razu */
    u8 fid[16], one = 1;
    u32 st2, st = smb_create(c, tid, path, FA_DELETE | FA_READ_ATTRIBUTES | FA_SYNCHRONIZE, SHARE_ALL, DISP_OPEN,
                             isdir ? OPT_DIRECTORY : OPT_NON_DIRECTORY, 0, fid, 0);
    if (st != ST_OK) return st;
    st = smb_set_info(c, tid, fid, 13, &one, 1);
    st2 = smb_close(c, tid, fid);
    return st != ST_OK ? st : st2;
}

u32 smb_rename(smb_conn *c, u32 tid, const WCHAR *from, const WCHAR *to, int replace)
{
    u8 fid[16], *info;
    WCHAR np[1024];
    u32 nl = norm_path(to, np, 1024) * 2, st, st2;
    st = smb_create(c, tid, from, FA_DELETE | FA_READ_ATTRIBUTES | FA_SYNCHRONIZE, SHARE_ALL, DISP_OPEN, 0, 0, fid, 0);
    if (st != ST_OK) return st;
    info = (u8 *)mem_alloc(20 + nl);
    info[0] = (u8)(replace ? 1 : 0);
    wr32(info + 16, nl);
    memcpy(info + 20, np, nl);
    st = smb_set_info(c, tid, fid, 10, info, 20 + nl);     /* FileRenameInformation */
    mem_free(info);
    st2 = smb_close(c, tid, fid);
    return st != ST_OK ? st : st2;
}

/* QUERY_INFO: InfoType 1 = plik, 2 = system plikow */
static u32 query_info(smb_conn *c, u32 tid, const u8 fid[16], u8 type, u8 cls, u8 *out, u32 outmax, u32 *outlen)
{
    u8 *b = req_begin(c, CMD_QUERY_INFO, tid, 41);
    u32 st, oo, ol;
    if (!b) return SMBE_PROTO;
    wr16(b, 41);
    b[2] = type; b[3] = cls;
    wr32(b + 4, outmax);
    memcpy(b + 24, fid, 16);
    st = transact(c, 41);
    if (st != ST_OK) return st;
    b = c->resp + HDR;
    oo = rd16(b + 2); ol = rd32(b + 4);
    if (oo + ol > c->resp_len || ol > outmax) return SMBE_PROTO;
    memcpy(out, c->resp + oo, ol);
    *outlen = ol;
    return ST_OK;
}

u32 smb_query_file(smb_conn *c, u32 tid, const u8 fid[16], smb_fileinfo *fi)
{
    u8 b[56];
    u32 n, st = query_info(c, tid, fid, 1, 34, b, sizeof(b), &n);    /* FileNetworkOpenInformation */
    if (st != ST_OK) return st;
    if (n < 52) return SMBE_PROTO;
    fi->ctime = rd64(b); fi->atime = rd64(b + 8); fi->mtime = rd64(b + 16); fi->chtime = rd64(b + 24);
    fi->alloc = rd64(b + 32); fi->size = rd64(b + 40); fi->attr = rd32(b + 48);
    return ST_OK;
}

u32 smb_query_fs(smb_conn *c, u32 tid, u64 *total_units, u64 *free_units, u32 *sec_per_unit, u32 *bytes_per_sec)
{
    u8 fid[16], b[32];
    u32 n, st = smb_create(c, tid, L"", FA_READ_ATTRIBUTES | FA_SYNCHRONIZE, SHARE_ALL, DISP_OPEN, OPT_DIRECTORY, 0, fid, 0);
    if (st != ST_OK) return st;
    st = query_info(c, tid, fid, 2, 3, b, sizeof(b), &n);               /* FileFsSizeInformation */
    smb_close(c, tid, fid);
    if (st != ST_OK) return st;
    if (n < 24) return SMBE_PROTO;
    *total_units = rd64(b); *free_units = rd64(b + 8); *sec_per_unit = rd32(b + 16); *bytes_per_sec = rd32(b + 20);
    return ST_OK;
}

u32 smb_set_basic(smb_conn *c, u32 tid, const u8 fid[16], u64 ctime, u64 atime, u64 mtime, u32 attr)
{
    u8 info[40];
    memset(info, 0, sizeof(info));
    wr64(info, ctime); wr64(info + 8, atime); wr64(info + 16, mtime);
    wr32(info + 32, attr);
    return smb_set_info(c, tid, fid, 4, info, 40);
}

u32 smb_set_eof(smb_conn *c, u32 tid, const u8 fid[16], u64 size)
{
    u8 info[8];
    wr64(info, size);
    return smb_set_info(c, tid, fid, 20, info, 8);           /* FileEndOfFileInformation */
}

u32 smb_set_times(smb_conn *c, u32 tid, const u8 fid[16], u64 mtime)
{
    u8 info[40];
    memset(info, 0, sizeof(info));
    wr64(info + 16, mtime);                                 /* LastWriteTime */
    return smb_set_info(c, tid, fid, 4, info, 40);          /* FileBasicInformation */
}

/* ---------------- enumeracja udzialow: DCE/RPC srvsvc NetrShareEnum ---------------- */
static const u8 SRVSVC_UUID[16] = { 0xc8,0x4f,0x32,0x4b,0x70,0x16,0xd3,0x01,0x12,0x78,0x5a,0x47,0xbf,0x6e,0xe1,0x88 };
static const u8 NDR_UUID[16]    = { 0x04,0x5d,0x88,0x8a,0xeb,0x1c,0xc9,0x11,0x9f,0xe8,0x08,0x00,0x2b,0x10,0x48,0x60 };

static void rpc_hdr(u8 *p, u8 type, u16 fraglen, u32 callid)
{
    p[0] = 5; p[1] = 0; p[2] = type; p[3] = 3;
    p[4] = 0x10; p[5] = 0; p[6] = 0; p[7] = 0;
    wr16(p + 8, fraglen); wr16(p + 10, 0); wr32(p + 12, callid);
}

/* czyta z potoku az do kompletu fragmentow (ostatni z PFC_LAST_FRAG) */
static u32 rpc_read(smb_conn *c, u32 tid, const u8 fid[16], u8 **out, u32 *outlen)
{
    u8 *acc = 0, *tmp;
    u32 len = 0, cap = 0, st, got;
    u32 chunk = smb_chunk(c);
    tmp = (u8 *)mem_alloc(chunk);
    for (;;) {
        u32 pos = 0;
        int done = 0;
        st = smb_read(c, tid, fid, 0, chunk, tmp, &got);
        if (st != ST_OK && st != ST_BUFFER_OVERFLOW) break;
        if (!ensure(&acc, &cap, len + got)) { st = SMBE_PROTO; break; }
        memcpy(acc + len, tmp, got); len += got;
        while (pos + 16 <= len) {
            u32 fl = rd16(acc + pos + 8);
            if (fl < 16) { st = SMBE_PROTO; done = 1; break; }
            if (pos + fl > len) break;
            if (acc[pos + 3] & 2) { done = 1; break; }
            pos += fl;
        }
        if (done) break;
        if (!got) { st = SMBE_PROTO; break; }
    }
    mem_free(tmp);
    if (st != ST_OK && st != ST_BUFFER_OVERFLOW) { mem_free(acc); return st; }
    *out = acc; *outlen = len;
    return ST_OK;
}

static int ndr_str(const u8 *s, u32 len, u32 *p, WCHAR *out, u32 max)
{
    u32 act, i;
    *p = (*p + 3) & ~3u;
    if (*p + 12 > len) return 0;
    act = rd32(s + *p + 8);
    *p += 12;
    if (*p + act * 2 > len) return 0;
    for (i = 0; i < act && i + 1 < max; i++) out[i] = (WCHAR)rd16(s + *p + i * 2);
    out[i] = 0;
    if (i && out[i - 1] == 0) {}
    *p += act * 2;
    return 1;
}

u32 smb_enum_shares(smb_conn *c, smb_share_fn cb, void *ud)
{
    u32 tid, st, wrote, plen, i, rlen, slen = 0;
    u8 fid[16], pdu[512], *resp = 0, *stub = 0;
    u32 p;
    st = smb_tree_connect(c, L"IPC$", &tid);
    if (st != ST_OK) return st;
    st = smb_create(c, tid, L"srvsvc", 0x0012019F, SHARE_ALL, DISP_OPEN, 0, 0, fid, 0);
    if (st != ST_OK) return st;

    /* BIND */
    memset(pdu, 0, 72);
    rpc_hdr(pdu, 11, 72, 1);
    wr16(pdu + 16, 4280); wr16(pdu + 18, 4280);
    pdu[24] = 1;                                     /* n_context_elem */
    wr16(pdu + 28, 0); pdu[30] = 1;                  /* context id, n_transfer_syn */
    memcpy(pdu + 32, SRVSVC_UUID, 16); wr16(pdu + 48, 3); wr16(pdu + 50, 0);
    memcpy(pdu + 52, NDR_UUID, 16); wr32(pdu + 68, 2);
    st = smb_write(c, tid, fid, 0, pdu, 72, &wrote);
    if (st == ST_OK) st = rpc_read(c, tid, fid, &resp, &rlen);
    if (st == ST_OK && (rlen < 24 || resp[2] != 12)) st = SMBE_PROTO;
    mem_free(resp); resp = 0;
    if (st != ST_OK) { smb_close(c, tid, fid); return st; }

    /* REQUEST NetrShareEnum (opnum 15), poziom 1 */
    {
        WCHAR srv[300];
        u32 n, q = 24;
        w_ncpy(srv, L"\\\\", 300); w_ncat(srv, c->host, 300);
        n = w_len(srv) + 1;
        if (n > 200) n = 200;
        memset(pdu, 0, sizeof(pdu));
        wr32(pdu + q, 0x00020000); q += 4;
        wr32(pdu + q, n); wr32(pdu + q + 4, 0); wr32(pdu + q + 8, n); q += 12;
        for (i = 0; i < n; i++) wr16(pdu + q + i * 2, i + 1 < n ? srv[i] : 0);
        q += n * 2; q = (q + 3) & ~3u;
        wr32(pdu + q, 1); q += 4;                     /* Level */
        wr32(pdu + q, 1); q += 4;                     /* union switch */
        wr32(pdu + q, 0x00020004); q += 4;            /* wskaznik na kontener */
        wr32(pdu + q, 0); q += 4;                     /* EntriesRead */
        wr32(pdu + q, 0); q += 4;                     /* Buffer = NULL */
        wr32(pdu + q, 0xFFFFFFFF); q += 4;            /* PreferedMaximumLength */
        wr32(pdu + q, 0x00020008); q += 4;            /* ResumeHandle */
        wr32(pdu + q, 0); q += 4;
        rpc_hdr(pdu, 0, (u16)q, 2);
        wr32(pdu + 16, q - 24);
        wr16(pdu + 20, 0);
        wr16(pdu + 22, 15);
        plen = q;
    }
    st = smb_write(c, tid, fid, 0, pdu, plen, &wrote);
    if (st == ST_OK) st = rpc_read(c, tid, fid, &resp, &rlen);
    smb_close(c, tid, fid);
    if (st != ST_OK) return st;

    /* sklej dane ze wszystkich fragmentow */
    stub = (u8 *)mem_alloc(rlen);
    for (p = 0; p + 24 <= rlen;) {
        u32 fl = rd16(resp + p + 8), al = rd16(resp + p + 10);
        if (resp[p + 2] == 3) { st = (p + 28 <= rlen) ? rd32(resp + p + 24) : SMBE_PROTO; break; }
        if (resp[p + 2] != 2 || fl < 24 || p + fl > rlen) { st = SMBE_PROTO; break; }
        {
            u32 dl = fl - 24 - (al ? al + 8 : 0);
            if (dl > fl) { st = SMBE_PROTO; break; }
            memcpy(stub + slen, resp + p + 24, dl);
            slen += dl;
        }
        p += fl;
    }
    mem_free(resp);
    if (st != ST_OK) { mem_free(stub); return st; }

    /* NDR: SHARE_ENUM_STRUCT */
    {
        u32 cnt, arr, k;
        u32 *np, *ty, *rp;
        p = 0;
        if (slen < 20) { mem_free(stub); return SMBE_PROTO; }
        p = 8;                                        /* Level, switch */
        if (!rd32(stub + p)) { mem_free(stub); return SMBE_PROTO; }
        p += 4;
        cnt = rd32(stub + p); arr = rd32(stub + p + 4); p += 8;
        if (!arr || !cnt) { mem_free(stub); return ST_OK; }
        p += 4;                                       /* max_count */
        if (cnt > 4096 || p + cnt * 12 > slen) { mem_free(stub); return SMBE_PROTO; }
        np = (u32 *)mem_alloc(cnt * 4); ty = (u32 *)mem_alloc(cnt * 4); rp = (u32 *)mem_alloc(cnt * 4);
        for (k = 0; k < cnt; k++) {
            np[k] = rd32(stub + p); ty[k] = rd32(stub + p + 4); rp[k] = rd32(stub + p + 8);
            p += 12;
        }
        for (k = 0; k < cnt; k++) {
            WCHAR name[260], rem[260];
            name[0] = rem[0] = 0;
            if (np[k] && !ndr_str(stub, slen, &p, name, 260)) break;
            if (rp[k] && !ndr_str(stub, slen, &p, rem, 260)) break;
            if (cb(ud, name, ty[k], rem)) break;
        }
        mem_free(np); mem_free(ty); mem_free(rp);
    }
    mem_free(stub);
    return ST_OK;
}

/* ---------------- teksty ---------------- */
const char *smb_dialect_name(u16 d)
{
    switch (d) {
    case 0x0202: return "SMB 2.0.2";
    case 0x0210: return "SMB 2.1";
    case 0x0300: return "SMB 3.0";
    case 0x0302: return "SMB 3.0.2";
    case 0x0311: return "SMB 3.1.1";
    }
    return "SMB ?";
}

const char *smb_strerror(u32 st)
{
    switch (st) {
    case ST_OK: return "OK";
    case SMBE_NET: return T("Błąd sieci lub zerwane połączenie");
    case SMBE_PROTO: return T("Nieprawidłowa odpowiedź serwera");
    case SMBE_CRYPTO: return T("Błąd kryptograficzny (szyfrowanie/podpis)");
    case SMBE_CANCEL: return T("Przerwano");
    case SMBE_NOTSUP: return T("Serwer nie obsługuje wymaganych funkcji (SMB2/3 lub szyfrowanie)");
    case SMBE_RESOLVE: return T("Nie można odnaleźć hosta");
    case ST_ACCESS_DENIED: return T("Odmowa dostępu");
    case ST_LOGON_FAILURE: return T("Błędna nazwa użytkownika lub hasło");
    case 0xC000006E: return T("Ograniczenia konta uniemożliwiają logowanie");
    case 0xC0000072: return T("Konto jest wyłączone");
    case 0xC0000071: return T("Hasło wygasło");
    case 0xC0000234: return T("Konto jest zablokowane");
    case 0xC000015B: return T("Użytkownik nie ma uprawnień do tego typu logowania");
    case ST_OBJECT_NAME_NOT_FOUND: return T("Nie znaleziono pliku");
    case ST_OBJECT_PATH_NOT_FOUND: return T("Nie znaleziono ścieżki");
    case ST_OBJECT_NAME_COLLISION: return T("Obiekt o tej nazwie już istnieje");
    case 0xC0000033: return T("Nieprawidłowa nazwa obiektu");
    case ST_BAD_NETWORK_NAME: return T("Udział nie istnieje");
    case 0xC0000043: return T("Plik jest używany przez inny proces");
    case 0xC0000101: return T("Katalog nie jest pusty");
    case 0xC0000103: return T("To nie jest katalog");
    case 0xC00000BA: return T("To jest katalog");
    case 0xC0000121: return T("Nie można usunąć (atrybut tylko do odczytu?)");
    case 0xC000007F: return T("Brak miejsca na dysku");
    case 0xC00000BB: return T("Operacja nieobsługiwana");
    case 0xC0000024: return T("Niezgodny typ obiektu");
    case 0xC000000D: return T("Nieprawidłowy parametr");
    case 0xC0000010: return T("Nieprawidłowe żądanie");
    case 0xC00000CA: return T("Sieć jest zajęta");
    case 0xC0000203: return T("Sesja wygasła");
    case 0xC000035C: return T("Sesja wygasła (wymagane ponowne logowanie)");
    case 0xC0000204: return T("Udział wymaga szyfrowania lub podpisywania");
    case ST_END_OF_FILE: return T("Koniec pliku");
    case 0xC0000064: return T("Nie ma takiego użytkownika");
    case 0x00000005: return T("Odmowa dostępu (RPC)");
    }
    {
        static char buf[48];
        fmt(buf, sizeof(buf), T("Błąd NTSTATUS 0x%08lX"), (unsigned long)st);
        return buf;
    }
}
