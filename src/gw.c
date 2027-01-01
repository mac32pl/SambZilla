/* gw.c - lokalna bramka: minimalny serwer SMB1 (dialekt NT LM 0.12, nazwy OEM, kody bledow DOS)
 * nasluchujacy na 127.0.0.1:139. Kazde zadanie klienta sieci Microsoft (Win9x/NT) jest tlumaczone
 * na SMB2/3 do prawdziwego serwera przez osobne polaczenie smb_conn. Dzieki temu udzial SMB3 mozna
 * zamontowac jako zwykly dysk sieciowy (net use / Mapuj dysk sieciowy).
 *
 * Bezpieczenstwo: bramka przyjmuje dowolne poswiadczenia klienta i dziala z uprawnieniami konta
 * podanego w SambZilla, dlatego domyslnie slucha wylacznie na adresie petli zwrotnej. */
#include "rt.h"
#include <winsock.h>
#include "smb2.h"
#include "crypto.h"
#include "gw.h"
#include "lang.h"

#define MAXCL     4
#define MAXTREES  16
#define MAXFIDS   256
#define MAXSRCH   32
#define BUFSZ     (0x20000 + 256)
#define SRV_MAXBUF 61440            /* MaxBufferSize ogloszony klientowi */

/* klasy bledow DOS */
#define ERRDOS 1
#define ERRSRV 2
#define ERRHRD 3
#define DERR(cls, code) (((u32)(cls) << 16) | (u32)(code))
#define E_BADFUNC   DERR(ERRDOS, 1)
#define E_BADFILE   DERR(ERRDOS, 2)
#define E_BADPATH   DERR(ERRDOS, 3)
#define E_NOFIDS    DERR(ERRDOS, 4)
#define E_NOACCESS  DERR(ERRDOS, 5)
#define E_BADFID    DERR(ERRDOS, 6)
#define E_NOMEM     DERR(ERRDOS, 8)
#define E_NOFILES   DERR(ERRDOS, 18)
#define E_BADSHARE  DERR(ERRDOS, 32)
#define E_LOCK      DERR(ERRDOS, 33)
#define E_FILEXISTS DERR(ERRDOS, 80)
#define E_BADPARAM  DERR(ERRDOS, 87)
#define E_BADNAME   DERR(ERRDOS, 123)
#define E_BADLEVEL  DERR(ERRDOS, 124)
#define E_DIRNOTEMPTY DERR(ERRDOS, 145)
#define E_SRVERROR  DERR(ERRSRV, 1)
#define E_BADPW     DERR(ERRSRV, 2)
#define E_SRVACCESS DERR(ERRSRV, 4)
#define E_INVTID    DERR(ERRSRV, 5)
#define E_INVNETNAME DERR(ERRSRV, 6)
#define E_NOSUPPORT DERR(ERRSRV, 0xFFFF)
#define E_GENERAL   DERR(ERRHRD, 31)
#define E_DISKFULL  DERR(ERRHRD, 39)

typedef struct gent { WCHAR *name; smb_fileinfo fi; } gent;
typedef struct gsrch { int used; gent *e; int n, pos; } gsrch;
typedef struct gfile { int used, tree; u8 fid[16]; u64 size; WCHAR *path; } gfile;
typedef struct gtree { int used, ipc; WCHAR share[96]; } gtree;
typedef struct gcl {
    SOCKET s;
    u8 *rb, *sb, *tmp;              /* odbior, odpowiedz, bufor roboczy (dane TRANS2) */
    u32 maxbuf;                     /* MaxBufferSize klienta */
    gtree trees[MAXTREES];
    gfile files[MAXFIDS];
    gsrch srch[MAXSRCH];
} gcl;

typedef struct rq {
    gcl *c;
    const u8 *q; u32 len;           /* zadanie SMB od 0xFF 'SMB' */
    u8 *rs;                         /* odpowiedz od naglowka */
    u16 tid;
    int noresp;
} rq;

static smb_conn g_up;
static char g_host[256], g_user[128], g_dom[128], g_pass[128], g_bind[64];
static u16 g_port;
static int g_enc, g_smb3;
static gw_log_fn g_log;
static HANDLE g_th;
static SOCKET g_ls = INVALID_SOCKET;
static volatile LONG g_stop;
static gcl *g_cl[MAXCL];
static s64 g_bias;                  /* UTC - czas lokalny, w jednostkach 100 ns */
static const WCHAR *g_curshare = L"";  /* udzial biezacego zadania (ustawia tree_get), klucz aliasow nazw */
static u32 g_curutid;                  /* TID serwera dla g_curshare */
static int g_curutid_ok;
static int g_trace;                    /* GatewayTrace=1: loguj kazda komende */

#define EPOCH_FT 116444736000000000ULL

/* ------------------------------------------------------------------ narzedzia */
static HANDLE g_tf = INVALID_HANDLE_VALUE;     /* plik sladu (tryb GatewayTrace) */
/* Wpisy dziennika czekaja w kolejce, a okno odbiera je przez gw_poll(). Watek bramki nie moze
 * wolac user32 (PostMessage itp.): na Win9x wymaga to blokady Win16Mutex, ktora trzyma jadro
 * czekajace na nasza odpowiedz (np. tworzac proces z katalogiem roboczym na dysku sieciowym).
 * Skutkiem bylo zakleszczenie do czasu, az redirector zrezygnuje (ok. 55 s). */
#define LOGQ 256
static CRITICAL_SECTION g_lq_cs;
static int g_lq_init;
static char *g_lq[LOGQ];
static int g_lq_lvl[LOGQ];
static int g_lq_head, g_lq_n;
/* Watek bramki nie pisze tez sam do pliku sladu: gdy redirector Win9x czeka na nasza odpowiedz
 * w trakcie operacji na dysku sieciowym (np. CreateProcess z katalogiem roboczym Y:\), menedzer
 * IFS trzyma blokade, na ktorej zawisa zapis na dysk lokalny. Plik zapisuje gw_poll(). */
static void gl_out(int lvl, const char *s)
{
    char ts[16];
    u32 l, tl;
    char *c;
    SYSTEMTIME t;
    if (!g_lq_init) return;
    GetLocalTime(&t);
    fmt(ts, sizeof(ts), "%02d:%02d:%02d.%03d ", t.wHour, t.wMinute, t.wSecond, t.wMilliseconds);
    tl = str_len(ts);                                      /* znacznik czasu tylko dla pliku sladu */
    l = str_len(s);
    c = (char *)mem_alloc(tl + l + 1);
    memcpy(c, ts, tl);
    memcpy(c + tl, s, l + 1);
    EnterCriticalSection(&g_lq_cs);
    if (g_lq_n == LOGQ) {                                  /* pelna: porzuc najstarszy */
        mem_free(g_lq[g_lq_head]);
        g_lq_head = (g_lq_head + 1) % LOGQ; g_lq_n--;
    }
    g_lq[(g_lq_head + g_lq_n) % LOGQ] = c;
    g_lq_lvl[(g_lq_head + g_lq_n) % LOGQ] = lvl;
    g_lq_n++;
    LeaveCriticalSection(&g_lq_cs);
}
static void glog(int lvl, const char *f, const char *a)
{
    char b[600];
    fmt(b, sizeof(b), T(f), a ? a : "");
    gl_out(lvl, b);
}
static void glogx(int lvl, const char *f, u32 x)
{
    char b[300];
    fmt(b, sizeof(b), T(f), x);
    gl_out(lvl, b);
}

static u64 ft64(const FILETIME *f) { return ((u64)f->dwHighDateTime << 32) | f->dwLowDateTime; }
static void ft_set(FILETIME *f, u64 v) { f->dwLowDateTime = (DWORD)v; f->dwHighDateTime = (DWORD)(v >> 32); }
static void tz_init(void)
{
    FILETIME u, l;
    GetSystemTimeAsFileTime(&u);
    FileTimeToLocalFileTime(&u, &l);
    g_bias = (s64)ft64(&u) - (s64)ft64(&l);
}
static u32 ft2ut(u64 ft)            /* FILETIME -> UTIME (sekundy od 1970, czas lokalny serwera) */
{
    s64 loc = (s64)ft - g_bias;
    if (!ft || loc < (s64)EPOCH_FT) return 0;
    return (u32)((u64)(loc - (s64)EPOCH_FT) / 10000000ULL);
}
static u64 ut2ft(u32 ut) { return (u64)((s64)ut * 10000000LL + (s64)EPOCH_FT + g_bias); }
static void ft2dos(u64 ft, u8 *date, u8 *time)
{
    FILETIME f, l;
    WORD d = 0, t = 0;
    if (ft) { ft_set(&f, ft); FileTimeToLocalFileTime(&f, &l); FileTimeToDosDateTime(&l, &d, &t); }
    wr16(date, d); wr16(time, t);
}
static u64 dos2ft(u16 d, u16 t)
{
    FILETIME f, l;
    if (!d) return 0;
    if (!DosDateTimeToFileTime(d, t, &l)) return 0;
    LocalFileTimeToFileTime(&l, &f);
    return ft64(&f);
}

static WCHAR *oem2w(const u8 *s, u32 max)
{
    u32 n = 0;
    int r;
    WCHAR *w;
    while (n < max && s[n]) n++;
    w = (WCHAR *)mem_alloc((n + 1) * 2);
    r = n ? MultiByteToWideChar(CP_OEMCP, 0, (const char *)s, (int)n, w, (int)n) : 0;
    w[r > 0 ? r : 0] = 0;
    return w;
}
static u32 w2oem(const WCHAR *w, int wl, u8 *out, u32 max)   /* bez NUL; zwraca dlugosc */
{
    int r;
    if (wl < 0) wl = (int)w_len(w);
    if (!wl) return 0;
    r = WideCharToMultiByte(CP_OEMCP, 0, w, wl, (char *)out, (int)max, "_", NULL);
    return r > 0 ? (u32)r : 0;
}
static WCHAR wup(WCHAR c) { return (c >= 'a' && c <= 'z') ? (WCHAR)(c - 32) : c; }
static int w_ieq(const WCHAR *a, const WCHAR *b)
{
    for (;; a++, b++) { if (wup(*a) != wup(*b)) return 0; if (!*a) return 1; }
}
static int w_eq(const WCHAR *a, const WCHAR *b) { for (; *a == *b; a++, b++) if (!*a) return 1; return 0; }
static int has_wild(const WCHAR *p)
{
    for (; *p; p++) if (*p == '*' || *p == '?' || *p == '<' || *p == '>') return 1;
    return 0;
}
static int wmatch(const WCHAR *p, const WCHAR *s)
{
    for (;;) {
        if (*p == '*') {
            while (*p == '*') p++;
            if (!*p) return 1;
            for (; *s; s++) if (wmatch(p, s)) return 1;
            return wmatch(p, s);
        }
        if (!*s) {      /* DOS: koncowe ?, . i * moga dopasowac pusty ciag */
            for (; *p; p++) if (*p != '?' && *p != '.' && *p != '*') return 0;
            return 1;
        }
        if (!*p) return 0;
        if (*p != '?' && wup(*p) != wup(*s)) return 0;
        p++; s++;
    }
}
static void wild_norm(WCHAR *p)      /* znaki wieloznaczne NT (<>") -> DOS; *.* -> * */
{
    WCHAR *q;
    for (q = p; *q; q++) { if (*q == '<') *q = '*'; else if (*q == '>') *q = '?'; else if (*q == '"') *q = '.'; }
    if (p[0] == '*' && p[1] == '.' && p[2] == '*' && !p[3]) p[1] = 0;
}
/* dzieli "\a\b\wzor" na katalog "\a\b" i wzorzec (wskaznik wewnatrz bufora) */
static WCHAR *split_last(WCHAR *path)
{
    WCHAR *s = path, *q;
    for (q = path; *q; q++) if (*q == '\\' || *q == '/') s = q;
    if (*s == '\\' || *s == '/') { *s = 0; return s + 1; }
    return s;      /* brak separatora: caly ciag to wzorzec, katalog = "" */
}
static WCHAR *wbase(WCHAR *p) { WCHAR *b = p, *q; for (q = p; *q; q++) if (*q == 0x5C || *q == 0x2F) b = q + 1; return b; }
static int is_root(const WCHAR *p) { while (*p == '\\' || *p == '/') p++; return !*p; }

static u32 map_err(u32 st)
{
    switch (st) {
    case ST_OK: return 0;
    case 0xC000000F: case ST_OBJECT_NAME_NOT_FOUND: return E_BADFILE;
    case ST_OBJECT_PATH_NOT_FOUND: case 0xC0000103: case 0xC0000039: return E_BADPATH;
    case 0xC0000033: return E_BADNAME;
    case ST_ACCESS_DENIED: case 0xC00000BA: case 0xC0000056: case 0xC0000121: return E_NOACCESS;
    case ST_OBJECT_NAME_COLLISION: return E_FILEXISTS;
    case 0xC0000043: return E_BADSHARE;
    case 0xC0000054: case 0xC0000055: return E_LOCK;
    case 0xC0000101: return E_DIRNOTEMPTY;
    case 0xC000007F: return E_DISKFULL;
    case ST_BAD_NETWORK_NAME: return E_INVNETNAME;
    case ST_LOGON_FAILURE: return E_BADPW;
    case 0xC0000008: return E_BADFID;
    case 0xC000000D: return E_BADPARAM;
    case ST_NO_MORE_FILES: return E_NOFILES;
    default: return E_GENERAL;
    }
}

/* ------------------------------------------------------------------ polaczenie z serwerem SMB2/3 */
static u32 up_ensure(void)
{
    smb_opts o;
    u32 st;
    if (g_up.connected) return ST_OK;
    memset(&o, 0, sizeof(o));
    o.host = g_host; o.port = g_port; o.user = g_user; o.domain = g_dom; o.pass = g_pass;
    o.require_encryption = g_enc; o.min_dialect = g_smb3 ? 0x0300 : 0;
    st = smb_connect(&g_up, &o);
    if (st != ST_OK) glog(1, "Bramka: nie można połączyć się z serwerem %s", g_host);
    return st;
}
static void up_check(u32 st)        /* po bledzie sieci/protokolu: przy nastepnym zadaniu polacz od nowa */
{
    if (st == SMBE_NET || st == SMBE_PROTO || st == SMBE_CRYPTO) {
        smb_disconnect(&g_up);
        glog(1, "Bramka: zerwane połączenie z serwerem, nastąpi ponowne połączenie%s", 0);
    }
}
static u32 up_tree(gcl *c, int t, u32 *utid)
{
    u32 st = up_ensure();
    if (st == ST_OK) st = smb_tree_connect(&g_up, c->trees[t].share, utid);
    if (st == ST_OK) { g_curutid = *utid; g_curutid_ok = 1; }
    up_check(st);
    return st;
}

/* ------------------------------------------------------------------ bloki odpowiedzi */
#define WP(o, i) ((o) + 1 + 2 * (i))          /* adres slowa i */
#define BP(o, wc) ((o) + 3 + 2 * (wc))        /* poczatek bajtow */
static u32 fin(u8 *o, int wc, u32 bc) { o[0] = (u8)wc; wr16(o + 1 + 2 * wc, (u16)bc); return 3 + 2 * wc + bc; }
static void andx_init(u8 *o) { o[1] = 0xFF; o[2] = 0; wr16(o + 3, 0); }

static int tree_get(rq *r)
{
    int t = (int)r->tid - 1;
    if (t < 0 || t >= MAXTREES || !r->c->trees[t].used) return -1;
    g_curshare = r->c->trees[t].share;
    return t;
}
static gfile *fid_get(rq *r, u16 fid)
{
    int i = (int)fid - 1;
    if (i < 0 || i >= MAXFIDS || !r->c->files[i].used) return 0;
    g_curshare = r->c->trees[r->c->files[i].tree].share;
    return &r->c->files[i];
}
/* ------------------------------------------------------------------ aliasy nazw spoza strony kodowej OEM
 * Nazwa, ktorej nie da sie wiernie zapisac w OEM (np. "plik_ąę.txt" na angielskim Win98), jest
 * pokazywana klientowi jako przyblizenie ("plik_ae.txt"). Zapamietujemy pare (katalog, alias) ->
 * prawdziwa nazwa i zamieniamy alias z powrotem w kazdej sciezce od klienta. */
#define MAXALIAS 2048
typedef struct galias { WCHAR *share, *dir, *alias, *real; } galias;
static galias g_al[MAXALIAS];
static int g_nal, g_alrr;

static const WCHAR *dir_norm(const WCHAR *d) { while (*d == '\\' || *d == '/') d++; return d; }
static int dir_eq(const WCHAR *a, const WCHAR *b)          /* bez rozroznienia wielkosci, '/' == '\' */
{
    a = dir_norm(a); b = dir_norm(b);
    for (;; a++, b++) {
        WCHAR x = *a == '/' ? '\\' : wup(*a), y = *b == '/' ? '\\' : wup(*b);
        if (x == '\\' && !a[1]) x = 0;                      /* koncowy separator */
        if (y == '\\' && !b[1]) y = 0;
        if (x != y) return 0;
        if (!x) return 1;
    }
}
static const WCHAR *alias_real(const WCHAR *dir, const WCHAR *name)
{
    int i;
    for (i = 0; i < g_nal; i++) if (w_ieq(g_al[i].alias, name) && dir_eq(g_al[i].dir, dir) && w_ieq(g_al[i].share, g_curshare)) return g_al[i].real;
    return 0;
}
static const WCHAR *alias_of(const WCHAR *dir, const WCHAR *real)
{
    int i;
    for (i = 0; i < g_nal; i++) if (w_eq(g_al[i].real, real) && dir_eq(g_al[i].dir, dir) && w_ieq(g_al[i].share, g_curshare)) return g_al[i].alias;
    return 0;
}
static void alias_add(const WCHAR *dir, const WCHAR *alias, const WCHAR *real)
{
    galias *a;
    if (g_nal < MAXALIAS) a = &g_al[g_nal++];
    else { a = &g_al[g_alrr++ % MAXALIAS]; mem_free(a->share); mem_free(a->dir); mem_free(a->alias); mem_free(a->real); }
    a->share = w_dup(g_curshare);
    a->dir = w_dup(dir_norm(dir)); a->alias = w_dup(alias); a->real = w_dup(real);
}
static void alias_clear(void)
{
    int i;
    for (i = 0; i < g_nal; i++) { mem_free(g_al[i].share); mem_free(g_al[i].dir); mem_free(g_al[i].alias); mem_free(g_al[i].real); }
    g_nal = 0; g_alrr = 0;
}

/* zamienia aliasy w kolejnych skladowych sciezki na prawdziwe nazwy; zwalnia wejscie */
static void alias_lazy(const WCHAR *dir);
static WCHAR *alias_fix(WCHAR *p)
{
    WCHAR *out, *seg, *q;
    u32 cap, n;
    if (!g_curutid_ok && !g_nal) return p;
    cap = w_len(p) * 2 + 520;
    out = (WCHAR *)mem_alloc(cap * 2);
    out[0] = 0; n = 0;
    q = p;
    while (*q) {
        const WCHAR *real;
        WCHAR save;
        while (*q == '\\' || *q == '/') q++;
        if (!*q) break;
        seg = q;
        while (*q && *q != '\\' && *q != '/') q++;
        save = *q; *q = 0;
        real = alias_real(out, seg);
        if (!real && !has_wild(seg)) { alias_lazy(out); real = alias_real(out, seg); }
        if (!real) real = seg;
        if (n + w_len(real) + 2 >= cap) { *q = save; break; }
        out[n++] = '\\';
        w_ncpy(out + n, real, cap - n);
        n += w_len(real);
        *q = save;
    }
    out[n] = 0;
    mem_free(p);
    return out;
}
static WCHAR *cpath(const u8 *s, u32 max) { return alias_fix(oem2w(s, max)); }

static WCHAR *bpath(const u8 *b, u32 bc)      /* sciezka z opcjonalnym znacznikiem formatu 0x04 */
{
    if (bc && b[0] == 0x04) { b++; bc--; }
    return cpath(b, bc);
}

/* wspolny poczatek handlerow plikowych: sprawdz drzewo i pobierz TID serwera */
#define DISK_TREE() \
    int t = tree_get(r); u32 utid, st_; \
    if (t < 0) return E_INVTID; \
    if (r->c->trees[t].ipc) return E_NOACCESS; \
    st_ = up_tree(r->c, t, &utid); \
    if (st_ != ST_OK) return map_err(st_)

/* ------------------------------------------------------------------ NEGOTIATE / SESSION / TREE */
static u32 h_negotiate(rq *r, int wc, const u8 *w, u32 bc, const u8 *b, u8 *o, u32 *ol)
{
    u32 i = 0, idx = 0, sel = 0xFFFF;
    u8 *p;
    FILETIME now;
    (void)wc; (void)w;
    while (i < bc) {
        if (b[i] != 0x02) break;
        if (i + 11 < bc && !memcmp(b + i + 1, "NT LM 0.12", 11)) sel = idx;
        i += 1 + str_len((const char *)b + i + 1) + 1;
        idx++;
    }
    if (sel == 0xFFFF) {
        glog(1, "Bramka: klient nie obsługuje dialektu NT LM 0.12%s", 0);
        wr16(WP(o, 0), 0xFFFF);
        *ol = fin(o, 1, 0);
        return 0;
    }
    p = o + 1;
    wr16(p, (u16)sel);
    p[2] = 0x03;                    /* uzytkownik + hasla szyfrowane (wyzwanie/odpowiedz) */
    wr16(p + 3, 10);                /* MaxMpxCount */
    wr16(p + 5, 1);                 /* MaxNumberVcs */
    wr32(p + 7, SRV_MAXBUF);
    wr32(p + 11, 65536);            /* MaxRawSize */
    wr32(p + 15, 0);                /* SessionKey */
    wr32(p + 19, 0x0008 | 0x0200);  /* CAP_LARGE_FILES | CAP_NT_FIND */
    GetSystemTimeAsFileTime(&now);
    wr32(p + 23, now.dwLowDateTime); wr32(p + 27, now.dwHighDateTime);
    wr16(p + 31, (u16)(short)(g_bias / 600000000LL));
    p[33] = 8;                      /* dlugosc wyzwania */
    p = BP(o, 17);
    rnd_bytes(p, 8);
    memcpy(p + 8, "WORKGROUP\0" GW_NAME "\0", sizeof("WORKGROUP\0" GW_NAME));
    *ol = fin(o, 17, 8 + sizeof("WORKGROUP\0" GW_NAME));
    return 0;
}

static u32 h_sesssetup(rq *r, int wc, const u8 *w, u32 bc, const u8 *b, u8 *o, u32 *ol)
{
    static const char nat[] = "Windows 4.0\0SambZilla\0WORKGROUP";
    (void)bc; (void)b;
    if (wc >= 3) { u16 mb = rd16(w + 4); r->c->maxbuf = mb >= 1024 ? mb : 1024; }
    wr16(r->rs + 28, 100);          /* UID */
    andx_init(o);
    wr16(WP(o, 2), 0);              /* Action */
    memcpy(BP(o, 3), nat, sizeof(nat));
    *ol = fin(o, 3, sizeof(nat));
    return 0;
}

static u32 h_logoff(rq *r, int wc, const u8 *w, u32 bc, const u8 *b, u8 *o, u32 *ol)
{
    (void)r; (void)wc; (void)w; (void)bc; (void)b;
    andx_init(o);
    *ol = fin(o, 2, 0);
    return 0;
}

static u32 h_treeconn(rq *r, int wc, const u8 *w, u32 bc, const u8 *b, u8 *o, u32 *ol)
{
    u32 pwlen, st, utid;
    WCHAR *path, *share;
    int t, ipc;
    u8 *p;
    if (wc < 4) return E_BADPARAM;
    pwlen = rd16(w + 6);
    if (pwlen > bc) return E_BADPARAM;
    path = oem2w(b + pwlen, bc - pwlen);
    share = split_last(path);
    ipc = w_ieq(share, L"IPC$");
    for (t = 0; t < MAXTREES && r->c->trees[t].used; t++) {}
    if (t == MAXTREES) { mem_free(path); return E_SRVERROR; }
    w_ncpy(r->c->trees[t].share, share, 96);
    mem_free(path);
    r->c->trees[t].ipc = ipc;
    if (!ipc) {
        st = up_tree(r->c, t, &utid);
        if (st != ST_OK) {
            char *a = w2utf8(r->c->trees[t].share);
            glog(1, "Bramka: nie można podłączyć udziału %s", a);
            mem_free(a);
            return st == ST_ACCESS_DENIED ? E_SRVACCESS : st == ST_BAD_NETWORK_NAME ? E_INVNETNAME : map_err(st);
        }
    }
    r->c->trees[t].used = 1;
    r->tid = (u16)(t + 1);
    wr16(r->rs + 24, r->tid);
    andx_init(o);
    wr16(WP(o, 2), 0x0001);         /* SMB_SUPPORT_SEARCH_BITS */
    p = BP(o, 3);
    if (ipc) { memcpy(p, "IPC\0\0", 5); *ol = fin(o, 3, 5); }
    else { memcpy(p, "A:\0NTFS\0", 8); *ol = fin(o, 3, 8); }
    {
        char *a = w2utf8(r->c->trees[t].share);
        glog(2, "Bramka: podłączono udział %s", a);
        mem_free(a);
    }
    return 0;
}

static u32 h_treedisc(rq *r, int wc, const u8 *w, u32 bc, const u8 *b, u8 *o, u32 *ol)
{
    int t = tree_get(r), i;
    (void)wc; (void)w; (void)bc; (void)b;
    if (t < 0) return E_INVTID;
    for (i = 0; i < MAXFIDS; i++) {
        gfile *f = &r->c->files[i];
        if (f->used && f->tree == t) {
            u32 utid;
            if (up_tree(r->c, t, &utid) == ST_OK) smb_close(&g_up, utid, f->fid);
            mem_free(f->path); memset(f, 0, sizeof(*f));
        }
    }
    r->c->trees[t].used = 0;
    *ol = fin(o, 0, 0);
    return 0;
}

static u32 h_echo(rq *r, int wc, const u8 *w, u32 bc, const u8 *b, u8 *o, u32 *ol)
{
    (void)r; (void)wc; (void)w;
    if (bc > 4096) bc = 4096;
    wr16(WP(o, 0), 1);
    memcpy(BP(o, 1), b, bc);
    *ol = fin(o, 1, bc);
    return 0;
}

static u32 h_empty(rq *r, int wc, const u8 *w, u32 bc, const u8 *b, u8 *o, u32 *ol)
{
    (void)r; (void)wc; (void)w; (void)bc; (void)b;
    *ol = fin(o, 0, 0);
    return 0;
}

/* ------------------------------------------------------------------ pliki */
static u32 dos_attr(u32 a) { return a & 0x37; }

static u32 open_common(rq *r, int t, u32 utid, const WCHAR *path, int acc, u32 disp, u32 attrs, gfile **out, smb_fileinfo *fi)
{
    u32 access, st;
    int i;
    u8 fid[16];
    switch (acc & 7) {
    case 1: access = FA_GENERIC_WRITE | FA_READ_ATTRIBUTES; break;
    case 2: access = FA_GENERIC_READ | FA_GENERIC_WRITE; break;
    default: access = FA_GENERIC_READ; break;
    }
    for (i = 0; i < MAXFIDS && r->c->files[i].used; i++) {}
    if (i == MAXFIDS) return E_NOFIDS;
    st = smb_create(&g_up, utid, path, access, SHARE_ALL, disp, OPT_NON_DIRECTORY, attrs, fid, fi);
    if (st != ST_OK) { up_check(st); return map_err(st); }
    r->c->files[i].used = 1;
    r->c->files[i].tree = t;
    memcpy(r->c->files[i].fid, fid, 16);
    r->c->files[i].size = fi->size;
    r->c->files[i].path = w_dup(path);
    *out = &r->c->files[i];
    return 0;
}
static u16 fid_num(rq *r, gfile *f) { return (u16)(f - r->c->files + 1); }

static u32 h_openx(rq *r, int wc, const u8 *w, u32 bc, const u8 *b, u8 *o, u32 *ol)
{
    u32 disp, e, act;
    u16 acc, ofun, fattr;
    WCHAR *path;
    gfile *f = 0;
    smb_fileinfo fi;
    DISK_TREE();
    if (wc < 15) return E_BADPARAM;
    acc = rd16(w + 6); fattr = rd16(w + 10); ofun = rd16(w + 16);
    switch (((ofun & 0x10) ? 4 : 0) | (ofun & 3)) {
    case 1: disp = DISP_OPEN; break;
    case 2: disp = 4; break;                       /* FILE_OVERWRITE */
    case 4: disp = DISP_CREATE; break;
    case 5: disp = DISP_OPEN_IF; break;
    case 6: disp = DISP_OVERWRITE_IF; break;
    default: return E_BADPARAM;
    }
    path = cpath(b, bc);
    e = open_common(r, t, utid, path, acc, disp, fattr & 0x27, &f, &fi);
    mem_free(path);
    if (e) return e;
    act = g_up.create_action == 2 ? 2 : g_up.create_action == 3 || g_up.create_action == 0 ? 3 : 1;
    andx_init(o);
    wr16(WP(o, 2), fid_num(r, f));
    wr16(WP(o, 3), (u16)dos_attr(fi.attr));
    wr32(WP(o, 4), ft2ut(fi.mtime));
    wr32(WP(o, 6), (u32)fi.size);
    wr16(WP(o, 8), acc & 7);
    wr16(WP(o, 9), 0);
    wr16(WP(o, 10), 0);
    wr16(WP(o, 11), (u16)act);
    wr16(WP(o, 12), 0); wr16(WP(o, 13), 0); wr16(WP(o, 14), 0);
    *ol = fin(o, 15, 0);
    return 0;
}

static u32 h_open(rq *r, int wc, const u8 *w, u32 bc, const u8 *b, u8 *o, u32 *ol)
{
    WCHAR *path;
    gfile *f = 0;
    smb_fileinfo fi;
    u32 e;
    DISK_TREE();
    if (wc < 2) return E_BADPARAM;
    path = bpath(b, bc);
    e = open_common(r, t, utid, path, rd16(w), DISP_OPEN, 0, &f, &fi);
    mem_free(path);
    if (e) return e;
    wr16(WP(o, 0), fid_num(r, f));
    wr16(WP(o, 1), (u16)dos_attr(fi.attr));
    wr32(WP(o, 2), ft2ut(fi.mtime));
    wr32(WP(o, 4), (u32)fi.size);
    wr16(WP(o, 6), rd16(w) & 7);
    *ol = fin(o, 7, 0);
    return 0;
}

static u32 h_create(rq *r, int wc, const u8 *w, u32 bc, const u8 *b, u8 *o, u32 *ol)   /* CREATE / CREATE_NEW */
{
    WCHAR *path;
    gfile *f = 0;
    smb_fileinfo fi;
    u32 e;
    DISK_TREE();
    if (wc < 3) return E_BADPARAM;
    path = bpath(b, bc);
    e = open_common(r, t, utid, path, 2, r->q[4] == 0x0F ? DISP_CREATE : DISP_OVERWRITE_IF, rd16(w) & 0x27, &f, &fi);
    mem_free(path);
    if (e) return e;
    wr16(WP(o, 0), fid_num(r, f));
    *ol = fin(o, 1, 0);
    return 0;
}

static u32 do_close(rq *r, gfile *f, u32 utime)
{
    u32 utid, st;
    if (up_tree(r->c, f->tree, &utid) == ST_OK) {
        if (utime && utime != 0xFFFFFFFF) smb_set_basic(&g_up, utid, f->fid, 0, 0, ut2ft(utime), 0);
        st = smb_close(&g_up, utid, f->fid);
        up_check(st);
    }
    mem_free(f->path);
    memset(f, 0, sizeof(*f));
    return 0;
}

static u32 h_close(rq *r, int wc, const u8 *w, u32 bc, const u8 *b, u8 *o, u32 *ol)
{
    gfile *f;
    (void)bc; (void)b;
    if (wc < 3) return E_BADPARAM;
    f = fid_get(r, rd16(w));
    if (!f) return E_BADFID;
    do_close(r, f, rd32(w + 2));
    *ol = fin(o, 0, 0);
    return 0;
}

static u32 read_up(gfile *f, u32 utid, u64 off, u32 want, u8 *dst, u32 *got)
{
    u32 st = ST_OK;
    *got = 0;
    while (*got < want) {
        u32 n, ch = smb_chunk(&g_up);
        if (ch > want - *got) ch = want - *got;
        st = smb_read(&g_up, utid, f->fid, off + *got, ch, dst + *got, &n);
        if (st == ST_END_OF_FILE) { st = ST_OK; break; }
        if (st != ST_OK && st != ST_BUFFER_OVERFLOW) break;
        st = ST_OK;
        if (!n) break;
        *got += n;
        if (n < ch) break;
    }
    if (st != ST_OK) up_check(st);
    return st;
}
static u32 write_up(gfile *f, u32 utid, u64 off, const u8 *src, u32 len, u32 *done)
{
    u32 st = ST_OK;
    *done = 0;
    while (*done < len) {
        u32 n, ch = smb_chunk(&g_up);
        if (ch > len - *done) ch = len - *done;
        st = smb_write(&g_up, utid, f->fid, off + *done, src + *done, ch, &n);
        if (st != ST_OK) break;
        if (!n) break;
        *done += n;
    }
    if (st != ST_OK) up_check(st);
    if (*done && off + *done > f->size) f->size = off + *done;
    return st;
}

static u32 h_readx(rq *r, int wc, const u8 *w, u32 bc, const u8 *b, u8 *o, u32 *ol)
{
    gfile *f;
    u64 off;
    u32 want, got, st, utid, room;
    u8 *data;
    (void)bc; (void)b;
    if (wc < 10) return E_BADPARAM;
    f = fid_get(r, rd16(w + 4));
    if (!f) return E_BADFID;
    off = rd32(w + 6);
    if (wc >= 12) off |= (u64)rd32(w + 20) << 32;
    want = rd16(w + 10);
    data = BP(o, 12) + 1;
    room = (u32)(r->c->sb + BUFSZ - data) - 16;
    if (want > room) want = room;
    st = up_tree(r->c, f->tree, &utid);
    if (st != ST_OK) return map_err(st);
    st = read_up(f, utid, off, want, data, &got);
    if (st != ST_OK && !got) return map_err(st);
    andx_init(o);
    wr16(WP(o, 2), 0);
    wr16(WP(o, 3), 0);
    wr16(WP(o, 4), 0);
    wr16(WP(o, 5), (u16)got);
    wr16(WP(o, 6), (u16)(data - r->rs));
    wr16(WP(o, 7), (u16)(got >> 16));
    memset(WP(o, 8), 0, 8);
    BP(o, 12)[0] = 0;                 /* wypelnienie */
    *ol = fin(o, 12, 1 + got);
    return 0;
}

static u32 h_writex(rq *r, int wc, const u8 *w, u32 bc, const u8 *b, u8 *o, u32 *ol)
{
    gfile *f;
    u64 off;
    u32 len, doff, done, st, utid;
    (void)bc; (void)b;
    if (wc < 12) return E_BADPARAM;
    f = fid_get(r, rd16(w + 4));
    if (!f) return E_BADFID;
    off = rd32(w + 6);
    if (wc >= 14) off |= (u64)rd32(w + 24) << 32;
    len = rd16(w + 20) | ((u32)rd16(w + 18) << 16);
    doff = rd16(w + 22);
    if (doff > r->len || len > r->len - doff) return E_BADPARAM;
    st = up_tree(r->c, f->tree, &utid);
    if (st != ST_OK) return map_err(st);
    st = write_up(f, utid, off, r->q + doff, len, &done);
    if (st != ST_OK && !done) return map_err(st);
    andx_init(o);
    wr16(WP(o, 2), (u16)done);
    wr16(WP(o, 3), 0xFFFF);
    wr16(WP(o, 4), (u16)(done >> 16));
    wr16(WP(o, 5), 0);
    *ol = fin(o, 6, 0);
    return 0;
}

static u32 h_read(rq *r, int wc, const u8 *w, u32 bc, const u8 *b, u8 *o, u32 *ol)
{
    gfile *f;
    u32 want, got, st, utid;
    u8 *data;
    (void)bc; (void)b;
    if (wc < 5) return E_BADPARAM;
    f = fid_get(r, rd16(w));
    if (!f) return E_BADFID;
    want = rd16(w + 2);
    if (want > SRV_MAXBUF) want = SRV_MAXBUF;
    data = BP(o, 5) + 3;
    st = up_tree(r->c, f->tree, &utid);
    if (st != ST_OK) return map_err(st);
    st = read_up(f, utid, rd32(w + 4), want, data, &got);
    if (st != ST_OK && !got) return map_err(st);
    wr16(WP(o, 0), (u16)got);
    memset(WP(o, 1), 0, 8);
    BP(o, 5)[0] = 0x01;
    wr16(BP(o, 5) + 1, (u16)got);
    *ol = fin(o, 5, 3 + got);
    return 0;
}

static u32 h_write(rq *r, int wc, const u8 *w, u32 bc, const u8 *b, u8 *o, u32 *ol)
{
    gfile *f;
    u32 cnt, off, done = 0, st, utid;
    if (wc < 5) return E_BADPARAM;
    f = fid_get(r, rd16(w));
    if (!f) return E_BADFID;
    cnt = rd16(w + 2); off = rd32(w + 4);
    st = up_tree(r->c, f->tree, &utid);
    if (st != ST_OK) return map_err(st);
    if (!cnt) {                       /* zapis 0 bajtow = ustaw rozmiar pliku */
        st = smb_set_eof(&g_up, utid, f->fid, off);
        if (st != ST_OK) { up_check(st); return map_err(st); }
        f->size = off;
    } else {
        if (bc < 3 + cnt) return E_BADPARAM;
        st = write_up(f, utid, off, b + 3, cnt, &done);
        if (st != ST_OK && !done) return map_err(st);
    }
    wr16(WP(o, 0), (u16)done);
    *ol = fin(o, 1, 0);
    return 0;
}

static u32 h_flush(rq *r, int wc, const u8 *w, u32 bc, const u8 *b, u8 *o, u32 *ol) { return h_empty(r, wc, w, bc, b, o, ol); }

static u32 h_seek(rq *r, int wc, const u8 *w, u32 bc, const u8 *b, u8 *o, u32 *ol)
{
    gfile *f;
    s64 pos;
    (void)bc; (void)b;
    if (wc < 4) return E_BADPARAM;
    f = fid_get(r, rd16(w));
    if (!f) return E_BADFID;
    pos = (s64)(int)rd32(w + 4);
    if (rd16(w + 2) == 2) {
        smb_fileinfo fi; u32 utid;
        if (up_tree(r->c, f->tree, &utid) == ST_OK && smb_query_file(&g_up, utid, f->fid, &fi) == ST_OK) f->size = fi.size;
        pos += (s64)f->size;
    }
    if (pos < 0) pos = 0;
    wr32(WP(o, 0), (u32)pos);
    *ol = fin(o, 2, 0);
    return 0;
}

static u32 h_lockx(rq *r, int wc, const u8 *w, u32 bc, const u8 *b, u8 *o, u32 *ol)
{
    (void)bc; (void)b;
    if (wc < 8) return E_BADPARAM;
    if ((w[6] & 0x02) && !rd16(w + 12) && !rd16(w + 14)) { r->noresp = 1; return 0; }  /* potwierdzenie oplocka */
    andx_init(o);
    *ol = fin(o, 2, 0);              /* blokady zakresow: akceptowane bez egzekwowania */
    return 0;
}

/* ------------------------------------------------------------------ operacje na sciezkach */
static u32 st_path(u32 utid, const WCHAR *path, smb_fileinfo *fi)
{
    u32 st = smb_stat(&g_up, utid, path, fi);
    up_check(st);
    return st;
}

static u32 h_qinfo(rq *r, int wc, const u8 *w, u32 bc, const u8 *b, u8 *o, u32 *ol)
{
    smb_fileinfo fi;
    WCHAR *path;
    u32 st;
    DISK_TREE();
    (void)wc; (void)w;
    path = bpath(b, bc);
    st = st_path(utid, path, &fi);
    mem_free(path);
    if (st != ST_OK) return map_err(st);
    wr16(WP(o, 0), (u16)dos_attr(fi.attr));
    wr32(WP(o, 1), ft2ut(fi.mtime));
    wr32(WP(o, 3), (fi.attr & ATTR_DIRECTORY) ? 0 : (u32)fi.size);
    memset(WP(o, 5), 0, 10);
    *ol = fin(o, 10, 0);
    return 0;
}

static u32 set_by_path(u32 utid, const WCHAR *path, u32 extra_access, u64 ct, u64 at, u64 mt, u32 attr, int eof, u64 size)
{
    u8 fid[16];
    u32 st, st2;
    smb_fileinfo fi;
    st = smb_create(&g_up, utid, path, FA_WRITE_ATTRIBUTES | FA_READ_ATTRIBUTES | FA_SYNCHRONIZE | extra_access,
                    SHARE_ALL, DISP_OPEN, 0, 0, fid, &fi);
    if (st != ST_OK) { up_check(st); return st; }
    if (eof) st = smb_set_eof(&g_up, utid, fid, size);
    else {
        if (attr == 0xFFFFFFFF) attr = 0;
        else if (!attr) attr = (fi.attr & ATTR_DIRECTORY) ? ATTR_DIRECTORY : ATTR_NORMAL;
        else if (fi.attr & ATTR_DIRECTORY) attr |= ATTR_DIRECTORY;
        st = smb_set_basic(&g_up, utid, fid, ct, at, mt, attr);
    }
    st2 = smb_close(&g_up, utid, fid);
    return st != ST_OK ? st : st2;
}

static u32 h_setinfo(rq *r, int wc, const u8 *w, u32 bc, const u8 *b, u8 *o, u32 *ol)
{
    WCHAR *path;
    u32 st, ut;
    DISK_TREE();
    if (wc < 8) return E_BADPARAM;
    path = bpath(b, bc);
    ut = rd32(w + 2);
    st = set_by_path(utid, path, 0, 0, 0, ut ? ut2ft(ut) : 0, rd16(w) & 0x27, 0, 0);
    mem_free(path);
    if (st != ST_OK) return map_err(st);
    *ol = fin(o, 0, 0);
    return 0;
}

static u32 h_qinfo2(rq *r, int wc, const u8 *w, u32 bc, const u8 *b, u8 *o, u32 *ol)
{
    gfile *f;
    smb_fileinfo fi;
    u32 st, utid;
    (void)bc; (void)b;
    if (wc < 1) return E_BADPARAM;
    f = fid_get(r, rd16(w));
    if (!f) return E_BADFID;
    st = up_tree(r->c, f->tree, &utid);
    if (st == ST_OK) st = smb_query_file(&g_up, utid, f->fid, &fi);
    if (st != ST_OK) { up_check(st); return map_err(st); }
    f->size = fi.size;
    ft2dos(fi.ctime, WP(o, 0), WP(o, 1));
    ft2dos(fi.atime, WP(o, 2), WP(o, 3));
    ft2dos(fi.mtime, WP(o, 4), WP(o, 5));
    wr32(WP(o, 6), (u32)fi.size);
    wr32(WP(o, 8), (u32)fi.alloc);
    wr16(WP(o, 10), (u16)dos_attr(fi.attr));
    *ol = fin(o, 11, 0);
    return 0;
}

static u32 h_setinfo2(rq *r, int wc, const u8 *w, u32 bc, const u8 *b, u8 *o, u32 *ol)
{
    gfile *f;
    u32 st, utid;
    (void)bc; (void)b;
    if (wc < 7) return E_BADPARAM;
    f = fid_get(r, rd16(w));
    if (!f) return E_BADFID;
    st = up_tree(r->c, f->tree, &utid);
    if (st == ST_OK) {
        u64 ct = dos2ft(rd16(w + 2), rd16(w + 4)), at = dos2ft(rd16(w + 6), rd16(w + 8)), mt = dos2ft(rd16(w + 10), rd16(w + 12));
        st = smb_set_basic(&g_up, utid, f->fid, ct, at, mt, 0);
        if (st == ST_ACCESS_DENIED) st = set_by_path(utid, f->path, 0, ct, at, mt, 0xFFFFFFFF, 0, 0);
    }
    if (st != ST_OK) { up_check(st); return map_err(st); }
    *ol = fin(o, 0, 0);
    return 0;
}

static u32 h_mkdir(rq *r, int wc, const u8 *w, u32 bc, const u8 *b, u8 *o, u32 *ol)
{
    WCHAR *path;
    u32 st;
    DISK_TREE();
    (void)wc; (void)w;
    path = bpath(b, bc);
    st = smb_mkdir(&g_up, utid, path);
    up_check(st);
    mem_free(path);
    if (st != ST_OK) return map_err(st);
    *ol = fin(o, 0, 0);
    return 0;
}

static u32 h_rmdir(rq *r, int wc, const u8 *w, u32 bc, const u8 *b, u8 *o, u32 *ol)
{
    WCHAR *path;
    u32 st;
    DISK_TREE();
    (void)wc; (void)w;
    path = bpath(b, bc);
    st = smb_delete(&g_up, utid, path, 1);
    up_check(st);
    mem_free(path);
    if (st != ST_OK) return map_err(st);
    *ol = fin(o, 0, 0);
    return 0;
}

static u32 h_checkdir(rq *r, int wc, const u8 *w, u32 bc, const u8 *b, u8 *o, u32 *ol)
{
    WCHAR *path;
    smb_fileinfo fi;
    u32 st;
    DISK_TREE();
    (void)wc; (void)w;
    path = bpath(b, bc);
    st = st_path(utid, path, &fi);
    mem_free(path);
    if (st != ST_OK) return E_BADPATH;
    if (!(fi.attr & ATTR_DIRECTORY)) return E_BADPATH;
    *ol = fin(o, 0, 0);
    return 0;
}

/* lista katalogu z serwera */
typedef struct glist { gent *e; int n, cap; } glist;
static int glist_cb(void *ud, const WCHAR *name, u32 nlen, const smb_fileinfo *fi)
{
    glist *l = (glist *)ud;
    if (l->n == l->cap) { l->cap = l->cap ? l->cap * 2 : 64; l->e = (gent *)mem_realloc(l->e, l->cap * sizeof(gent)); }
    l->e[l->n].name = w_dupn(name, nlen);
    l->e[l->n].fi = *fi;
    l->n++;
    return 0;
}
static void glist_free(gent *e, int n) { int i; for (i = 0; i < n; i++) mem_free(e[i].name); mem_free(e); }
/* "nazwa.ext" -> "nazwa~k.ext" */
static WCHAR *alias_suffix(const WCHAR *base, int k)
{
    WCHAR res[600], num[8];
    const WCHAR *dot = 0, *q;
    u32 bl;
    int d = 0;
    for (q = base; *q; q++) if (*q == '.') dot = q;
    bl = dot ? (u32)(dot - base) : w_len(base);
    if (bl > 500) bl = 500;
    num[d++] = '~';
    if (k >= 100) num[d++] = (WCHAR)('0' + k / 100);
    if (k >= 10) num[d++] = (WCHAR)('0' + k / 10 % 10);
    num[d++] = (WCHAR)('0' + k % 10);
    num[d] = 0;
    memcpy(res, base, bl * 2);
    res[bl] = 0;
    w_ncat(res, num, 600);
    if (dot) w_ncat(res, dot, 600);
    return w_dup(res);
}

/* po pobraniu listy katalogu: nazwy niereprezentowalne w OEM zastap unikalnymi aliasami */
static void alias_scan(const WCHAR *dir, glist *l)
{
    int i, j, k;
    for (i = 0; i < l->n; i++) {
        u8 ob[600];
        u32 n = w2oem(l->e[i].name, -1, ob, 590);
        WCHAR *base, *cand = 0;
        const WCHAR *old;
        base = oem2w(ob, n);
        if (w_eq(base, l->e[i].name)) { mem_free(base); continue; }
        old = alias_of(dir, l->e[i].name);
        if (old) cand = w_dup(old);
        else {
            for (k = 0; k < 1000; k++) {
                int clash = 0;
                cand = k ? alias_suffix(base, k) : w_dup(base);
                for (j = 0; j < l->n && !clash; j++) if (j != i && w_ieq(l->e[j].name, cand)) clash = 1;
                if (!clash && alias_real(dir, cand)) clash = 1;
                if (!clash) break;
                mem_free(cand); cand = 0;
            }
            if (!cand) { mem_free(base); continue; }
            alias_add(dir, cand, l->e[i].name);
        }
        mem_free(base);
        mem_free(l->e[i].name);
        l->e[i].name = cand;
    }
}
/* katalog jeszcze nieprzejrzany: wylistuj go raz, aby poznac aliasy nazw (np. gdy program otwiera
 * plik po nazwie bez wczesniejszego listowania) */
#define MAXSCANNED 512
static WCHAR *g_scanned[MAXSCANNED];
static int g_nscanned, g_scanrr;
static void alias_lazy(const WCHAR *dir)
{
    glist l;
    WCHAR key[700];
    int i;
    u32 st;
    if (!g_curutid_ok) return;
    w_ncpy(key, g_curshare, 100);
    w_ncat(key, L"|", 700);
    w_ncat(key, dir_norm(dir), 700);
    for (i = 0; i < g_nscanned; i++) if (dir_eq(g_scanned[i], key)) return;
    if (g_nscanned < MAXSCANNED) g_scanned[g_nscanned++] = w_dup(key);
    else { i = g_scanrr++ % MAXSCANNED; mem_free(g_scanned[i]); g_scanned[i] = w_dup(key); }
    memset(&l, 0, sizeof(l));
    st = smb_query_dir(&g_up, g_curutid, dir, glist_cb, &l);
    if (st == ST_OK) alias_scan(dir, &l);
    else up_check(st);
    glist_free(l.e, l.n);
}
static void scanned_clear(void)
{
    int i;
    for (i = 0; i < g_nscanned; i++) mem_free(g_scanned[i]);
    g_nscanned = 0; g_scanrr = 0;
}


static int attr_ok(u32 a, u32 sattr) { return ((a & (ATTR_HIDDEN | ATTR_SYSTEM | ATTR_DIRECTORY)) & ~sattr) == 0; }

static u32 h_delete(rq *r, int wc, const u8 *w, u32 bc, const u8 *b, u8 *o, u32 *ol)
{
    WCHAR *path, *pat;
    u32 st = ST_OK, sattr;
    DISK_TREE();
    sattr = wc >= 1 ? rd16(w) : 0;
    path = bpath(b, bc);
    if (!has_wild(path)) st = smb_delete(&g_up, utid, path, 0);
    else {
        glist l; int i, cnt = 0;
        WCHAR full[1100];
        memset(&l, 0, sizeof(l));
        pat = split_last(path);
        wild_norm(pat);
        st = smb_query_dir(&g_up, utid, path, glist_cb, &l);
        if (st == ST_OK) alias_scan(path, &l);
        for (i = 0; st == ST_OK && i < l.n; i++) {
            if ((l.e[i].fi.attr & ATTR_DIRECTORY) || !attr_ok(l.e[i].fi.attr, sattr) || !wmatch(pat, l.e[i].name)) continue;
            w_ncpy(full, path, 1024); w_ncat(full, L"\\", 1100); w_ncat(full, l.e[i].name, 1100);
            {
                WCHAR *rf = alias_fix(w_dup(full));
                st = smb_delete(&g_up, utid, rf, 0);
                mem_free(rf);
            }
            cnt++;
        }
        glist_free(l.e, l.n);
        if (st == ST_OK && !cnt) st = ST_OBJECT_NAME_NOT_FOUND;
    }
    up_check(st);
    mem_free(path);
    if (st != ST_OK) return map_err(st);
    *ol = fin(o, 0, 0);
    return 0;
}

static u32 h_rename(rq *r, int wc, const u8 *w, u32 bc, const u8 *b, u8 *o, u32 *ol)
{
    WCHAR *from, *to;
    u32 st, i = 0;
    DISK_TREE();
    (void)wc; (void)w;
    if (bc && b[0] == 4) i = 1;
    while (i < bc && b[i]) i++;
    if (i >= bc) return E_BADPARAM;
    from = bpath(b, i);
    to = bpath(b + i + 1, bc - i - 1);
    st = smb_rename(&g_up, utid, from, to, 0);
    up_check(st);
    mem_free(from); mem_free(to);
    if (st != ST_OK) return map_err(st);
    *ol = fin(o, 0, 0);
    return 0;
}

static void fs_units(u64 tu, u64 fu, u32 spu, u32 bps, u32 maxunits, u32 *o_tu, u32 *o_fu, u32 *o_spu, u32 *o_bps)
{
    /* skaluj, aby liczby jednostek zmiescily sie w polach starego protokolu */
    if (!bps) bps = 512;
    if (!spu) spu = 1;
    while (tu > maxunits && spu < 0x40000000) { spu <<= 1; tu >>= 1; fu >>= 1; }
    if (tu > maxunits) tu = maxunits;
    if (fu > tu) fu = tu;
    *o_tu = (u32)tu; *o_fu = (u32)fu; *o_spu = spu; *o_bps = bps;
}

static u32 h_qdisk(rq *r, int wc, const u8 *w, u32 bc, const u8 *b, u8 *o, u32 *ol)
{
    u64 tu = 0, fu = 0;
    u32 spu = 0, bps = 0, a, f2, s, bs, st;
    DISK_TREE();
    (void)wc; (void)w; (void)bc; (void)b;
    st = smb_query_fs(&g_up, utid, &tu, &fu, &spu, &bps);
    if (st != ST_OK) { up_check(st); tu = 0x10000; fu = 0x8000; spu = 64; bps = 512; }
    /* bajty na sektor do 16 bitow, sektory na jednostke do 16 bitow */
    while (bps > 0x8000) { bps >>= 1; spu <<= 1; }
    fs_units(tu, fu, spu, bps, 0xFFFF, &a, &f2, &s, &bs);
    while (s > 0xFFFF) { s >>= 1; bs <<= 1; if (bs > 0x8000) { bs = 0x8000; break; } }
    wr16(WP(o, 0), (u16)a);
    wr16(WP(o, 1), (u16)s);
    wr16(WP(o, 2), (u16)bs);
    wr16(WP(o, 3), (u16)f2);
    wr16(WP(o, 4), 0);
    *ol = fin(o, 5, 0);
    return 0;
}

/* ------------------------------------------------------------------ TRANS2 */
typedef struct tparm { const u8 *par; u32 pl; const u8 *dat; u32 dl; u32 maxpar, maxdat; u16 sub; } tparm;

static u32 trans_resp(rq *r, u8 *o, const u8 *par, u32 pl, const u8 *dat, u32 dl, u32 *ol)
{
    u8 *b = BP(o, 10), *p;
    u32 po, dof;
    po = (u32)(b - r->rs); po = (po + 3) & ~3u;
    dof = (po + pl + 3) & ~3u;
    p = r->rs + po;
    if (r->rs + dof + dl > r->c->sb + BUFSZ - 4) return E_NOMEM;
    memset(b, 0, (r->rs + dof) - b);
    memmove(p, par, pl);
    memmove(r->rs + dof, dat, dl);
    wr16(WP(o, 0), (u16)pl);
    wr16(WP(o, 1), (u16)dl);
    wr16(WP(o, 2), 0);
    wr16(WP(o, 3), (u16)pl);
    wr16(WP(o, 4), (u16)po);
    wr16(WP(o, 5), 0);
    wr16(WP(o, 6), (u16)dl);
    wr16(WP(o, 7), (u16)(dl ? dof : 0));
    wr16(WP(o, 8), 0);
    wr16(WP(o, 9), 0);               /* SetupCount = 0 */
    *ol = fin(o, 10, (dof + dl) - (u32)(b - r->rs));
    return 0;
}

static u32 entry_name(const WCHAR *name, u8 *out, u32 max) { return w2oem(name, -1, out, max); }

static int is_83(const u8 *n, u32 len)
{
    u32 i, dot = 0, base = 0, ext = 0;
    if (!len || len > 12) return 0;
    for (i = 0; i < len; i++) {
        u8 ch = n[i];
        if (ch == '.') { if (dot || !i) return 0; dot = 1; continue; }
        if (ch <= ' ' || ch == '+' || ch == ',' || ch == ';' || ch == '=' || ch == '[' || ch == ']') return 0;
        if (dot) ext++; else base++;
    }
    return base <= 8 && ext <= 3;
}

/* zapisuje wpis katalogu na danym poziomie; zwraca dlugosc lub 0 gdy brak miejsca */
static u32 put_entry(u8 *p, u32 room, u16 level, int resume, u32 idx, const gent *e, u32 *name_off)
{
    u8 nm[520];
    u32 n = entry_name(e->name, nm, 510), need, a = e->fi.attr ? e->fi.attr : ATTR_NORMAL;
    const smb_fileinfo *fi = &e->fi;
    u64 size = (fi->attr & ATTR_DIRECTORY) ? 0 : fi->size;
    switch (level) {
    case 1: case 2: {
        u32 k = resume ? 4 : 0, ea = level == 2 ? 4 : 0;
        if (n > 255) n = 255;
        need = k + 22 + ea + 1 + n + 1;
        if (need > room) return 0;
        if (resume) wr32(p, idx);
        ft2dos(fi->ctime, p + k, p + k + 2);
        ft2dos(fi->atime, p + k + 4, p + k + 6);
        ft2dos(fi->mtime, p + k + 8, p + k + 10);
        wr32(p + k + 12, (u32)size);
        wr32(p + k + 16, (u32)fi->alloc);
        wr16(p + k + 20, (u16)dos_attr(fi->attr));
        if (ea) wr32(p + k + 22, 0);
        p[k + 22 + ea] = (u8)n;
        memcpy(p + k + 23 + ea, nm, n);
        p[k + 23 + ea + n] = 0;
        *name_off = k + 23 + ea;
        return need; }
    case 0x101: case 0x102: case 0x104: {
        u32 hdr = level == 0x101 ? 64 : level == 0x102 ? 68 : 94;
        need = (hdr + n + 1 + 3) & ~3u;
        if (need > room) return 0;
        memset(p, 0, need);
        wr32(p, need);
        wr32(p + 4, idx);
        wr64(p + 8, fi->ctime); wr64(p + 16, fi->atime); wr64(p + 24, fi->mtime); wr64(p + 32, fi->chtime);
        wr64(p + 40, size); wr64(p + 48, fi->alloc);
        wr32(p + 56, a);
        wr32(p + 60, n);
        if (level == 0x104 && is_83(nm, n)) {
            u32 i;
            p[68] = (u8)(n * 2);
            for (i = 0; i < n; i++) wr16(p + 70 + 2 * i, (u16)((nm[i] >= 'a' && nm[i] <= 'z') ? nm[i] - 32 : nm[i]));
        }
        memcpy(p + hdr, nm, n);
        *name_off = hdr;
        return need; }
    case 0x103:
        need = (12 + n + 1 + 3) & ~3u;
        if (need > room) return 0;
        memset(p, 0, need);
        wr32(p, need); wr32(p + 4, idx); wr32(p + 8, n);
        memcpy(p + 12, nm, n);
        *name_off = 12;
        return need;
    }
    return 0;
}
static int level_ok(u16 l) { return l == 1 || l == 2 || l == 0x101 || l == 0x102 || l == 0x103 || l == 0x104; }

/* wypelnia dane wynikami wyszukiwania; zwraca liczbe wpisow */
static int fill_find(gsrch *s, u16 level, int resume, u32 maxcount, u8 *out, u32 room, u32 *used, u32 *last_name)
{
    int cnt = 0;
    u32 pos = 0, last = 0, nmo = 0;
    u8 *lastp = 0;
    while (s->pos < s->n && (u32)cnt < maxcount) {
        u32 len = put_entry(out + pos, room - pos, level, resume, (u32)s->pos + 1, &s->e[s->pos], &nmo);
        if (!len) break;
        last = pos + nmo;
        lastp = out + pos;
        pos += len; cnt++; s->pos++;
    }
    if (lastp && level >= 0x101) wr32(lastp, 0);        /* ostatni wpis: NextEntryOffset = 0 */
    *used = pos; *last_name = last;
    return cnt;
}

static void srch_free(gsrch *s) { glist_free(s->e, s->n); memset(s, 0, sizeof(*s)); }

static u32 t2_find_first(rq *r, tparm *tp, u8 *o, u32 *ol)
{
    u16 sattr, maxcount, flags, level;
    WCHAR *path, *pat;
    glist l;
    u32 st, utid, used, lastn, room;
    int si, cnt, t = tree_get(r);
    gsrch *s;
    u8 par[10];
    if (t < 0) return E_INVTID;
    if (r->c->trees[t].ipc) return E_NOACCESS;
    if (tp->pl < 12) return E_BADPARAM;
    sattr = rd16(tp->par); maxcount = rd16(tp->par + 2); flags = rd16(tp->par + 4); level = rd16(tp->par + 6);
    if (!level_ok(level)) { glogx(2, "Bramka: nieobsługiwany poziom FIND 0x%x", level); return E_BADLEVEL; }
    st = up_tree(r->c, t, &utid);
    if (st != ST_OK) return map_err(st);
    for (si = 0; si < MAXSRCH && r->c->srch[si].used; si++) {}
    if (si == MAXSRCH) return E_NOFIDS;
    s = &r->c->srch[si];
    memset(&l, 0, sizeof(l));
    path = cpath(tp->par + 12, tp->pl - 12);
    if (!has_wild(path)) {
        smb_fileinfo fi;
        WCHAR *nm;
        const WCHAR *al;
        st = st_path(utid, path, &fi);
        if (st != ST_OK) { mem_free(path); return map_err(st); }
        nm = split_last(path);
        if (!attr_ok(fi.attr, sattr)) { mem_free(path); return E_BADFILE; }
        al = alias_of(path, nm);            /* klient zna plik pod aliasem */
        if (al) glist_cb(&l, al, w_len(al), &fi); else glist_cb(&l, nm, w_len(nm), &fi);
    } else {
        glist all;
        int i;
        int root;
        memset(&all, 0, sizeof(all));
        pat = split_last(path);
        wild_norm(pat);
        root = is_root(path);
        st = smb_query_dir(&g_up, utid, path, glist_cb, &all);
        if (st != ST_OK) { up_check(st); glist_free(all.e, all.n); mem_free(path); return st == ST_OBJECT_NAME_NOT_FOUND ? E_BADPATH : map_err(st); }
        alias_scan(path, &all);
        if (!root && (sattr & ATTR_DIRECTORY) && wmatch(pat, L".")) {    /* DOS oczekuje "." i ".." */
            smb_fileinfo dfi;
            if (st_path(utid, path, &dfi) == ST_OK) { glist_cb(&l, L".", 1, &dfi); glist_cb(&l, L"..", 2, &dfi); }
        }
        for (i = 0; i < all.n; i++) {
            if (attr_ok(all.e[i].fi.attr, sattr) && wmatch(pat, all.e[i].name)) {
                glist_cb(&l, all.e[i].name, w_len(all.e[i].name), &all.e[i].fi);
            }
        }
        glist_free(all.e, all.n);
    }
    mem_free(path);
    if (!l.n) { glist_free(l.e, l.n); return E_BADFILE; }
    s->used = 1; s->e = l.e; s->n = l.n; s->pos = 0;
    room = tp->maxdat;
    if (room > r->c->maxbuf - 100) room = r->c->maxbuf - 100;
    if (room > BUFSZ / 2) room = BUFSZ / 2;
    cnt = fill_find(s, level, flags & 0x04, maxcount ? maxcount : 1, r->c->tmp, room, &used, &lastn);
    if (!cnt) { srch_free(s); return E_NOMEM; }
    wr16(par, (u16)(si + 1));
    wr16(par + 2, (u16)cnt);
    wr16(par + 4, s->pos >= s->n);
    wr16(par + 6, 0);
    wr16(par + 8, (u16)lastn);
    if ((flags & 0x01) || ((flags & 0x02) && s->pos >= s->n)) srch_free(s);
    return trans_resp(r, o, par, 10, r->c->tmp, used, ol);
}

static u32 t2_find_next(rq *r, tparm *tp, u8 *o, u32 *ol)
{
    u16 sid, maxcount, level, flags;
    gsrch *s;
    u32 used, lastn, room;
    int cnt;
    u8 par[8];
    if (tp->pl < 12) return E_BADPARAM;
    sid = rd16(tp->par); maxcount = rd16(tp->par + 2); level = rd16(tp->par + 4); flags = rd16(tp->par + 10);
    if (sid < 1 || sid > MAXSRCH || !r->c->srch[sid - 1].used) return E_BADFID;
    if (!level_ok(level)) return E_BADLEVEL;
    s = &r->c->srch[sid - 1];
    if (!(flags & 0x08) && tp->pl > 12 && tp->par[12]) {     /* wznowienie od nazwy */
        WCHAR *nm = oem2w(tp->par + 12, tp->pl - 12);
        int i;
        for (i = 0; i < s->n; i++) {
            u8 a[520]; u32 n = entry_name(s->e[i].name, a, 510);
            WCHAR *x;
            a[n] = 0; x = oem2w(a, n);
            if (w_ieq(x, nm)) { s->pos = i + 1; mem_free(x); break; }
            mem_free(x);
        }
        mem_free(nm);
    }
    room = tp->maxdat;
    if (room > r->c->maxbuf - 100) room = r->c->maxbuf - 100;
    if (room > BUFSZ / 2) room = BUFSZ / 2;
    cnt = fill_find(s, level, flags & 0x04, maxcount ? maxcount : 1, r->c->tmp, room, &used, &lastn);
    wr16(par, (u16)cnt);
    wr16(par + 2, s->pos >= s->n);
    wr16(par + 4, 0);
    wr16(par + 6, (u16)lastn);
    if ((flags & 0x01) || ((flags & 0x02) && s->pos >= s->n)) srch_free(s);
    return trans_resp(r, o, par, 8, r->c->tmp, used, ol);
}

/* ------------------------------------------------------------------ SEARCH / FIND (stare wyszukiwanie 8.3 uzywane przez DOS) */
/* nazwa -> 11 znakow FCB ("NAME    EXT"); 0 gdy nie da sie zapisac jako 8.3 */
static int to_fcb(const u8 *n, u32 len, u8 fcb[11], int pattern)
{
    u32 i, j = 0;
    memset(fcb, ' ', 11);
    if (len == 1 && n[0] == '.') { fcb[0] = '.'; return 1; }
    if (len == 2 && n[0] == '.' && n[1] == '.') { fcb[0] = '.'; fcb[1] = '.'; return 1; }
    for (i = 0; i < len && n[i] != '.'; i++) {
        if (j >= 8) return 0;
        if (pattern && n[i] == '*') { while (j < 8) fcb[j++] = '?'; continue; }
        fcb[j++] = (n[i] >= 'a' && n[i] <= 'z') ? n[i] - 32 : n[i];
    }
    if (i < len) {
        i++; j = 8;
        for (; i < len; i++) {
            if (n[i] == '.' || j >= 11) return 0;
            if (pattern && n[i] == '*') { while (j < 11) fcb[j++] = '?'; continue; }
            fcb[j++] = (n[i] >= 'a' && n[i] <= 'z') ? n[i] - 32 : n[i];
        }
    } else if (pattern && len && n[len - 1] == '*') { for (j = 8; j < 11; j++) fcb[j] = '?'; }
    return 1;
}
static int fcb_match(const u8 *p, const u8 *n)
{
    int i;
    for (i = 0; i < 11; i++) if (p[i] != '?' && p[i] != n[i]) return 0;
    return 1;
}
static u32 fcb_to_name(const u8 fcb[11], u8 *out)   /* "NAME.EXT" + NUL, zwraca dlugosc */
{
    u32 k = 0, i;
    for (i = 0; i < 8 && fcb[i] != ' '; i++) out[k++] = fcb[i];
    if (fcb[8] != ' ') { out[k++] = '.'; for (i = 8; i < 11 && fcb[i] != ' '; i++) out[k++] = fcb[i]; }
    out[k] = 0;
    return k;
}

static int g_srch_rr;
static u32 h_search(rq *r, int wc, const u8 *w, u32 bc, const u8 *b, u8 *o, u32 *ol)
{
    u8 cmd = r->q[4], pfcb[11], *d, cst[4];
    u16 maxcount, sattr;
    u32 i = 0, plen, klen, utid, cnt = 0, st;
    const u8 *pat, *key = 0;
    gsrch *s;
    int si, t = tree_get(r);
    if (t < 0) return E_INVTID;
    if (r->c->trees[t].ipc) return E_NOACCESS;
    if (wc < 2 || bc < 2 || b[0] != 0x04) return E_BADPARAM;
    maxcount = rd16(w); sattr = rd16(w + 2);
    pat = b + 1;
    while (1 + i < bc && pat[i]) i++;
    plen = i;
    i = 1 + plen + 1;
    if (i + 3 > bc || b[i] != 0x05) return E_BADPARAM;
    klen = rd16(b + i + 1);
    if (klen == 21 && i + 3 + 21 <= bc) key = b + i + 3;
    memset(cst, 0, 4);
    if (cmd == 0x84) {                                  /* FCLOSE */
        if (key && key[12] >= 1 && key[12] <= MAXSRCH && r->c->srch[key[12] - 1].used) srch_free(&r->c->srch[key[12] - 1]);
        wr16(WP(o, 0), 0);
        BP(o, 1)[0] = 5; wr16(BP(o, 1) + 1, 0);
        *ol = fin(o, 1, 3);
        return 0;
    }
    if (key) {                                          /* kontynuacja */
        si = key[12] - 1;
        if (si < 0 || si >= MAXSRCH || !r->c->srch[si].used) return E_NOFILES;
        s = &r->c->srch[si];
        s->pos = (int)rd32(key + 13);
        memcpy(cst, key + 17, 4);
    } else {
        WCHAR *path, *wp;
        const WCHAR *disp;
        u8 pb[300];
        glist all, l;
        int k;
        /* tylko etykieta woluminu */
        if (sattr == 0x08) return E_NOFILES;            /* udzial nie ma etykiety */
        st = up_tree(r->c, t, &utid);
        if (st != ST_OK) return map_err(st);
        path = cpath(pat, plen);
        wp = split_last(path);
        disp = alias_of(path, wp);                      /* nazwa widziana przez klienta */
        if (!disp) disp = wp;
        k = (int)w2oem(disp, -1, pb, 290);
        if (!k) { pb[0] = '*'; pb[1] = '.'; pb[2] = '*'; k = 3; }
        if (!to_fcb(pb, (u32)k, pfcb, 1)) { mem_free(path); return E_NOFILES; }
        memset(&all, 0, sizeof(all)); memset(&l, 0, sizeof(l));
        if (!has_wild(wp) && *wp) {                     /* konkretny plik */
            smb_fileinfo fi;
            WCHAR full[1100];
            w_ncpy(full, path, 1024); w_ncat(full, L"\\", 1100); w_ncat(full, wp, 1100);
            st = st_path(utid, full, &fi);
            if (st == ST_OK) glist_cb(&all, disp, w_len(disp), &fi);
        } else {
            st = smb_query_dir(&g_up, utid, path, glist_cb, &all);
            if (st != ST_OK) { up_check(st); glist_free(all.e, all.n); mem_free(path); return st == ST_OBJECT_NAME_NOT_FOUND ? E_BADPATH : map_err(st); }
            alias_scan(path, &all);
            if (!is_root(path)) {
                smb_fileinfo dfi;
                if (st_path(utid, path, &dfi) == ST_OK) { glist_cb(&l, L".", 1, &dfi); glist_cb(&l, L"..", 2, &dfi); }
            }
        }
        for (k = 0; k < all.n; k++) glist_cb(&l, all.e[k].name, w_len(all.e[k].name), &all.e[k].fi);
        glist_free(all.e, all.n);
        mem_free(path);
        /* filtr: 8.3, atrybuty, wzorzec */
        {
            int n2 = 0;
            for (k = 0; k < l.n; k++) {
                u8 nb[300], f[11];
                u32 nl = w2oem(l.e[k].name, -1, nb, 290);
                if (to_fcb(nb, nl, f, 0) && attr_ok(l.e[k].fi.attr, sattr) && fcb_match(pfcb, f)) l.e[n2++] = l.e[k];
                else mem_free(l.e[k].name);
            }
            l.n = n2;
        }
        if (!l.n) { glist_free(l.e, l.n); return E_NOFILES; }
        for (si = 0; si < MAXSRCH && r->c->srch[si].used; si++) {}
        if (si == MAXSRCH) { si = g_srch_rr++ % MAXSRCH; srch_free(&r->c->srch[si]); }   /* SEARCH nie ma zamkniecia: zwolnij najstarsze */
        s = &r->c->srch[si];
        s->used = 1; s->e = l.e; s->n = l.n; s->pos = 0;
    }
    d = BP(o, 1) + 3;
    if (!maxcount) maxcount = 1;
    while (s->pos < s->n && cnt < maxcount && (u32)(d - r->rs) + 43 < r->c->maxbuf - 8) {
        gent *e = &s->e[s->pos];
        u8 nb[300], f[11];
        u32 nl = w2oem(e->name, -1, nb, 290);
        to_fcb(nb, nl, f, 0);
        memset(d, 0, 43);
        memcpy(d + 1, f, 11);
        d[12] = (u8)(si + 1);
        wr32(d + 13, (u32)s->pos + 1);
        memcpy(d + 17, cst, 4);
        d[21] = (u8)dos_attr(e->fi.attr);
        ft2dos(e->fi.mtime, d + 24, d + 22);
        wr32(d + 26, (e->fi.attr & ATTR_DIRECTORY) ? 0 : (u32)e->fi.size);
        memset(d + 30, ' ', 12);
        d[30 + fcb_to_name(f, d + 30)] = 0;
        d[42] = 0;
        d += 43; cnt++; s->pos++;
    }
    if (s->pos >= s->n || cmd == 0x83) srch_free(s);
    if (!cnt) return E_NOFILES;
    wr16(WP(o, 0), (u16)cnt);
    BP(o, 1)[0] = 5;
    wr16(BP(o, 1) + 1, (u16)(cnt * 43));
    *ol = fin(o, 1, 3 + cnt * 43);
    return 0;
}

static u32 h_findclose(rq *r, int wc, const u8 *w, u32 bc, const u8 *b, u8 *o, u32 *ol)
{
    u16 sid;
    (void)bc; (void)b;
    if (wc < 1) return E_BADPARAM;
    sid = rd16(w);
    if (sid >= 1 && sid <= MAXSRCH && r->c->srch[sid - 1].used) srch_free(&r->c->srch[sid - 1]);
    *ol = fin(o, 0, 0);
    return 0;
}

/* dane informacji o pliku (QUERY_PATH/FILE_INFORMATION) */
static u32 file_info(u16 level, const smb_fileinfo *fi, const WCHAR *name, u8 *d, u32 *dl)
{
    u64 size = (fi->attr & ATTR_DIRECTORY) ? 0 : fi->size;
    u32 a = fi->attr ? fi->attr : ATTR_NORMAL;
    int dir = (fi->attr & ATTR_DIRECTORY) != 0;
    switch (level) {
    case 1: case 2:
        ft2dos(fi->ctime, d, d + 2); ft2dos(fi->atime, d + 4, d + 6); ft2dos(fi->mtime, d + 8, d + 10);
        wr32(d + 12, (u32)size); wr32(d + 16, (u32)fi->alloc); wr16(d + 20, (u16)dos_attr(fi->attr));
        *dl = 22;
        if (level == 2) { wr32(d + 22, 0); *dl = 26; }
        return 0;
    case 3: case 4: wr32(d, 4); *dl = 4; return 0;       /* pusta lista EA */
    case 6: *dl = 0; return 0;                           /* IS_NAME_VALID */
    case 0x101:
        wr64(d, fi->ctime); wr64(d + 8, fi->atime); wr64(d + 16, fi->mtime); wr64(d + 24, fi->chtime);
        wr32(d + 32, a); wr32(d + 36, 0); *dl = 40; return 0;
    case 0x102:
        wr64(d, fi->alloc); wr64(d + 8, size); wr32(d + 16, 1); d[20] = 0; d[21] = (u8)dir; wr16(d + 22, 0);
        *dl = 24; return 0;
    case 0x103: wr32(d, 0); *dl = 4; return 0;
    case 0x104: case 0x108: {
        u32 n = w2oem(name, -1, d + 4, 512);
        wr32(d, n); *dl = 4 + n; return 0; }
    case 0x107: {
        u32 n;
        wr64(d, fi->ctime); wr64(d + 8, fi->atime); wr64(d + 16, fi->mtime); wr64(d + 24, fi->chtime);
        wr32(d + 32, a); wr32(d + 36, 0);
        wr64(d + 40, fi->alloc); wr64(d + 48, size); wr32(d + 56, 1); d[60] = 0; d[61] = (u8)dir; wr16(d + 62, 0);
        wr32(d + 64, 0);
        n = w2oem(name, -1, d + 72, 512);
        wr32(d + 68, n);
        *dl = 72 + n; return 0; }
    case 0x109:
        if (dir) { *dl = 0; return 0; }
        wr32(d, 0); wr32(d + 4, 14); wr64(d + 8, size); wr64(d + 16, fi->alloc);
        memcpy(d + 24, ":\0:\0$\0D\0A\0T\0A\0", 14);
        *dl = 40; return 0;
    case 0x10B:
        wr64(d, size); wr16(d + 8, 0); d[10] = 0; d[11] = 0; d[12] = 0; memset(d + 13, 0, 3); *dl = 16; return 0;
    }
    glogx(2, "Bramka: nieobsługiwany poziom informacji o pliku 0x%x", level);
    return E_BADLEVEL;
}

static u32 t2_qpath(rq *r, tparm *tp, u8 *o, u32 *ol, int byfid)
{
    smb_fileinfo fi;
    u16 level;
    u32 st, dl, e, utid;
    WCHAR *path, *name;
    u8 par[2] = { 0, 0 };
    int t;
    if (byfid) {
        gfile *f;
        if (tp->pl < 4) return E_BADPARAM;
        f = fid_get(r, rd16(tp->par));
        if (!f) return E_BADFID;
        level = rd16(tp->par + 2);
        st = up_tree(r->c, f->tree, &utid);
        if (st == ST_OK) st = smb_query_file(&g_up, utid, f->fid, &fi);
        if (st != ST_OK) { up_check(st); return map_err(st); }
        f->size = fi.size;
        path = w_dup(f->path);
    } else {
        t = tree_get(r);
        if (t < 0) return E_INVTID;
        if (r->c->trees[t].ipc) return E_NOACCESS;
        if (tp->pl < 6) return E_BADPARAM;
        level = rd16(tp->par);
        st = up_tree(r->c, t, &utid);
        if (st != ST_OK) return map_err(st);
        path = cpath(tp->par + 6, tp->pl - 6);
        st = st_path(utid, path, &fi);
        if (st != ST_OK) { mem_free(path); return map_err(st); }
    }
    name = wbase(path);
    e = file_info(level, &fi, name, r->c->tmp, &dl);
    mem_free(path);
    if (e) return e;
    return trans_resp(r, o, par, 2, r->c->tmp, dl, ol);
}

static u32 t2_setpath(rq *r, tparm *tp, u8 *o, u32 *ol, int byfid)
{
    u16 level;
    u32 st = ST_OK, utid;
    WCHAR *path = 0;
    gfile *f = 0;
    const u8 *d = tp->dat;
    u8 par[2] = { 0, 0 };
    if (byfid) {
        if (tp->pl < 4) return E_BADPARAM;
        f = fid_get(r, rd16(tp->par));
        if (!f) return E_BADFID;
        level = rd16(tp->par + 2);
        st = up_tree(r->c, f->tree, &utid);
        path = w_dup(f->path);
    } else {
        int t = tree_get(r);
        if (t < 0) return E_INVTID;
        if (r->c->trees[t].ipc) return E_NOACCESS;
        if (tp->pl < 6) return E_BADPARAM;
        level = rd16(tp->par);
        st = up_tree(r->c, t, &utid);
        path = cpath(tp->par + 6, tp->pl - 6);
    }
    if (st != ST_OK) { mem_free(path); return map_err(st); }
    switch (level) {
    case 1:
        if (tp->dl < 12) { st = 0xC000000D; break; }
        {
            u64 ct = dos2ft(rd16(d), rd16(d + 2)), at = dos2ft(rd16(d + 4), rd16(d + 6)), mt = dos2ft(rd16(d + 8), rd16(d + 10));
            if (f) st = smb_set_basic(&g_up, utid, f->fid, ct, at, mt, 0);
            if (!f || st == ST_ACCESS_DENIED) st = set_by_path(utid, path, 0, ct, at, mt, 0xFFFFFFFF, 0, 0);
        }
        break;
    case 2: break;                                     /* EA: ignorowane */
    case 0x101:
        if (tp->dl < 36) { st = 0xC000000D; break; }
        {
            u64 ct = rd64(d), at = rd64(d + 8), mt = rd64(d + 16);
            u32 a = rd32(d + 32);
            if (f) st = smb_set_basic(&g_up, utid, f->fid, ct, at, mt, a);
            if (!f || st == ST_ACCESS_DENIED) st = set_by_path(utid, path, 0, ct, at, mt, a ? a : 0xFFFFFFFF, 0, 0);
        }
        break;
    case 0x102:                                        /* usuniecie przy zamknieciu */
        if (!f || tp->dl < 1) { st = 0xC000000D; break; }
        st = smb_set_info(&g_up, utid, f->fid, 13, d, 1);
        break;
    case 0x103: break;                                 /* rezerwacja miejsca: ignorowana */
    case 0x104:
        if (tp->dl < 8) { st = 0xC000000D; break; }
        if (f) { st = smb_set_eof(&g_up, utid, f->fid, rd64(d)); if (st == ST_OK) f->size = rd64(d); }
        else st = set_by_path(utid, path, FA_WRITE_DATA, 0, 0, 0, 0, 1, rd64(d));
        break;
    default:
        glogx(2, "Bramka: nieobsługiwany poziom ustawiania informacji 0x%x", level);
        mem_free(path);
        return E_BADLEVEL;
    }
    up_check(st);
    mem_free(path);
    if (st != ST_OK) return map_err(st);
    return trans_resp(r, o, par, 2, 0, 0, ol);
}

static u32 t2_qfs(rq *r, tparm *tp, u8 *o, u32 *ol)
{
    u16 level;
    u8 *d = r->c->tmp;
    u32 dl, st, utid;
    u64 tu = 0, fu = 0;
    u32 spu = 0, bps = 0, a, f2, s, bs;
    int t = tree_get(r);
    if (t < 0) return E_INVTID;
    if (tp->pl < 2) return E_BADPARAM;
    level = rd16(tp->par);
    if (!r->c->trees[t].ipc) {
        st = up_tree(r->c, t, &utid);
        if (st == ST_OK) st = smb_query_fs(&g_up, utid, &tu, &fu, &spu, &bps);
        if (st != ST_OK) { up_check(st); tu = 0x100000; fu = 0x80000; spu = 8; bps = 512; }
    }
    switch (level) {
    case 1:
        fs_units(tu, fu, spu, bps, 0xFFFFFFFF, &a, &f2, &s, &bs);
        wr32(d, 0); wr32(d + 4, s); wr32(d + 8, a); wr32(d + 12, f2); wr16(d + 16, (u16)bs);
        dl = 18; break;
    case 2:
        wr32(d, 0x52534D42); d[4] = sizeof(GW_NAME) - 1; memcpy(d + 5, GW_NAME, sizeof(GW_NAME) - 1); dl = 5 + sizeof(GW_NAME) - 1; break;
    case 0x102:
        memset(d, 0, 18); wr32(d + 8, 0x52534D42); wr32(d + 12, sizeof(GW_NAME) - 1); memcpy(d + 18, GW_NAME, sizeof(GW_NAME) - 1); dl = 18 + sizeof(GW_NAME) - 1; break;
    case 0x103:
        wr64(d, tu); wr64(d + 8, fu); wr32(d + 16, spu ? spu : 1); wr32(d + 20, bps ? bps : 512); dl = 24; break;
    case 0x104:
        wr32(d, 7); wr32(d + 4, 0x10); dl = 8; break;        /* FILE_DEVICE_DISK, FILE_REMOTE_DEVICE */
    case 0x105:
        wr32(d, 0x00000003); wr32(d + 4, 255); wr32(d + 8, 4); memcpy(d + 12, "NTFS", 4); dl = 16; break;
    default:
        glogx(2, "Bramka: nieobsługiwany poziom informacji o dysku 0x%x", level);
        return E_BADLEVEL;
    }
    return trans_resp(r, o, 0, 0, d, dl, ol);
}

static u32 t2_mkdir(rq *r, tparm *tp, u8 *o, u32 *ol)
{
    WCHAR *path;
    u32 st;
    u8 par[2] = { 0, 0 };
    DISK_TREE();
    if (tp->pl < 4) return E_BADPARAM;
    path = cpath(tp->par + 4, tp->pl - 4);
    st = smb_mkdir(&g_up, utid, path);
    up_check(st);
    mem_free(path);
    if (st != ST_OK) return map_err(st);
    return trans_resp(r, o, par, 2, 0, 0, ol);
}

static int trans_parse(rq *r, int wc, const u8 *w, tparm *tp)
{
    u32 tpc, tdc, pc, poff, dc, doff;
    if (wc < 14) return 0;
    tpc = rd16(w); tdc = rd16(w + 2);
    tp->maxpar = rd16(w + 4); tp->maxdat = rd16(w + 6);
    pc = rd16(w + 18); poff = rd16(w + 20); dc = rd16(w + 22); doff = rd16(w + 24);
    if (pc < tpc || dc < tdc) {
        glog(1, "Bramka: transakcja wieloczęściowa nie jest obsługiwana%s", 0);
        return 0;
    }
    if (poff > r->len || pc > r->len - poff || doff > r->len || dc > r->len - doff) return 0;
    tp->par = r->q + poff; tp->pl = pc;
    tp->dat = r->q + doff; tp->dl = dc;
    tp->sub = (w[26] && wc >= 15) ? rd16(w + 28) : 0xFFFF;
    return 1;
}

static u32 h_trans2(rq *r, int wc, const u8 *w, u32 bc, const u8 *b, u8 *o, u32 *ol)
{
    tparm tp;
    (void)bc; (void)b;
    if (!trans_parse(r, wc, w, &tp)) return E_BADPARAM;
    switch (tp.sub) {
    case 0x01: return t2_find_first(r, &tp, o, ol);
    case 0x02: return t2_find_next(r, &tp, o, ol);
    case 0x03: return t2_qfs(r, &tp, o, ol);
    case 0x05: return t2_qpath(r, &tp, o, ol, 0);
    case 0x06: return t2_setpath(r, &tp, o, ol, 0);
    case 0x07: return t2_qpath(r, &tp, o, ol, 1);
    case 0x08: return t2_setpath(r, &tp, o, ol, 1);
    case 0x0D: return t2_mkdir(r, &tp, o, ol);
    }
    glogx(2, "Bramka: nieobsługiwana podkomenda TRANS2 0x%x", tp.sub);
    return E_BADFUNC;
}

/* ------------------------------------------------------------------ TRANS: RAP przez \PIPE\LANMAN */
typedef struct rapsh { u8 name[13]; u32 type; char remark[64]; } rapsh;
typedef struct raplist { rapsh *a; int n, cap; } raplist;
static int rap_share_cb(void *ud, const WCHAR *name, u32 type, const WCHAR *remark)
{
    raplist *l = (raplist *)ud;
    u8 nm[64];
    u32 n;
    if ((type & 0xFFFF) != 0) return 0;               /* tylko udzialy dyskowe */
    n = w2oem(name, -1, nm, 60);
    if (!n || n > 12) return 0;                       /* RAP: nazwa do 12 znakow */
    if (l->n == l->cap) { l->cap = l->cap ? l->cap * 2 : 16; l->a = (rapsh *)mem_realloc(l->a, l->cap * sizeof(rapsh)); }
    memset(&l->a[l->n], 0, sizeof(rapsh));
    memcpy(l->a[l->n].name, nm, n);
    l->a[l->n].type = type & 0xFFFF;
    l->a[l->n].remark[w2oem(remark, -1, (u8 *)l->a[l->n].remark, 60)] = 0;
    l->n++;
    return 0;
}

static u32 h_trans(rq *r, int wc, const u8 *w, u32 bc, const u8 *b, u8 *o, u32 *ol)
{
    tparm tp;
    u16 op, level, bufsz;
    const u8 *p, *e;
    u8 par[8], *d = r->c->tmp;
    u32 dl = 0;
    int t = tree_get(r);
    (void)bc; (void)b;
    if (t < 0) return E_INVTID;
    if (!trans_parse(r, wc, w, &tp) || tp.pl < 2) return E_BADPARAM;
    op = rd16(tp.par);
    p = tp.par + 2; e = tp.par + tp.pl;
    while (p < e && *p) p++;
    p++;                                              /* opis parametrow */
    while (p < e && *p) p++;
    p++;                                              /* opis danych */
    if (p + 4 > e) { level = 0; bufsz = 0; } else { level = rd16(p); bufsz = rd16(p + 2); }
    if (bufsz > 0x8000) bufsz = 0x8000;
    memset(par, 0, sizeof(par));
    if (op == 0) {                                    /* NetShareEnum */
        raplist l;
        int i, fit = 0;
        u32 esz = level == 0 ? 13 : 20, strpos;
        u32 st;
        memset(&l, 0, sizeof(l));
        st = up_ensure();
        if (st == ST_OK) st = smb_enum_shares(&g_up, rap_share_cb, &l);
        up_check(st);
        if (st != ST_OK) { wr16(par, 2102); return trans_resp(r, o, par, 8, 0, 0, ol); }   /* NERR_ServiceNotInstalled */
        /* ile wpisow zmiesci sie w buforze klienta (z komentarzami) */
        strpos = 0;
        for (i = 0; i < l.n; i++) {
            u32 need = (u32)(i + 1) * esz + strpos + (level ? str_len(l.a[i].remark) + 1 : 0);
            if (need > bufsz) break;
            if (level) strpos += str_len(l.a[i].remark) + 1;
            fit++;
        }
        strpos = (u32)fit * esz;
        for (i = 0; i < fit; i++) {
            u8 *q = d + i * esz;
            memset(q, 0, esz);
            memcpy(q, l.a[i].name, 13);
            if (level) {
                u32 rl = str_len(l.a[i].remark) + 1;
                wr16(q + 14, (u16)l.a[i].type);
                wr32(q + 16, strpos);
                memcpy(d + strpos, l.a[i].remark, rl);
                strpos += rl;
            }
        }
        dl = fit ? strpos : 0;
        wr16(par, fit < l.n ? 234 : 0);              /* ERROR_MORE_DATA */
        wr16(par + 2, 0);
        wr16(par + 4, (u16)fit);
        wr16(par + 6, (u16)l.n);
        mem_free(l.a);
        return trans_resp(r, o, par, 8, d, dl, ol);
    }
    if (op == 13) {                                   /* NetServerGetInfo */
        static const char cm[] = APPNAME " - SMB3 gateway";
        memset(d, 0, 26);
        memcpy(d, GW_NAME, sizeof(GW_NAME) - 1);
        if (level == 0) dl = 16;
        else {
            d[16] = 4; d[17] = 0;
            wr32(d + 18, 0x00000003);                 /* SV_TYPE_WORKSTATION | SV_TYPE_SERVER */
            wr32(d + 22, 26);
            memcpy(d + 26, cm, sizeof(cm));
            dl = 26 + sizeof(cm);
        }
        if (dl > bufsz) { wr16(par, 2123); wr16(par + 4, (u16)dl); return trans_resp(r, o, par, 6, 0, 0, ol); }  /* NERR_BufTooSmall */
        wr16(par + 4, (u16)dl);
        return trans_resp(r, o, par, 6, d, dl, ol);
    }
    glogx(2, "Bramka: nieobsługiwane wywołanie RAP %u", op);
    wr16(par, 50);                                    /* ERROR_NOT_SUPPORTED */
    return trans_resp(r, o, par, 4, 0, 0, ol);
}

/* ------------------------------------------------------------------ dyspozytor */
typedef u32 (*hfn)(rq *, int, const u8 *, u32, const u8 *, u8 *, u32 *);
static hfn handler(u8 cmd)
{
    switch (cmd) {
    case 0x00: return h_mkdir;
    case 0x01: return h_rmdir;
    case 0x02: return h_open;
    case 0x03: case 0x0F: return h_create;
    case 0x04: return h_close;
    case 0x05: return h_flush;
    case 0x06: return h_delete;
    case 0x07: return h_rename;
    case 0x08: return h_qinfo;
    case 0x09: return h_setinfo;
    case 0x0A: return h_read;
    case 0x0B: return h_write;
    case 0x10: return h_checkdir;
    case 0x11: return h_empty;          /* PROCESS_EXIT */
    case 0x12: return h_seek;
    case 0x22: return h_setinfo2;
    case 0x23: return h_qinfo2;
    case 0x24: return h_lockx;
    case 0x25: return h_trans;
    case 0x2B: return h_echo;
    case 0x2D: return h_openx;
    case 0x2E: return h_readx;
    case 0x2F: return h_writex;
    case 0x32: return h_trans2;
    case 0x34: return h_findclose;
    case 0x71: return h_treedisc;
    case 0x72: return h_negotiate;
    case 0x73: return h_sesssetup;
    case 0x74: return h_logoff;
    case 0x75: return h_treeconn;
    case 0x80: return h_qdisk;
    case 0x81: case 0x82: case 0x83: case 0x84: return h_search;
    }
    return 0;
}
static int is_andx(u8 cmd)
{
    return cmd == 0x24 || cmd == 0x2D || cmd == 0x2E || cmd == 0x2F || cmd == 0x73 || cmd == 0x74 || cmd == 0x75 || cmd == 0xA2;
}

/* przetwarza jedno zadanie SMB1; zwraca dlugosc odpowiedzi (0 = bez odpowiedzi) */
static u32 smb_process(gcl *c, const u8 *q, u32 len, u8 *rs)
{
    rq r;
    u8 cmd = q[4], *o = rs + 32, *andx = 0;
    const u8 *blk = q + 32;
    u32 err = 0, hops = 0, lastoff = 32;
    if (len < 35 || q[0] != 0xFF || q[1] != 'S' || q[2] != 'M' || q[3] != 'B') { glogx(1, "Bramka: odrzucono nieprawidłową wiadomość SMB (%u B)", len); return 0; }
    memcpy(rs, q, 32);
    memset(rs + 5, 0, 4);
    rs[9] = (u8)(q[9] | 0x80);
    wr16(rs + 10, (u16)((rd16(q + 10) & 0x0001) | 0x0001));
    r.c = c; r.q = q; r.len = len; r.rs = rs; r.tid = rd16(q + 24); r.noresp = 0;
    g_curshare = L"";
    g_curutid_ok = 0;
    for (;;) {
        int wc;
        const u8 *w, *b;
        u32 bc, ol = 0;
        hfn h;
        u8 *ob = o;
        if (blk + 3 > q + len) { err = E_BADPARAM; break; }
        wc = blk[0]; w = blk + 1;
        if (w + 2 * wc + 2 > q + len) { err = E_BADPARAM; break; }
        bc = rd16(w + 2 * wc); b = w + 2 * wc + 2;
        if (b + bc > q + len) bc = (u32)(q + len - b);
        if (andx) { andx[0] = cmd; andx[1] = 0; wr16(andx + 2, (u16)(o - rs)); }
        if (g_trace) {                              /* diagnostyka: kazda komenda */
            char lb[200], pb[64];
            u32 k = 0, i0 = (bc && (b[0] == 4 || b[0] == 0)) ? 1 : 0;
            for (; i0 < bc && k < 50 && b[i0]; i0++) pb[k++] = (b[i0] >= 32 && b[i0] < 127) ? (char)b[i0] : '?';
            pb[k] = 0;
            if (cmd == 0x32 && wc >= 15) {
                u32 po = rd16(w + 20), pc = rd16(w + 18), sub = rd16(w + 28), lvl = 0, o2 = 0;
                if (sub == 1) { lvl = 6; o2 = 12; } else if (sub == 2) lvl = 4;
                else if (sub == 5 || sub == 6) { lvl = 0; o2 = 6; } else if (sub == 7 || sub == 8) lvl = 2;
                k = 0;
                if (o2) for (i0 = po + o2; i0 < po + pc && i0 < len && k < 50 && q[i0]; i0++) pb[k++] = (q[i0] >= 32 && q[i0] < 127) ? (char)q[i0] : '?';
                pb[k] = 0;
                fmt(lb, sizeof(lb), T("Bramka> TRANS2 0x%02x poziom 0x%x %s"), sub, (po + lvl + 2 <= len && pc >= lvl + 2) ? (u32)rd16(q + po + lvl) : 0, pb);
            } else fmt(lb, sizeof(lb), T("Bramka> 0x%02x wc %d tid %u %s"), cmd, wc, (u32)r.tid, pb);
            gl_out(2, lb);
        }
        h = handler(cmd);
        if (!h) { glogx(2, "Bramka: nieobsługiwana komenda SMB1 0x%02x", cmd); err = E_NOSUPPORT; }
        else err = h(&r, wc, w, bc, b, o, &ol);
        if (r.noresp) return 0;
        if (err && h && err != E_NOFILES) {          /* diagnostyka: komenda, blad DOS i poczatek sciezki */
            char lb[200], pb[64];
            u32 k = 0, i0 = (bc && (b[0] == 4 || b[0] == 0)) ? 1 : 0;
            if (cmd == 0x2D || cmd == 0x75) i0 = 0;
            for (; i0 < bc && k < 60 && b[i0]; i0++) pb[k++] = (b[i0] >= 32 && b[i0] < 127) ? (char)b[i0] : '?';
            pb[k] = 0;
            fmt(lb, sizeof(lb), T("Bramka: komenda 0x%02x (wc %d) -> błąd DOS %u/%u %s"), cmd, wc, err >> 16, err & 0xFFFF, pb);
            gl_out(2, lb);
        }
        if (err) break;
        o += ol;
        if (!is_andx(cmd) || wc < 2 || w[0] == 0xFF) break;
        if (++hops > 8 || rd16(w + 2) <= lastoff || rd16(w + 2) >= len) break;
        andx = ob + 1;
        lastoff = rd16(w + 2);
        cmd = w[0];
        blk = q + lastoff;
    }
    if (err) {
        o[0] = 0; o[1] = 0; o[2] = 0;
        o += 3;
        rs[5] = (u8)(err >> 16); rs[6] = 0; wr16(rs + 7, (u16)err);
    }
    return (u32)(o - rs);
}

/* ------------------------------------------------------------------ siec */
static int recv_all(SOCKET s, u8 *b, u32 n)
{
    while (n) {
        int r = recv(s, (char *)b, (int)n, 0);
        if (r <= 0) return 0;
        b += r; n -= (u32)r;
    }
    return 1;
}
static int send_all(SOCKET s, const u8 *b, u32 n)
{
    while (n) {
        int r = send(s, (const char *)b, (int)n, 0);
        if (r <= 0) return 0;
        b += r; n -= (u32)r;
    }
    return 1;
}

static void cl_free(gcl *c)
{
    int i;
    for (i = 0; i < MAXFIDS; i++) if (c->files[i].used) {
        u32 utid;
        if (g_up.connected && up_tree(c, c->files[i].tree, &utid) == ST_OK) smb_close(&g_up, utid, c->files[i].fid);
        mem_free(c->files[i].path);
    }
    for (i = 0; i < MAXSRCH; i++) if (c->srch[i].used) srch_free(&c->srch[i]);
    closesocket(c->s);
    mem_free(c->rb); mem_free(c->sb); mem_free(c->tmp);
    mem_free(c);
}

/* obsluguje jedna wiadomosc NetBIOS; 0 = zamknij polaczenie */
static int cl_message(gcl *c)
{
    u32 len, rl;
    if (!recv_all(c->s, c->rb, 4)) { if (g_trace) glog(2, "Bramka: klient zamknął połączenie%s", 0); return 0; }
    len = ((u32)(c->rb[1] & 1) << 16) | ((u32)c->rb[2] << 8) | c->rb[3];
    if (len > BUFSZ - 8) { glogx(1, "Bramka: zbyt długa wiadomość (%u B)", len); return 0; }
    if (len && !recv_all(c->s, c->rb + 4, len)) return 0;
    if (g_trace && c->rb[0] != 0) glogx(2, "Bramka: NetBIOS typ 0x%02x", c->rb[0]);
    if (g_trace && c->rb[0] == 0x81 && len >= 34) {   /* nazwa wywolana: 32 znaki kodowania "polowkowego" */
        char nm[20], lb[80];
        int i;
        for (i = 0; i < 16; i++) nm[i] = (char)(((c->rb[5 + 2 * i] - 'A') << 4) | (c->rb[6 + 2 * i] - 'A'));
        nm[15] = 0;
        for (i = 0; i < 15; i++) if ((u8)nm[i] < 32) nm[i] = '.';
        fmt(lb, sizeof(lb), T("Bramka: sesja NetBIOS do nazwy '%s'"), nm);
        gl_out(2, lb);
    }
    switch (c->rb[0]) {
    case 0x81: {                                    /* zadanie sesji: akceptuj kazda nazwe */
        u8 ok[4] = { 0x82, 0, 0, 0 };
        return send_all(c->s, ok, 4); }
    case 0x85: return 1;                            /* keep-alive */
    case 0x00:
        {
        u32 t0 = ms_now(), t1;
        rl = smb_process(c, c->rb + 4, len, c->sb + 4);
        if (!rl) return 1;
        t1 = ms_now();
        c->sb[0] = 0; c->sb[1] = (u8)((rl >> 16) & 1); c->sb[2] = (u8)(rl >> 8); c->sb[3] = (u8)rl;
        if (!send_all(c->s, c->sb, rl + 4)) { glogx(1, "Bramka: błąd wysyłania odpowiedzi (%u B)", rl); return 0; }
        if (g_trace) {
            char lb[100];
            fmt(lb, sizeof(lb), T("Bramka< odpowiedź %u B (obsługa %u ms, wysyłanie %u ms)"), rl, t1 - t0, ms_now() - t1);
            gl_out(2, lb);
        }
        return 1;
        }
    }
    glogx(1, "Bramka: nieznany typ wiadomości NetBIOS 0x%02x", c->rb[0]);
    return 0;
}

static DWORD WINAPI gw_thread(LPVOID arg)
{
    (void)arg;
    while (!g_stop) {
        fd_set fs;
        struct timeval tv;
        int i;
        FD_ZERO(&fs);
        FD_SET(g_ls, &fs);
        for (i = 0; i < MAXCL; i++) if (g_cl[i]) FD_SET(g_cl[i]->s, &fs);
        tv.tv_sec = 0; tv.tv_usec = 300000;
        if (select(0, &fs, 0, 0, &tv) <= 0) continue;
        if (g_stop) break;
        if (FD_ISSET(g_ls, &fs)) {
            struct sockaddr_in a;
            int al = sizeof(a);
            SOCKET s = accept(g_ls, (struct sockaddr *)&a, &al);
            if (s != INVALID_SOCKET) {
                for (i = 0; i < MAXCL && g_cl[i]; i++) {}
                if (i == MAXCL) closesocket(s);
                else {
                    gcl *c = (gcl *)mem_alloc(sizeof(gcl));
                    int one = 1;
                    setsockopt(s, IPPROTO_TCP, TCP_NODELAY, (char *)&one, sizeof(one));
                    c->s = s; c->maxbuf = 4356;
                    c->rb = (u8 *)mem_alloc(BUFSZ); c->sb = (u8 *)mem_alloc(BUFSZ); c->tmp = (u8 *)mem_alloc(BUFSZ);
                    g_cl[i] = c;
                    glog(2, "Bramka: połączył się klient sieci Windows%s", 0);
                }
            }
        }
        for (i = 0; i < MAXCL; i++) {
            if (g_cl[i] && FD_ISSET(g_cl[i]->s, &fs)) {
                if (!cl_message(g_cl[i])) {
                    cl_free(g_cl[i]); g_cl[i] = 0;
                    glog(2, "Bramka: klient sieci Windows rozłączył się%s", 0);
                }
            }
        }
    }
    {
        int i;
        for (i = 0; i < MAXCL; i++) if (g_cl[i]) { cl_free(g_cl[i]); g_cl[i] = 0; }
    }
    alias_clear();
    g_curshare = L"";
    scanned_clear();
    smb_disconnect(&g_up);
    return 0;
}

static void up_log(void *ud, int lvl, const char *msg)
{
    (void)ud;
    if (g_trace || lvl == 1) { char b[300]; fmt(b, sizeof(b), T("Bramka/serwer: %s"), msg); gl_out(lvl == 1 ? 1 : 2, b); }
}

/* ------------------------------------------------------------------ API */
int gw_start(const gw_opts *o, gw_log_fn log)
{
    struct sockaddr_in a;
    int one = 1;
    DWORD tid;
    if (g_th) return 0;
    g_log = log;
    if (!g_lq_init) { InitializeCriticalSection(&g_lq_cs); g_lq_init = 1; }
    str_ncpy(g_host, o->host, sizeof(g_host));
    str_ncpy(g_user, o->user ? o->user : "", sizeof(g_user));
    str_ncpy(g_dom, o->domain ? o->domain : "", sizeof(g_dom));
    str_ncpy(g_pass, o->pass ? o->pass : "", sizeof(g_pass));
    str_ncpy(g_bind, o->bind_ip && *o->bind_ip ? o->bind_ip : "127.0.0.1", sizeof(g_bind));
    g_port = o->port; g_enc = o->enc; g_smb3 = o->smb3only;
    g_trace = o->trace;
    if (g_trace && g_tf == INVALID_HANDLE_VALUE) {
        char tp[MAX_PATH];
        GetWindowsDirectoryA(tp, MAX_PATH - 16);
        str_ncat(tp, "\\GWTRACE.TXT", MAX_PATH);
        g_tf = CreateFileA(tp, GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    }
    tz_init();
    g_ls = socket(AF_INET, SOCK_STREAM, 0);
    if (g_ls == INVALID_SOCKET) return WSAGetLastError();
    setsockopt(g_ls, SOL_SOCKET, SO_REUSEADDR, (char *)&one, sizeof(one));
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = htons(o->listen_port ? o->listen_port : 139);
    a.sin_addr.s_addr = inet_addr(g_bind);
    if (bind(g_ls, (struct sockaddr *)&a, sizeof(a)) || listen(g_ls, 4)) {
        int e = WSAGetLastError();
        closesocket(g_ls); g_ls = INVALID_SOCKET;
        mem_wipe(g_pass, sizeof(g_pass));
        return e ? e : -1;
    }
    smb_init(&g_up);
    g_up.log = up_log;
    g_up.cancel = &g_stop;
    g_stop = 0;
    g_th = CreateThread(NULL, 0, gw_thread, NULL, 0, &tid);
    if (!g_th) { closesocket(g_ls); g_ls = INVALID_SOCKET; return -1; }
    return 0;
}

void gw_stop(void)
{
    if (!g_th) return;
    InterlockedExchange((LONG *)&g_stop, 1);
    if (WaitForSingleObject(g_th, 8000) == WAIT_TIMEOUT) TerminateThread(g_th, 0);
    CloseHandle(g_th);
    g_th = 0;
    closesocket(g_ls);
    g_ls = INVALID_SOCKET;
    mem_wipe(g_pass, sizeof(g_pass));
    gw_poll();                                         /* zalegle wpisy do pliku sladu i okna */
    if (g_tf != INVALID_HANDLE_VALUE) { CloseHandle(g_tf); g_tf = INVALID_HANDLE_VALUE; }
}

void gw_poll(void)
{
    if (!g_lq_init) return;
    for (;;) {
        char *s;
        int lvl;
        EnterCriticalSection(&g_lq_cs);
        if (!g_lq_n) { LeaveCriticalSection(&g_lq_cs); break; }
        s = g_lq[g_lq_head]; lvl = g_lq_lvl[g_lq_head];
        g_lq_head = (g_lq_head + 1) % LOGQ; g_lq_n--;
        LeaveCriticalSection(&g_lq_cs);
        if (g_tf != INVALID_HANDLE_VALUE) {
            DWORD n;
            WriteFile(g_tf, s, str_len(s), &n, NULL);
            WriteFile(g_tf, "\r\n", 2, &n, NULL);
        }
        if (g_log) g_log(lvl, s + 13);                     /* bez "hh:mm:ss.mmm " */
        mem_free(s);
    }
}

int gw_running(void) { return g_th != 0; }
