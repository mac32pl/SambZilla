/* rt.c - minimalny runtime bez CRT */
#include "rt.h"
#include "lang.h"

/* ---- funkcje wymagane przez kompilator ---- */
void *memcpy(void *d, const void *s, size_t n)
{
    u8 *dd = (u8 *)d; const u8 *ss = (const u8 *)s;
    while (n >= 4) { *(u32 *)dd = *(const u32 *)ss; dd += 4; ss += 4; n -= 4; }
    while (n--) *dd++ = *ss++;
    return d;
}
void *memmove(void *d, const void *s, size_t n)
{
    u8 *dd = (u8 *)d; const u8 *ss = (const u8 *)s;
    if (dd == ss || n == 0) return d;
    if (dd < ss) { while (n--) *dd++ = *ss++; }
    else { dd += n; ss += n; while (n--) *--dd = *--ss; }
    return d;
}
void *memset(void *d, int c, size_t n)
{
    u8 *dd = (u8 *)d;
    while (n--) *dd++ = (u8)c;
    return d;
}
int memcmp(const void *a, const void *b, size_t n)
{
    const u8 *x = (const u8 *)a, *y = (const u8 *)b;
    for (; n; n--, x++, y++) if (*x != *y) return *x - *y;
    return 0;
}
size_t strlen(const char *s) { const char *p = s; while (*p) p++; return (size_t)(p - s); }

/* ---- pamiec ---- */
static HANDLE g_heap;
void *mem_alloc(u32 n)
{
    if (!g_heap) g_heap = GetProcessHeap();
    return HeapAlloc(g_heap, HEAP_ZERO_MEMORY, n ? n : 1);
}
void *mem_realloc(void *p, u32 n)
{
    if (!p) return mem_alloc(n);
    return HeapReAlloc(g_heap, HEAP_ZERO_MEMORY, p, n ? n : 1);
}
void mem_free(void *p) { if (p) HeapFree(g_heap, 0, p); }
void mem_wipe(void *p, u32 n) { volatile u8 *v = (volatile u8 *)p; while (n--) *v++ = 0; }

/* ---- ANSI ---- */
u32 str_len(const char *s) { return s ? (u32)strlen(s) : 0; }
void str_ncpy(char *d, const char *s, u32 n)
{
    u32 i = 0;
    if (!n) return;
    if (s) for (; i + 1 < n && s[i]; i++) d[i] = s[i];
    d[i] = 0;
}
void str_ncat(char *d, const char *s, u32 n)
{
    u32 l = str_len(d);
    if (l < n) str_ncpy(d + l, s, n - l);
}
char *str_dup(const char *s)
{
    u32 l = str_len(s);
    char *r = (char *)mem_alloc(l + 1);
    if (s) memcpy(r, s, l);
    return r;
}
int str_icmp(const char *a, const char *b) { return lstrcmpiA(a, b); }
char *str_chr(const char *s, int c) { for (; *s; s++) if (*s == (char)c) return (char *)s; return 0; }
char *str_rchr(const char *s, int c) { const char *r = 0; for (; *s; s++) if (*s == (char)c) r = s; return (char *)r; }

/* ---- UTF-16 ---- */
u32 w_len(const WCHAR *s) { u32 n = 0; if (s) while (s[n]) n++; return n; }
void w_ncpy(WCHAR *d, const WCHAR *s, u32 n)
{
    u32 i = 0;
    if (!n) return;
    if (s) for (; i + 1 < n && s[i]; i++) d[i] = s[i];
    d[i] = 0;
}
void w_ncat(WCHAR *d, const WCHAR *s, u32 n)
{
    u32 l = w_len(d);
    if (l < n) w_ncpy(d + l, s, n - l);
}
WCHAR *w_dupn(const WCHAR *s, u32 n)
{
    WCHAR *r = (WCHAR *)mem_alloc((n + 1) * 2);
    if (s) memcpy(r, s, n * 2);
    r[n] = 0;
    return r;
}
WCHAR *w_dup(const WCHAR *s) { return w_dupn(s, w_len(s)); }
WCHAR *a2w(const char *s)
{
    int n = (int)str_len(s);
    WCHAR *r = (WCHAR *)mem_alloc((n + 1) * 2);
    if (n) { n = MultiByteToWideChar(CP_ACP, 0, s, n, r, n); if (n < 0) n = 0; }
    r[n] = 0;
    return r;
}
char *w2a(const WCHAR *s, int len)
{
    char *r;
    int n;
    if (len < 0) len = (int)w_len(s);
    r = (char *)mem_alloc(len * 2 + 1);
    n = len ? WideCharToMultiByte(CP_ACP, 0, s, len, r, len * 2, NULL, NULL) : 0;
    if (n < 0) n = 0;
    r[n] = 0;
    return r;
}

char *w2utf8(const WCHAR *s)
{
    u32 n = w_len(s), i, j = 0;
    char *r = (char *)mem_alloc(n * 3 + 1);
    for (i = 0; i < n; i++) {
        WCHAR w = s[i];
        if (w < 0x80) r[j++] = (char)w;
        else if (w < 0x800) { r[j++] = (char)(0xC0 | (w >> 6)); r[j++] = (char)(0x80 | (w & 0x3F)); }
        else { r[j++] = (char)(0xE0 | (w >> 12)); r[j++] = (char)(0x80 | ((w >> 6) & 0x3F)); r[j++] = (char)(0x80 | (w & 0x3F)); }
    }
    r[j] = 0;
    return r;
}

/* ---- formatowanie ---- */
void u64_to_dec(u64 v, char *out)
{
    char t[24]; int i = 0, j = 0;
    do { t[i++] = (char)('0' + (int)(v % 10)); v /= 10; } while (v);
    while (i) out[j++] = t[--i];
    out[j] = 0;
}
void fmt_size(u64 v, char *out)
{
    char t[24]; int n, i, j = 0;
    u64_to_dec(v, t);
    n = (int)str_len(t);
    for (i = 0; i < n; i++) {
        if (i && (n - i) % 3 == 0) out[j++] = ' ';
        out[j++] = t[i];
    }
    out[j] = 0;
}
void fmt_size_short(u64 v, char *out)
{
    static const char *units[] = { "B", "KB", "MB", "GB", "TB" };
    int u = 0;
    u64 div = 1;
    char t[24];
    while (u < 4 && v >= div * 1024) { div *= 1024; u++; }
    if (u == 0) { u64_to_dec(v, out); str_ncat(out, " B", 32); return; }
    {
        u64 x10 = (v * 10 + div / 2) / div;
        u64_to_dec(x10 / 10, out);
        str_ncat(out, g_lang == LANG_PL ? "," : ".", 32);
        t[0] = (char)('0' + (int)(x10 % 10)); t[1] = 0;
        str_ncat(out, t, 32);
        str_ncat(out, " ", 32);
        str_ncat(out, units[u], 32);
    }
}
void fmt_filetime(u64 ft, char *out)
{
    FILETIME f, l; SYSTEMTIME st;
    out[0] = 0;
    if (!ft) return;
    f.dwLowDateTime = (DWORD)ft; f.dwHighDateTime = (DWORD)(ft >> 32);
    if (!FileTimeToLocalFileTime(&f, &l)) return;
    if (!FileTimeToSystemTime(&l, &st)) return;
    wsprintfA(out, "%04d-%02d-%02d %02d:%02d", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute);
}
void fmt_hex(const u8 *p, u32 n, char *out)
{
    static const char h[] = "0123456789abcdef";
    u32 i;
    for (i = 0; i < n; i++) { out[i * 2] = h[p[i] >> 4]; out[i * 2 + 1] = h[p[i] & 15]; }
    out[n * 2] = 0;
}

/* ---- UTF-8 -> strona kodowa systemu ---- */
static const struct { WCHAR w; char a; } translit[] = {
    {0x0105,'a'},{0x0107,'c'},{0x0119,'e'},{0x0142,'l'},{0x0144,'n'},{0x00F3,'o'},{0x015B,'s'},{0x017A,'z'},{0x017C,'z'},
    {0x0104,'A'},{0x0106,'C'},{0x0118,'E'},{0x0141,'L'},{0x0143,'N'},{0x00D3,'O'},{0x015A,'S'},{0x0179,'Z'},{0x017B,'Z'},
    {0x2026,'.'},{0x2013,'-'},{0x2014,'-'},{0x201E,'"'},{0x201D,'"'},{0x00A0,' '},{0,0}
};
static int g_acp_checked, g_acp_1250;

void utf8_to_acp(const char *s, char *out, u32 outsz)
{
    u32 n, i, j;
    if (!outsz) return;
    if (!g_acp_checked) { g_acp_checked = 1; g_acp_1250 = (GetACP() == 1250); }
    n = str_len(s);
    for (i = 0, j = 0; i < n && j + 1 < outsz;) {
        u8 b = (u8)s[i];
        WCHAR w;
        if (b < 0x80) { out[j++] = (char)b; i++; continue; }
        if ((b & 0xE0) == 0xC0 && i + 1 < n) { w = (WCHAR)(((b & 0x1F) << 6) | (s[i + 1] & 0x3F)); i += 2; }
        else if ((b & 0xF0) == 0xE0 && i + 2 < n) { w = (WCHAR)(((b & 0x0F) << 12) | ((s[i + 1] & 0x3F) << 6) | (s[i + 2] & 0x3F)); i += 3; }
        else { i++; out[j++] = '?'; continue; }
        {
            char mb[4]; BOOL used = FALSE; int r, k;
            r = WideCharToMultiByte(CP_ACP, 0, &w, 1, mb, 4, NULL, &used);
            if (r == 1 && !used && (g_acp_1250 || (u8)mb[0] >= 0x80)) { out[j++] = mb[0]; continue; }
            for (k = 0; translit[k].w; k++) if (translit[k].w == w) break;
            out[j++] = translit[k].w ? translit[k].a : '?';
        }
    }
    out[j] = 0;
}

/* Wlasny odpowiednik wsprintfA. Na Win9x user32 jest w duzej czesci 16-bitowy i chroniony
 * globalna blokada Win16Mutex - watek, ktory musi odpowiadac redirectorowi sieci (bramka),
 * nie moze z niej korzystac, bo grozi to zakleszczeniem. */
#include <stdarg.h>
u32 fmt(char *out, u32 max, const char *f, ...)
{
    va_list ap;
    u32 n = 0;
    if (!max) return 0;
    va_start(ap, f);
    while (*f && n + 1 < max) {
        int zero = 0, width = 0;
        char tmp[24], *s;
        u32 len, v;
        int neg = 0, base = 10, upper = 0;
        if (*f != '%') { out[n++] = *f++; continue; }
        f++;
        if (*f == '%') { out[n++] = *f++; continue; }
        if (*f == '0') { zero = 1; f++; }
        while (*f >= '0' && *f <= '9') width = width * 10 + (*f++ - '0');
        while (*f == 'l' || *f == 'h') f++;
        switch (*f) {
        case 's': s = va_arg(ap, char *); if (!s) s = "(null)"; len = str_len(s); break;
        case 'c': tmp[0] = (char)va_arg(ap, int); tmp[1] = 0; s = tmp; len = 1; break;
        case 'd': case 'i': {
            int x = va_arg(ap, int);
            if (x < 0) { neg = 1; v = (u32)(-(x + 1)) + 1; } else v = (u32)x;
            goto num; }
        case 'X': upper = 1; /* fall through */
        case 'x': base = 16; /* fall through */
        case 'u': v = va_arg(ap, u32);
        num: {
            char *p = tmp + sizeof(tmp) - 1;
            *p = 0;
            do { u32 d = v % base; *--p = (char)(d < 10 ? '0' + d : (upper ? 'A' : 'a') + d - 10); v /= base; } while (v);
            if (neg) *--p = '-';
            s = p; len = str_len(p);
            break; }
        default: if (!*f) goto done; tmp[0] = *f; tmp[1] = 0; s = tmp; len = 1; break;
        }
        f++;
        while ((int)len < width && n + 1 < max) {
            if (zero && neg && s[0] == '-') { out[n++] = '-'; s++; neg = 0; width--; continue; }
            out[n++] = zero ? '0' : ' ';
            width--;
        }
        while (*s && n + 1 < max) out[n++] = *s++;
    }
done:
    va_end(ap);
    out[n] = 0;
    return n;
}

/* milisekundy doby wg zegara systemowego; na Win9x GetTickCount potrafi stac w miejscu,
 * gdy system czeka na redirector sieci */
u32 ms_now(void)
{
    SYSTEMTIME t;
    GetSystemTime(&t);
    return ((u32)t.wHour * 3600 + (u32)t.wMinute * 60 + t.wSecond) * 1000 + t.wMilliseconds;
}
