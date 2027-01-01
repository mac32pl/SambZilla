/* rt.h - minimalny "runtime" bez CRT, zgodny z Windows 95 .. XP */
#ifndef RT_H
#define RT_H

#undef WINVER
#undef _WIN32_WINNT
#undef _WIN32_IE
#define WINVER       0x0400
#define _WIN32_WINNT 0x0400
#define _WIN32_IE    0x0300
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

typedef unsigned char      u8;
typedef unsigned short     u16;
typedef unsigned int       u32;
typedef unsigned long long u64;
typedef long long          s64;

/* pamiec */
void *mem_alloc(u32 n);              /* wyzerowana */
void *mem_realloc(void *p, u32 n);
void  mem_free(void *p);
void  mem_wipe(void *p, u32 n);      /* zerowanie danych wrazliwych */

/* little endian */
static __inline u16 rd16(const u8 *p) { return (u16)(p[0] | (p[1] << 8)); }
static __inline u32 rd32(const u8 *p) { return (u32)p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16) | ((u32)p[3] << 24); }
static __inline u64 rd64(const u8 *p) { return (u64)rd32(p) | ((u64)rd32(p + 4) << 32); }
static __inline void wr16(u8 *p, u16 v) { p[0] = (u8)v; p[1] = (u8)(v >> 8); }
static __inline void wr32(u8 *p, u32 v) { p[0] = (u8)v; p[1] = (u8)(v >> 8); p[2] = (u8)(v >> 16); p[3] = (u8)(v >> 24); }
static __inline void wr64(u8 *p, u64 v) { wr32(p, (u32)v); wr32(p + 4, (u32)(v >> 32)); }

/* napisy ANSI */
u32   str_len(const char *s);
void  str_ncpy(char *d, const char *s, u32 n);   /* zawsze konczy NUL-em, n = rozmiar bufora */
void  str_ncat(char *d, const char *s, u32 n);
char *str_dup(const char *s);
int   str_icmp(const char *a, const char *b);
/* formatowanie bez user32 (bezpieczne w watkach roboczych na Win9x): %s %c %d %u %x %X, flaga 0, szerokosc, l */
u32   fmt(char *out, u32 max, const char *f, ...);
u32   ms_now(void);
char *str_chr(const char *s, int c);
char *str_rchr(const char *s, int c);

/* napisy UTF-16 */
u32    w_len(const WCHAR *s);
void   w_ncpy(WCHAR *d, const WCHAR *s, u32 n);
void   w_ncat(WCHAR *d, const WCHAR *s, u32 n);
WCHAR *w_dup(const WCHAR *s);
WCHAR *w_dupn(const WCHAR *s, u32 n);
WCHAR *a2w(const char *s);                     /* ANSI (CP_ACP) -> UTF-16, alokuje */
char  *w2a(const WCHAR *s, int len);           /* UTF-16 -> ANSI, len w znakach lub -1 */
char  *w2utf8(const WCHAR *s);                  /* UTF-16 -> UTF-8, alokuje */

/* formatowanie */
void u64_to_dec(u64 v, char *out);
void fmt_size(u64 v, char *out);               /* 1 234 567 */
void fmt_size_short(u64 v, char *out);         /* 1,2 MB */
void fmt_filetime(u64 ft, char *out);          /* RRRR-MM-DD GG:MM */
void fmt_hex(const u8 *p, u32 n, char *out);

void utf8_to_acp(const char *utf8, char *out, u32 outsz);  /* z transliteracja polskich liter, ktorych brak w CP_ACP */

#endif
