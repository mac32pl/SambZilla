/* lang.h - jezyk programu. Kluczem jest tekst polski w zrodlach (UTF-8), domyslnie pokazywany jest angielski. */
#ifndef LANG_H
#define LANG_H

#define APPNAME "SambZilla"
#define APPVER  "1.0"
#define GW_NAME "SAMBZILLA"

enum { LANG_EN = 0, LANG_PL = 1 };
extern int g_lang;
const char *T(const char *pl);      /* wynik w UTF-8; czysty kod bez user32, mozna wolac z kazdego watku */
#define N_(s) s                     /* oznacza tekst tlumaczony pozniej (dla tools/check-lang.py) */

#endif
