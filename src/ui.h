/* ui.h - wyswietlanie tekstow niezaleznie od strony kodowej systemu.
 *
 * "Tekst UI" to napis w kodowaniu, ktore zna tylko ten modul:
 *   NT 4/2000/XP+   UTF-8, pokazywany funkcjami ...W (Unicode)
 *   Win9x, polski na systemie innym niz srodkowoeuropejski:
 *                   CP1250, rysowany czcionka z zestawem EASTEUROPE (menu i komunikaty rysujemy sami)
 *   Win9x, pozostale przypadki: strona kodowa systemu
 * Nazwy plikow na Win9x sa zawsze w CP_ACP - przed polaczeniem z tekstem UI trzeba je przepuscic przez a2u/w2u.
 */
#ifndef UI_H
#define UI_H
#include "rt.h"
#include <commctrl.h>
#ifndef CCM_SETUNICODEFORMAT
#define CCM_SETUNICODEFORMAT 0x2005
#define CCM_GETUNICODEFORMAT 0x2006
#endif
#include "lang.h"

extern int ui_nt;                                    /* 1 = Unicode (rodzina NT) */
void  ui_setup(HINSTANCE inst);                      /* po starcie i po kazdej zmianie g_lang */
HFONT ui_font(void);                                 /* czcionka kontrolek z tekstem UI */

const char *U(const char *pl);                       /* tlumaczenie -> tekst UI; tylko dla literalow (cache) */
void  utf8_to_ui(const char *s, char *out, u32 outsz);
char *w2u(const WCHAR *s);                           /* alokuja */
char *a2u(const char *s);
WCHAR *u2w(const char *s);
char *a2ub(const char *s, char *out, u32 outsz);     /* do podanego bufora, zwraca out */
#define AU(s) a2ub((s), (char[MAX_PATH * 3]){0}, MAX_PATH * 3)

HWND  ui_edit(DWORD ex, DWORD style, HWND parent, int id, HINSTANCE inst);   /* na NT okno Unicode */
void  ui_text(HWND h, const char *s);
WCHAR *ui_gettextw(HWND h);                          /* alokuje */
void  ui_settextw(HWND h, const WCHAR *s);
void  ui_caption(HWND h, const char *s);
void  ui_item(HWND dlg, int id, const char *s);      /* ustawia tez czcionke */
void  ui_append(HWND edit, const char *s);
int   ui_textw(const char *s);
void  ui_col(HWND list, int i, int fmt, int cx, const char *s, int insert);
void  ui_listmode(HWND list);                        /* po ui_setup(), dla kazdej listy */
void  ui_lvtext(HWND list, int row, int col, const char *s);
void  ui_status(HWND h, int part, const char *s);
int   ui_msgbox(HWND owner, const char *text, const char *cap, UINT flags);

void  ui_menu(HMENU m, UINT flags, UINT_PTR id, const char *s);
void  ui_menubar(HMENU bar, HMENU sub, const char *s);
int   ui_measure(MEASUREITEMSTRUCT *mi);
int   ui_draw(const DRAWITEMSTRUCT *di);
LRESULT ui_menuchar(HMENU m, int ch);

#endif
