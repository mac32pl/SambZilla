/* ui.c - patrz ui.h */
#include "ui.h"
#include "resource.h"

int ui_nt;
static int g_ce;                    /* Win9x: teksty w CP1250 rysowane czcionka EASTEUROPE */
static HFONT g_def, g_cefont;
static int g_cetried;
static HINSTANCE g_hi;
static HWND g_sb;
static int g_lvw;                   /* listy na Win9x przyjmuja Unicode */

/* ------------------------------------------------------------------ kodowanie */
static const struct { WCHAR w; u8 c; } cp1250[] = {
    {0x0105,0xB9},{0x0107,0xE6},{0x0119,0xEA},{0x0142,0xB3},{0x0144,0xF1},{0x00F3,0xF3},{0x015B,0x9C},{0x017A,0x9F},{0x017C,0xBF},
    {0x0104,0xA5},{0x0106,0xC6},{0x0118,0xCA},{0x0141,0xA3},{0x0143,0xD1},{0x00D3,0xD3},{0x015A,0x8C},{0x0179,0x8F},{0x017B,0xAF},{0,0}
};

static char ce_char(WCHAR w)
{
    int k;
    char b[4];
    if (w < 0x80) return (char)w;
    for (k = 0; cp1250[k].w; k++) if (cp1250[k].w == w) return (char)cp1250[k].c;
    return WideCharToMultiByte(1250, 0, &w, 1, b, 4, NULL, NULL) == 1 ? b[0] : '?';
}

/* UTF-8 -> UTF-16; znaki spoza BMP przechodza jako pary zapisane w CESU-8 (tak je tworzy w2utf8) */
static WCHAR *utf8w(const char *s)
{
    u32 n = str_len(s), i = 0, j = 0;
    WCHAR *r = (WCHAR *)mem_alloc((n + 1) * 2);
    while (i < n) {
        u8 b = (u8)s[i];
        if (b < 0x80) { r[j++] = b; i++; }
        else if ((b & 0xE0) == 0xC0 && i + 1 < n) { r[j++] = (WCHAR)(((b & 0x1F) << 6) | (s[i + 1] & 0x3F)); i += 2; }
        else if ((b & 0xF0) == 0xE0 && i + 2 < n) { r[j++] = (WCHAR)(((b & 0x0F) << 12) | ((s[i + 1] & 0x3F) << 6) | (s[i + 2] & 0x3F)); i += 3; }
        else { r[j++] = '?'; i++; }
    }
    r[j] = 0;
    return r;
}

void utf8_to_ui(const char *s, char *out, u32 outsz)
{
    if (!outsz) return;
    if (ui_nt) str_ncpy(out, s, outsz);
    else if (g_ce) {
        WCHAR *w = utf8w(s);
        u32 i;
        for (i = 0; w[i] && i + 1 < outsz; i++) out[i] = ce_char(w[i]);
        out[i] = 0;
        mem_free(w);
    } else utf8_to_acp(s, out, outsz);
}

char *w2u(const WCHAR *s)
{
    u32 n = w_len(s), i, j = 0;
    char *r;
    if (ui_nt) return w2utf8(s);
    if (!g_ce) return w2a(s, -1);
    r = (char *)mem_alloc(n + 1);
    for (i = 0; i < n; i++) r[j++] = ce_char(s[i]);
    r[j] = 0;
    return r;
}
char *a2u(const char *s)
{
    WCHAR *w;
    char *r;
    if (!ui_nt && !g_ce) return str_dup(s);
    w = a2w(s);
    r = w2u(w);
    mem_free(w);
    return r;
}
WCHAR *u2w(const char *s)
{
    u32 n, i;
    WCHAR *r;
    if (ui_nt) return utf8w(s);
    if (!g_ce) return a2w(s);
    n = str_len(s);
    r = (WCHAR *)mem_alloc((n + 1) * 2);
    for (i = 0; i < n; i++) {
        u8 c = (u8)s[i];
        int k;
        r[i] = c < 0x80 ? c : '?';
        if (c < 0x80) continue;
        for (k = 0; cp1250[k].w; k++) if (cp1250[k].c == c) break;
        if (cp1250[k].w) r[i] = cp1250[k].w;
        else MultiByteToWideChar(1250, 0, (const char *)&s[i], 1, &r[i], 1);
    }
    return r;
}
char *a2ub(const char *s, char *out, u32 outsz)
{
    char *t = a2u(s);
    str_ncpy(out, t, outsz);
    mem_free(t);
    return out;
}

typedef struct ucache { const char *key; char *val; struct ucache *next; } ucache;
static ucache *g_ucache;
static LONG g_ulock;

const char *U(const char *s)
{
    ucache *c;
    const char *t;
    char *out;
    u32 n;
    while (InterlockedExchange(&g_ulock, 1)) Sleep(0);   /* U() wolane z watku GUI i roboczego */
    for (c = g_ucache; c; c = c->next) if (c->key == s) { InterlockedExchange(&g_ulock, 0); return c->val; }
    t = T(s);
    n = str_len(t);
    out = (char *)mem_alloc(n + 1);
    utf8_to_ui(t, out, n + 1);
    c = (ucache *)mem_alloc(sizeof(*c));
    c->key = s; c->val = out; c->next = g_ucache; g_ucache = c;
    InterlockedExchange(&g_ulock, 0);
    return out;
}

/* ------------------------------------------------------------------ czcionka */
static HFONT try_font(const char *face)
{
    LOGFONTA lf;
    HFONT f;
    HDC dc = GetDC(NULL);
    HGDIOBJ old;
    char got[LF_FACESIZE];
    int ok;
    memset(&lf, 0, sizeof(lf));
    lf.lfHeight = -MulDiv(8, GetDeviceCaps(dc, LOGPIXELSY), 72);
    lf.lfWeight = FW_NORMAL;
    lf.lfCharSet = EASTEUROPE_CHARSET;
    str_ncpy(lf.lfFaceName, face, LF_FACESIZE);
    f = CreateFontIndirectA(&lf);
    old = SelectObject(dc, f);
    got[0] = 0;
    GetTextFaceA(dc, sizeof(got), got);
    ok = GetTextCharset(dc) == EASTEUROPE_CHARSET && !lstrcmpiA(got, face);
    SelectObject(dc, old);
    ReleaseDC(NULL, dc);
    if (!ok) { DeleteObject(f); return 0; }
    return f;
}

void ui_setup(HINSTANCE inst)
{
    int want;
    g_hi = inst;
    ui_nt = GetVersion() < 0x80000000u;
    g_def = (HFONT)GetStockObject(DEFAULT_GUI_FONT);
    want = g_lang == LANG_PL && GetACP() != 1250;
    if (want && !g_cetried) {
        g_cetried = 1;
        g_cefont = try_font("Tahoma");
        if (!g_cefont) g_cefont = try_font("MS Sans Serif");
        if (!g_cefont) g_cefont = try_font("Arial");
    }
    while (InterlockedExchange(&g_ulock, 1)) Sleep(0);
    g_ce = !ui_nt && want && g_cefont;       /* brak czcionki: polski bez znakow diakrytycznych */
    g_ucache = 0;                            /* stare napisy moga byc jeszcze w uzyciu - nie zwalniamy */
    InterlockedExchange(&g_ulock, 0);
}
HFONT ui_font(void) { return (g_lang == LANG_PL && GetACP() != 1250 && g_cefont) ? g_cefont : g_def; }

int ui_textw(const char *s)
{
    HDC dc = GetDC(NULL);
    SIZE sz;
    HGDIOBJ old = SelectObject(dc, ui_font());
    if (ui_nt) { WCHAR *w = utf8w(s); GetTextExtentPoint32W(dc, w, w_len(w), &sz); mem_free(w); }
    else GetTextExtentPoint32A(dc, s, str_len(s), &sz);
    SelectObject(dc, old);
    ReleaseDC(NULL, dc);
    return sz.cx;
}

/* ------------------------------------------------------------------ kontrolki */
HWND ui_edit(DWORD ex, DWORD style, HWND parent, int id, HINSTANCE inst)
{
    style |= WS_CHILD | WS_VISIBLE;
    if (ui_nt) return CreateWindowExW(ex, L"EDIT", L"", style, 0, 0, 10, 10, parent, (HMENU)(INT_PTR)id, inst, NULL);
    return CreateWindowExA(ex, "EDIT", "", style, 0, 0, 10, 10, parent, (HMENU)(INT_PTR)id, inst, NULL);
}
void ui_text(HWND h, const char *s)
{
    if (ui_nt) { WCHAR *w = utf8w(s); SetWindowTextW(h, w); mem_free(w); }
    else SetWindowTextA(h, s);
}
void ui_settextw(HWND h, const WCHAR *s)
{
    if (ui_nt) SetWindowTextW(h, s);
    else { char *a = w2a(s, -1); SetWindowTextA(h, a); mem_free(a); }
}
WCHAR *ui_gettextw(HWND h)
{
    if (ui_nt) {
        int n = GetWindowTextLengthW(h);
        WCHAR *w = (WCHAR *)mem_alloc((n + 1) * 2);
        GetWindowTextW(h, w, n + 1);
        return w;
    } else {
        int n = GetWindowTextLengthA(h);
        char *a = (char *)mem_alloc(n + 1);
        WCHAR *w;
        GetWindowTextA(h, a, n + 1);
        w = a2w(a);
        mem_free(a);
        return w;
    }
}
/* Pasek tytulu: okno jest ANSI, wiec na NT tekst Unicode trzeba podac wprost domyslnej procedurze. Na Win9x
 * Windows rysuje tytul czcionka systemowa - znaki spoza strony kodowej sa zamieniane na podobne. */
void ui_caption(HWND h, const char *s)
{
    if (ui_nt) { WCHAR *w = utf8w(s); DefWindowProcW(h, WM_SETTEXT, 0, (LPARAM)w); mem_free(w); }
    else if (g_ce) {
        char *a = str_dup(s), *p;
        int k;
        static const char plain[] = "acelnoszzACELNOSZZ";
        for (p = a; *p; p++) if ((u8)*p >= 0x80 && (u8)*p != 0xF3 && (u8)*p != 0xD3)
            for (k = 0; cp1250[k].w; k++) if (cp1250[k].c == (u8)*p) { *p = plain[k]; break; }
        SetWindowTextA(h, a);
        mem_free(a);
    } else SetWindowTextA(h, s);
}
void ui_item(HWND dlg, int id, const char *s)
{
    HWND h = GetDlgItem(dlg, id);
    if (ui_font() != g_def) SendMessageA(h, WM_SETFONT, (WPARAM)ui_font(), FALSE);
    ui_text(h, s);
}
void ui_append(HWND edit, const char *s)
{
    int len = GetWindowTextLengthA(edit);
    SendMessageA(edit, EM_SETSEL, len, len);
    if (ui_nt) { WCHAR *w = utf8w(s); SendMessageW(edit, EM_REPLACESEL, FALSE, (LPARAM)w); mem_free(w); }
    else SendMessageA(edit, EM_REPLACESEL, FALSE, (LPARAM)s);
    SendMessageA(edit, EM_SCROLLCARET, 0, 0);
}
void ui_col(HWND list, int i, int fmt, int cx, const char *s, int insert)
{
    LVCOLUMNW c;                             /* uklad pol taki sam jak w LVCOLUMNA */
    WCHAR *w = ui_nt ? utf8w(s) : 0;
    memset(&c, 0, sizeof(c));
    c.mask = LVCF_TEXT;
    if (insert) c.mask |= LVCF_WIDTH | LVCF_FMT | LVCF_SUBITEM;
    c.fmt = fmt; c.cx = cx; c.iSubItem = i;
    c.pszText = w ? w : (WCHAR *)s;
    SendMessageA(list, ui_nt ? (insert ? LVM_INSERTCOLUMNW : LVM_SETCOLUMNW) : (insert ? LVM_INSERTCOLUMNA : LVM_SETCOLUMNA), i, (LPARAM)&c);
    mem_free(w);
}
/* comctl32 5.x na Win98 trzyma teksty listy w Unicode i zamienia ANSI przez CP_ACP; w trybie CP1250 podajemy mu
 * wiec Unicode. Starsze comctl32 nie zna tego komunikatu (zwraca 0) i rysuje bajty wprost podana czcionka. */
void ui_listmode(HWND list)
{
    if (ui_nt) return;
    SendMessageA(list, CCM_SETUNICODEFORMAT, g_ce, 0);
    g_lvw = g_ce && SendMessageA(list, CCM_GETUNICODEFORMAT, 0, 0) == TRUE;
}
void ui_lvtext(HWND list, int row, int col, const char *s)
{
    LVITEMW lv;
    WCHAR *w = (ui_nt || g_lvw) ? u2w(s) : 0;
    memset(&lv, 0, sizeof(lv));
    lv.iSubItem = col; lv.pszText = w ? w : (WCHAR *)s;
    SendMessageA(list, w ? LVM_SETITEMTEXTW : LVM_SETITEMTEXTA, row, (LPARAM)&lv);
    mem_free(w);
}
void ui_status(HWND h, int part, const char *s)
{
    if (ui_nt) { WCHAR *w = utf8w(s); SendMessageW(h, SB_SETTEXTW, part, (LPARAM)w); mem_free(w); }
    else if (g_ce && part < 2) {             /* pasek stanu przelicza tekst przez CP_ACP - rysujemy sami */
        static char keep[2][600];
        str_ncpy(keep[part], s, sizeof(keep[0]));
        g_sb = h;
        SendMessageA(h, SB_SETTEXTA, part | SBT_OWNERDRAW, (LPARAM)keep[part]);
    } else SendMessageA(h, SB_SETTEXTA, part, (LPARAM)s);
}

/* ------------------------------------------------------------------ komunikaty */
typedef struct mbox { const char *text, *cap; UINT flags; } mbox;
static void place(HWND h, int x, int y, int cx, int cy) { SetWindowPos(h, 0, x, y, cx, cy, SWP_NOZORDER | SWP_NOACTIVATE); }
static INT_PTR CALLBACK msg_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_INITDIALOG) {
        mbox *b = (mbox *)l;
        int yesno = (b->flags & MB_TYPEMASK) == MB_YESNO;
        UINT ic = b->flags & MB_ICONMASK;
        RECT r, wr, cr;
        HDC dc = GetDC(h);
        HGDIOBJ old = SelectObject(dc, ui_font());
        HWND b1 = GetDlgItem(h, IDOK), b2 = GetDlgItem(h, IDCANCEL);
        int W, H, bw = 76, bh = 23, ty;
        SetWindowLongA(h, DWL_USER, yesno);
        r.left = r.top = r.bottom = 0; r.right = GetSystemMetrics(SM_CXSCREEN) * 55 / 100;
        if (r.right > 460) r.right = 460;
        DrawTextA(dc, b->text, -1, &r, DT_CALCRECT | DT_WORDBREAK | DT_NOPREFIX | DT_EXPANDTABS);
        SelectObject(dc, old);
        ReleaseDC(h, dc);
        ui_caption(h, b->cap);
        SendDlgItemMessageA(h, IDC_M_ICON, STM_SETICON, (WPARAM)LoadIconA(NULL, ic == MB_ICONERROR ? IDI_HAND : ic == MB_ICONQUESTION ? IDI_QUESTION :
                                                                         ic == MB_ICONEXCLAMATION ? IDI_EXCLAMATION : IDI_ASTERISK), 0);
        ui_item(h, IDC_PROMPT, b->text);
        ui_item(h, IDOK, yesno ? U("&Tak") : "OK");
        ui_item(h, IDCANCEL, U("&Nie"));
        ty = r.bottom < 32 ? 11 + (32 - r.bottom) / 2 : 11;
        W = 11 + 32 + 11 + r.right + 14;
        if (W < 2 * bw + 40) W = 2 * bw + 40;
        H = 11 + (r.bottom < 32 ? 32 : r.bottom) + 14;
        place(GetDlgItem(h, IDC_M_ICON), 11, 11, 32, 32);
        place(GetDlgItem(h, IDC_PROMPT), 54, ty, r.right + 4, r.bottom + 2);
        if (yesno) { place(b1, W / 2 - bw - 3, H, bw, bh); place(b2, W / 2 + 3, H, bw, bh); }
        else { place(b1, (W - bw) / 2, H, bw, bh); ShowWindow(b2, SW_HIDE); }
        H += bh + 11;
        GetWindowRect(h, &wr); GetClientRect(h, &cr);
        W += (wr.right - wr.left) - cr.right; H += (wr.bottom - wr.top) - cr.bottom;
        SystemParametersInfoA(SPI_GETWORKAREA, 0, &wr, 0);
        place(h, wr.left + (wr.right - wr.left - W) / 2, wr.top + (wr.bottom - wr.top - H) / 2, W, H);
        MessageBeep(ic);
        SetFocus(b1);
        return FALSE;
    }
    if (m == WM_COMMAND && (LOWORD(w) == IDOK || LOWORD(w) == IDCANCEL)) {
        int yesno = (int)GetWindowLongA(h, DWL_USER);
        EndDialog(h, !yesno ? IDOK : LOWORD(w) == IDOK ? IDYES : IDNO);
        return TRUE;
    }
    return FALSE;
}
int ui_msgbox(HWND owner, const char *text, const char *cap, UINT flags)
{
    if (ui_nt) {
        WCHAR *t = utf8w(text), *c = utf8w(cap);
        int r = MessageBoxW(owner, t, c, flags);
        mem_free(t); mem_free(c);
        return r;
    }
    if (g_ce) {
        mbox b;
        b.text = text; b.cap = cap; b.flags = flags;
        return (int)DialogBoxParamA(g_hi, MAKEINTRESOURCEA(IDD_MSG), owner, msg_proc, (LPARAM)&b);
    }
    return MessageBoxA(owner, text, cap, flags);
}

/* ------------------------------------------------------------------ menu
 * Na Win9x tekst menu rysuje system wlasna czcionka, wiec w trybie CP1250 pozycje rysujemy sami. */
typedef struct mitem { struct mitem *next; int bar; char txt[1]; } mitem;
static mitem *g_mi;

static mitem *mi_get(const char *s, int bar)         /* te same teksty wspoldziela jeden wpis */
{
    mitem *p;
    u32 n = str_len(s);
    for (p = g_mi; p; p = p->next) if (p->bar == bar && !lstrcmpA(p->txt, s)) return p;
    p = (mitem *)mem_alloc(sizeof(*p) + n);
    p->bar = bar;
    memcpy(p->txt, s, n + 1);
    p->next = g_mi; g_mi = p;
    return p;
}
static void menu_add(HMENU m, UINT flags, UINT_PTR id, const char *s, int bar)
{
    if (ui_nt) { WCHAR *w = utf8w(s); AppendMenuW(m, flags, id, w); mem_free(w); }
    else if (g_ce) AppendMenuA(m, (flags & ~MF_STRING) | MF_OWNERDRAW, id, (LPCSTR)mi_get(s, bar));
    else AppendMenuA(m, flags, id, s);
}
void ui_menu(HMENU m, UINT flags, UINT_PTR id, const char *s) { menu_add(m, flags, id, s, 0); }
void ui_menubar(HMENU bar, HMENU sub, const char *s) { menu_add(bar, MF_POPUP, (UINT_PTR)sub, s, 1); }

static const char *mi_split(const char *s, char *left, u32 sz)     /* "tekst\tskrot" */
{
    char *t;
    str_ncpy(left, s, sz);
    t = str_chr(left, '\t');
    if (!t) return "";
    *t = 0;
    return t + 1;
}
int ui_measure(MEASUREITEMSTRUCT *mi)
{
    mitem *p = (mitem *)mi->itemData;
    char l[200];
    const char *acc;
    HDC dc;
    HGDIOBJ old;
    RECT r;
    TEXTMETRICA tm;
    if (mi->CtlType != ODT_MENU || !p) return 0;
    acc = mi_split(p->txt, l, sizeof(l));
    dc = GetDC(NULL);
    old = SelectObject(dc, ui_font());
    memset(&r, 0, sizeof(r));
    DrawTextA(dc, l, -1, &r, DT_CALCRECT | DT_SINGLELINE);
    GetTextMetricsA(dc, &tm);
    SelectObject(dc, old);
    ReleaseDC(NULL, dc);
    mi->itemHeight = tm.tmHeight + 4;
    if (mi->itemHeight < 17) mi->itemHeight = 17;
    mi->itemWidth = p->bar ? r.right : 18 + r.right + (acc[0] ? 20 + ui_textw(acc) : 0) + 6;
    return 1;
}
int ui_draw(const DRAWITEMSTRUCT *di)
{
    mitem *p = (mitem *)di->itemData;
    char l[200];
    const char *acc;
    int sel = (di->itemState & ODS_SELECTED) != 0, gray = (di->itemState & (ODS_GRAYED | ODS_DISABLED)) != 0;
    COLORREF tc, bk, oc, ob;
    HGDIOBJ old;
    RECT r;
    int om;
    if (g_sb && di->hwndItem == g_sb) {
        const char *t = (const char *)di->itemData;
        if (!t) return 1;
        r = di->rcItem; r.left += 2;
        old = SelectObject(di->hDC, ui_font());
        om = SetBkMode(di->hDC, TRANSPARENT);
        oc = SetTextColor(di->hDC, GetSysColor(COLOR_BTNTEXT));
        DrawTextA(di->hDC, t, -1, &r, DT_SINGLELINE | DT_VCENTER | DT_LEFT | DT_NOPREFIX);
        SetTextColor(di->hDC, oc);
        SetBkMode(di->hDC, om);
        SelectObject(di->hDC, old);
        return 1;
    }
    if (di->CtlType != ODT_MENU || !p) return 0;
    acc = mi_split(p->txt, l, sizeof(l));
    bk = GetSysColor(sel ? COLOR_HIGHLIGHT : COLOR_MENU);
    tc = GetSysColor(gray ? COLOR_GRAYTEXT : sel ? COLOR_HIGHLIGHTTEXT : COLOR_MENUTEXT);
    r = di->rcItem;
    FillRect(di->hDC, &r, GetSysColorBrush(sel ? COLOR_HIGHLIGHT : COLOR_MENU));
    oc = SetTextColor(di->hDC, tc); ob = SetBkColor(di->hDC, bk);
    if (di->itemState & ODS_CHECKED) {       /* maska 1-bitowa: czarne -> kolor tekstu, biale -> tlo */
        int s = GetSystemMetrics(SM_CXMENUCHECK), sy = GetSystemMetrics(SM_CYMENUCHECK);
        HDC mdc = CreateCompatibleDC(di->hDC);
        HBITMAP bm = CreateBitmap(s, sy, 1, 1, NULL);
        HGDIOBJ obm = SelectObject(mdc, bm);
        RECT c;
        c.left = c.top = 0; c.right = s; c.bottom = sy;
        DrawFrameControl(mdc, &c, DFC_MENU, DFCS_MENUCHECK);
        BitBlt(di->hDC, r.left + 2, r.top + (r.bottom - r.top - sy) / 2, s, sy, mdc, 0, 0, SRCCOPY);
        SelectObject(mdc, obm);
        DeleteObject(bm);
        DeleteDC(mdc);
    }
    old = SelectObject(di->hDC, ui_font());
    om = SetBkMode(di->hDC, TRANSPARENT);
    if (p->bar) DrawTextA(di->hDC, l, -1, &r, DT_SINGLELINE | DT_VCENTER | DT_CENTER);
    else {
        r.left += 18; r.right -= 14;
        DrawTextA(di->hDC, l, -1, &r, DT_SINGLELINE | DT_VCENTER | DT_LEFT);
        if (acc[0]) DrawTextA(di->hDC, acc, -1, &r, DT_SINGLELINE | DT_VCENTER | DT_RIGHT);
    }
    SetBkMode(di->hDC, om);
    SelectObject(di->hDC, old);
    SetTextColor(di->hDC, oc); SetBkColor(di->hDC, ob);
    return 1;
}
LRESULT ui_menuchar(HMENU m, int ch)                 /* litery po & w menu rysowanym samodzielnie */
{
    int i, n = GetMenuItemCount(m);
    if (ch >= 'a' && ch <= 'z') ch -= 32;
    if (!g_ce) return 0;
    for (i = 0; i < n; i++) {
        MENUITEMINFOA mi;
        const char *a;
        int c;
        memset(&mi, 0, sizeof(mi));
        mi.cbSize = sizeof(mi);
        mi.fMask = MIIM_DATA | MIIM_TYPE;
        if (!GetMenuItemInfoA(m, i, TRUE, &mi) || !(mi.fType & MFT_OWNERDRAW) || !mi.dwItemData) continue;
        a = str_chr(((mitem *)mi.dwItemData)->txt, '&');
        if (!a) continue;
        c = (u8)a[1];
        if (c >= 'a' && c <= 'z') c -= 32;
        if (c == ch) return MAKELONG(i, 2 /*MNC_EXECUTE*/);
    }
    return 0;
}
