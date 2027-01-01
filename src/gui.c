/* gui.c - SambZilla: dwupanelowy klient SMB2/3 w stylu FileZilla dla Windows 95 .. XP
 * Watek GUI + jeden watek roboczy, ktory posiada polaczenie SMB i wykonuje kolejke zadan.
 */
#include "rt.h"
#include <commctrl.h>
#include <shellapi.h>
#include <winnetwk.h>
#include "smb2.h"
#include "gw.h"
#include "ui.h"
#include "resource.h"

#define MSGBUF 1100                     /* bufor komunikatu (wsprintfA zapisuje do 1024 znakow) */

/* ------------------------------------------------------------------ identyfikatory */
enum {
    IDC_HOST = 101, IDC_PORT, IDC_USER, IDC_PASS, IDC_ENC, IDC_CONNECT, IDC_DISCONNECT,
    IDC_LOG = 110, IDC_LPATH = 120, IDC_LLIST, IDC_RPATH = 130, IDC_RLIST, IDC_QUEUE = 140, IDC_STATUS = 150,
    IDM_EXIT = 200, IDM_DISCONNECT, IDM_UPLOAD, IDM_DOWNLOAD, IDM_OPEN, IDM_MKDIR, IDM_RENAME, IDM_DELETE,
    IDM_REFRESH, IDM_OW_ASK, IDM_OW_OVER, IDM_OW_SKIP, IDM_OW_RESUME, IDM_CANCEL, IDM_CLEARFAILED, IDM_ABOUT,
    IDM_QREMOVE, IDM_PARENT, IDM_SMB3ONLY, IDM_FOCUSHOST, IDM_CLEARLOG,
    IDM_SITES, IDM_SAVESITE, IDM_OPENSHARE, IDM_SHOWHIDDEN, IDM_GATEWAY, IDM_LANG_EN, IDM_LANG_PL,
    IDM_SITE0 = 400
};

#define WM_W_LOG      (WM_APP + 1)
#define WM_W_STATE    (WM_APP + 2)
#define WM_W_LIST     (WM_APP + 3)
#define WM_W_XPROG    (WM_APP + 4)
#define WM_W_XDONE    (WM_APP + 5)
#define WM_W_ASK      (WM_APP + 6)
#define WM_W_RCHANGED (WM_APP + 7)
#define WM_W_LCHANGED (WM_APP + 8)
#define WM_W_BUSY     (WM_APP + 9)

enum { K_UP, K_DRIVE, K_SHARE, K_DIR, K_FILE };

typedef struct item {
    char *name;         /* ANSI do wyswietlania */
    WCHAR *wname;       /* oryginalna nazwa zdalna */
    u32 attr;
    u64 size, mtime;
    int kind;
    char *type;         /* opis typu (nie zwalniany - z pamieci podrecznej) lub komentarz udzialu */
    int own_type;       /* type nalezy zwolnic */
    int icon;
    int hidden;         /* udzial: 1 ukryty (nazwa$ / STYPE_SPECIAL), 2 otwarty recznie */
} item;

typedef struct pane {
    HWND label, path, list;
    item *items; int n;
    int sortcol, sortdesc;
    int remote;
    char lpath[MAX_PATH];
    WCHAR rpath[1024];
} pane;

typedef struct listing { WCHAR *path; item *items; int n; u32 status; } listing;
typedef struct xprog { u64 done, total; u32 rate; char file[MAX_PATH]; } xprog;
typedef struct askinfo { const char *name; u64 ssize, dsize, smtime, dmtime; int can_resume; int result; } askinfo;

enum { J_CONNECT, J_DISCONNECT, J_LIST, J_DOWNLOAD, J_UPLOAD, J_MKDIR, J_DELETE, J_RENAME, J_QUIT };
typedef struct job {
    struct job *next;
    int type, qid, isdir;
    char *lpath;
    WCHAR *rpath, *rpath2;
    char host[256], user[128], domain[128], pass[128];
    u16 port; int enc, smb3only;
} job;

typedef struct qitem { int id, upload, isdir; char *lpath; WCHAR *rpath; u64 size; int failed; } qitem;

/* ------------------------------------------------------------------ stan globalny */
static HINSTANCE g_inst;
static HWND g_main, g_host, g_port, g_user, g_pass, g_enc, g_btn_conn, g_btn_disc, g_log, g_queue, g_status;
static HWND g_lbl[5], g_lastfocus;
static HFONT g_font;
static HMENU g_menu;
static pane g_lp, g_rp;
static HIMAGELIST g_sysimg;
static int g_logH = 96, g_queueH = 120, g_split = 500;
static int g_drag_split;              /* 1 log, 2 kolejka, 3 pionowy */
static pane *g_drag_pane;             /* przeciaganie plikow */
static int g_connected, g_busy;
static char g_conn_desc[256];
static int g_ow_mode = IDM_OW_ASK;
static int g_smb3only;
static int g_showhidden = 1;
static WCHAR *g_extra[32];            /* udzialy otwarte w tej sesji (takze niewidoczne w liscie serwera) */
static int g_nextra;
static char g_ini[MAX_PATH];
static int g_next_qid = 1;
static pane *g_ctx_pane;

/* watek roboczy */
static HANDLE g_wthread, g_wevent;
static CRITICAL_SECTION g_jcs;
static job *g_jhead, *g_jtail;
static volatile LONG g_cancel;
static smb_conn g_conn;
static struct { char host[256], user[256], dom[128], pass[128]; u16 port; int enc, smb3; } g_lc;   /* ostatnie polaczenie (dla bramki) */
static int g_ow_all;                  /* 0 brak, IDC_OVERALL, IDC_SKIPALL */

#define SPL 5

static int w_eq(const WCHAR *a, const WCHAR *b) { while (*a && *a == *b) { a++; b++; } return *a == *b; }
static pane *pane_of(HWND h) { return (h == g_lp.list || h == g_lp.path) ? &g_lp : (h == g_rp.list || h == g_rp.path) ? &g_rp : 0; }
static void enqueue(job *j);
static void remote_list(const WCHAR *path);
static void local_load(pane *p);

/* ================================================================== narzedzia */
static void set_font(HWND h) { SendMessageA(h, WM_SETFONT, (WPARAM)g_font, FALSE); }

static void addlog(int lvl, const char *msg)
{
    char line[1200];
    SYSTEMTIME st;
    int len;
    const char *pfx = lvl == 1 ? U("Błąd:     ") : lvl == 2 ? U("Polecenie:") : U("Status:   ");
    GetLocalTime(&st);
    wsprintfA(line, "%s%02d:%02d:%02d  %s  ", (GetWindowTextLengthA(g_log) ? "\r\n" : ""), st.wHour, st.wMinute, st.wSecond, pfx);
    str_ncat(line, msg, sizeof(line));
    len = GetWindowTextLengthA(g_log);
    if (len > 24000) {                 /* limit kontrolki EDIT w Win9x */
        SendMessageA(g_log, EM_SETSEL, 0, 12000);
        SendMessageA(g_log, EM_REPLACESEL, FALSE, (LPARAM)"");
    }
    ui_append(g_log, line);
}

static void set_status(int part, const char *s) { ui_status(g_status, part, s); }

/* ---------- sciezki zdalne (UTF-16, "/udzial/katalog") ---------- */
static WCHAR *rp_join(const WCHAR *base, const WCHAR *name)
{
    u32 n = w_len(base) + w_len(name) + 2;
    WCHAR *r = (WCHAR *)mem_alloc(n * 2);
    w_ncpy(r, base, n);
    if (!(r[0] == '/' && r[1] == 0)) w_ncat(r, L"/", n);
    w_ncat(r, name, n);
    return r;
}
static void rp_parent(WCHAR *p)
{
    u32 n = w_len(p);
    while (n > 1 && p[n - 1] != '/') n--;
    if (n > 1) n--;
    p[n] = 0;
    if (!p[0]) { p[0] = '/'; p[1] = 0; }
}
static void rp_split(const WCHAR *path, WCHAR *share, WCHAR *inner)
{
    u32 i = 0, j = 0;
    while (path[i] == '/' || path[i] == '\\') i++;
    while (path[i] && path[i] != '/' && path[i] != '\\' && j < 95) share[j++] = path[i++];
    share[j] = 0;
    while (path[i] == '/' || path[i] == '\\') i++;
    w_ncpy(inner, path + i, 1024);
}
static void rp_normalize(WCHAR *p)    /* zamien \ na /, dodaj wiodacy /, usun koncowy / */
{
    WCHAR t[1024];
    u32 i, j = 0;
    t[j++] = '/';
    for (i = 0; p[i] && j < 1022; i++) {
        WCHAR c = p[i] == '\\' ? '/' : p[i];
        if (c == '/' && t[j - 1] == '/') continue;
        t[j++] = c;
    }
    if (j > 1 && t[j - 1] == '/') j--;
    t[j] = 0;
    w_ncpy(p, t, 1024);
}
static const WCHAR *rp_basename(const WCHAR *p)
{
    const WCHAR *b = p, *q;
    for (q = p; *q; q++) if (*q == '/') b = q + 1;
    return b;
}

/* ---------- udzialy otwarte recznie (ukryte) ---------- */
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
static void extra_clear(void)
{
    int i;
    for (i = 0; i < g_nextra; i++) mem_free(g_extra[i]);
    g_nextra = 0;
}
static void extra_note(const WCHAR *path)
{
    WCHAR share[96], inner[1024];
    int i;
    rp_split(path, share, inner);
    if (!share[0]) return;
    for (i = 0; i < g_nextra; i++) if (w_ieq(g_extra[i], share)) return;
    if (g_nextra < 32) g_extra[g_nextra++] = w_dup(share);
}

/* ---------- sciezki lokalne ---------- */
static void lp_join(char *out, const char *dir, const char *name)
{
    str_ncpy(out, dir, MAX_PATH);
    if (out[0] && out[str_len(out) - 1] != '\\') str_ncat(out, "\\", MAX_PATH);
    str_ncat(out, name, MAX_PATH);
}
static void safe_local_name(char *s)
{
    for (; *s; s++) if (str_chr("\\/:*?\"<>|", *s) || (u8)*s < 32) *s = '_';
}

/* ---------- ikony i typy z powloki ---------- */
typedef struct tcache { char ext[16]; int icon; char *type; } tcache;
static tcache g_tc[96]; static int g_ntc;
static int g_dir_icon = -1; static char *g_dir_type;

static void shell_type(const char *name, int isdir, int *icon, char **type)
{
    SHFILEINFOA sfi;
    const char *ext = isdir ? "" : str_rchr(name, '.');
    char key[16];
    int i;
    if (isdir) {
        if (g_dir_icon < 0) {
            memset(&sfi, 0, sizeof(sfi));
            SHGetFileInfoA("folder", FILE_ATTRIBUTE_DIRECTORY, &sfi, sizeof(sfi),
                           SHGFI_SYSICONINDEX | SHGFI_SMALLICON | SHGFI_USEFILEATTRIBUTES | SHGFI_TYPENAME);
            g_dir_icon = sfi.iIcon;
            g_dir_type = sfi.szTypeName[0] ? a2u(sfi.szTypeName) : str_dup(U("Folder"));
        }
        *icon = g_dir_icon; *type = g_dir_type;
        return;
    }
    if (!ext || str_len(ext) >= sizeof(key)) ext = ".";
    str_ncpy(key, ext, sizeof(key));
    CharLowerBuffA(key, str_len(key));
    for (i = 0; i < g_ntc; i++) if (!lstrcmpA(g_tc[i].ext, key)) { *icon = g_tc[i].icon; *type = g_tc[i].type; return; }
    memset(&sfi, 0, sizeof(sfi));
    SHGetFileInfoA(key[1] ? key : "plik", FILE_ATTRIBUTE_NORMAL, &sfi, sizeof(sfi),
                   SHGFI_SYSICONINDEX | SHGFI_SMALLICON | SHGFI_USEFILEATTRIBUTES | SHGFI_TYPENAME);
    *icon = sfi.iIcon;
    if (sfi.szTypeName[0]) *type = a2u(sfi.szTypeName);
    else if (key[1]) { char b[160]; wsprintfA(b, U("Plik %s"), AU(key + 1)); *type = str_dup(b); }
    else *type = str_dup(U("Plik"));
    if (g_ntc < 96) { str_ncpy(g_tc[g_ntc].ext, key, 16); g_tc[g_ntc].icon = *icon; g_tc[g_ntc].type = *type; g_ntc++; }
}

static void items_free(item *it, int n)
{
    int i;
    for (i = 0; i < n; i++) {
        mem_free(it[i].name); mem_free(it[i].wname);
        if (it[i].own_type) mem_free(it[i].type);
    }
    mem_free(it);
}

/* ================================================================== listy plikow */
static int CALLBACK item_cmp(LPARAM a, LPARAM b, LPARAM lp)
{
    const item *x = (const item *)a, *y = (const item *)b;
    pane *p = (pane *)lp;
    int gx, gy, r = 0;
    if (x->kind == K_UP) return -1;
    if (y->kind == K_UP) return 1;
    gx = x->kind == K_FILE; gy = y->kind == K_FILE;
    if (gx != gy) return gx - gy;
    switch (p->sortcol) {
    case 1: r = x->size < y->size ? -1 : x->size > y->size ? 1 : 0; break;
    case 2: r = lstrcmpiA(x->type ? x->type : "", y->type ? y->type : ""); break;
    case 3: r = x->mtime < y->mtime ? -1 : x->mtime > y->mtime ? 1 : 0; break;
    }
    if (!r) r = lstrcmpiA(x->name, y->name);
    return p->sortdesc ? -r : r;
}

static void pane_fill(pane *p, item *items, int n)
{
    int i;
    LVITEMA lv;
    SendMessageA(p->list, WM_SETREDRAW, FALSE, 0);
    SendMessageA(p->list, LVM_DELETEALLITEMS, 0, 0);
    items_free(p->items, p->n);
    p->items = items; p->n = n;
    for (i = 0; i < n; i++) {
        memset(&lv, 0, sizeof(lv));
        lv.mask = LVIF_TEXT | LVIF_PARAM | LVIF_IMAGE;
        lv.iItem = i;
        lv.pszText = LPSTR_TEXTCALLBACKA;
        lv.iImage = items[i].icon;
        lv.lParam = (LPARAM)&items[i];
        SendMessageA(p->list, LVM_INSERTITEMA, 0, (LPARAM)&lv);
    }
    SendMessageA(p->list, LVM_SORTITEMS, (WPARAM)p, (LPARAM)item_cmp);
    if (n) {
        memset(&lv, 0, sizeof(lv));
        lv.stateMask = LVIS_FOCUSED; lv.state = LVIS_FOCUSED;
        SendMessageA(p->list, LVM_SETITEMSTATE, 0, (LPARAM)&lv);
    }
    SendMessageA(p->list, WM_SETREDRAW, TRUE, 0);
    InvalidateRect(p->list, NULL, TRUE);
}

static void pane_set_path_text(pane *p)
{
    if (p->remote) {
        ui_settextw(p->path, p->rpath);
    } else if (p->lpath[0]) SetWindowTextA(p->path, p->lpath);
    else ui_caption(p->path, U("(Mój komputer)"));
}

static item *item_new(item **arr, int *n, int *cap)
{
    if (*n == *cap) { *cap = *cap ? *cap * 2 : 64; *arr = (item *)mem_realloc(*arr, *cap * sizeof(item)); }
    memset(&(*arr)[*n], 0, sizeof(item));
    return &(*arr)[(*n)++];
}

static void local_load(pane *p)
{
    item *arr = 0; int n = 0, cap = 0;
    item *it;
    if (!p->lpath[0]) {
        char drives[256], *d;
        GetLogicalDriveStringsA(sizeof(drives), drives);
        for (d = drives; *d; d += str_len(d) + 1) {
            SHFILEINFOA sfi;
            UINT t = GetDriveTypeA(d);
            it = item_new(&arr, &n, &cap);
            it->kind = K_DRIVE;
            it->name = str_dup(d);
            if (str_len(it->name) > 2) it->name[2] = 0;
            it->type = (char *)(t == DRIVE_REMOVABLE ? U("Dysk wymienny") : t == DRIVE_FIXED ? U("Dysk lokalny") :
                                t == DRIVE_REMOTE ? U("Dysk sieciowy") : t == DRIVE_CDROM ? U("CD-ROM") :
                                t == DRIVE_RAMDISK ? U("Dysk RAM") : U("Dysk"));
            memset(&sfi, 0, sizeof(sfi));
            SHGetFileInfoA(d, 0, &sfi, sizeof(sfi), SHGFI_SYSICONINDEX | SHGFI_SMALLICON);
            it->icon = sfi.iIcon;
        }
    } else {
        char pat[MAX_PATH];
        WIN32_FIND_DATAA fd;
        HANDLE h;
        it = item_new(&arr, &n, &cap);
        it->kind = K_UP; it->name = str_dup(".."); shell_type("..", 1, &it->icon, &it->type); it->type = "";
        lp_join(pat, p->lpath, "*.*");
        h = FindFirstFileA(pat, &fd);
        if (h != INVALID_HANDLE_VALUE) {
            do {
                int isdir = (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
                if (!lstrcmpA(fd.cFileName, ".") || !lstrcmpA(fd.cFileName, "..")) continue;
                it = item_new(&arr, &n, &cap);
                it->kind = isdir ? K_DIR : K_FILE;
                it->name = str_dup(fd.cFileName);
                it->attr = fd.dwFileAttributes;
                it->size = isdir ? 0 : (((u64)fd.nFileSizeHigh << 32) | fd.nFileSizeLow);
                it->mtime = ((u64)fd.ftLastWriteTime.dwHighDateTime << 32) | fd.ftLastWriteTime.dwLowDateTime;
                shell_type(fd.cFileName, isdir, &it->icon, &it->type);
            } while (FindNextFileA(h, &fd));
            FindClose(h);
        } else {
            char b[MSGBUF];
            wsprintfA(b, U("Nie można otworzyć katalogu %s"), AU(p->lpath));
            addlog(1, b);
        }
    }
    pane_fill(p, arr, n);
    pane_set_path_text(p);
}

static void local_go(const char *path)
{
    char np[MAX_PATH];
    str_ncpy(np, path, MAX_PATH);
    if (np[0] && np[str_len(np) - 1] != '\\') str_ncat(np, "\\", MAX_PATH);
    if (np[0]) {
        DWORD a = GetFileAttributesA(np);
        if (a == 0xFFFFFFFF || !(a & FILE_ATTRIBUTE_DIRECTORY)) {
            char b[MSGBUF];
            wsprintfA(b, U("Katalog nie istnieje: %s"), AU(np));
            addlog(1, b);
            pane_set_path_text(&g_lp);
            return;
        }
    }
    str_ncpy(g_lp.lpath, np, MAX_PATH);
    local_load(&g_lp);
}

static void local_parent(void)
{
    char p[MAX_PATH];
    int n;
    str_ncpy(p, g_lp.lpath, MAX_PATH);
    n = (int)str_len(p);
    if (n <= 3) { local_go(""); return; }
    n--;                                     /* pomin koncowy \ */
    while (n > 0 && p[n - 1] != '\\') n--;
    p[n] = 0;
    local_go(p);
}

static int list_selected(pane *p, int *idx, int max)
{
    int n = 0, i = -1;
    while (n < max && (i = (int)SendMessageA(p->list, LVM_GETNEXTITEM, i, LVNI_SELECTED)) >= 0) idx[n++] = i;
    return n;
}
static item *list_item(pane *p, int i)
{
    LVITEMA lv;
    memset(&lv, 0, sizeof(lv));
    lv.mask = LVIF_PARAM; lv.iItem = i;
    if (!SendMessageA(p->list, LVM_GETITEMA, 0, (LPARAM)&lv)) return 0;
    return (item *)lv.lParam;
}

/* ================================================================== kolejka transferow (GUI) */
static int queue_find(int id)
{
    {
        int i, n = (int)SendMessageA(g_queue, LVM_GETITEMCOUNT, 0, 0);
        for (i = 0; i < n; i++) {
            LVITEMA lv; memset(&lv, 0, sizeof(lv));
            lv.mask = LVIF_PARAM; lv.iItem = i;
            SendMessageA(g_queue, LVM_GETITEMA, 0, (LPARAM)&lv);
            if (lv.lParam && ((qitem *)lv.lParam)->id == id) return i;
        }
    }
    return -1;
}
static void queue_text(int row, int col, const char *s) { ui_lvtext(g_queue, row, col, s); }
static int queue_add(int upload, const char *lpath, const WCHAR *rpath, u64 size, int isdir)
{
    qitem *q = (qitem *)mem_alloc(sizeof(qitem));
    LVITEMA lv;
    int row;
    char sz[40], *ra;
    q->id = g_next_qid++; q->upload = upload; q->isdir = isdir; q->size = size;
    q->lpath = str_dup(lpath); q->rpath = w_dup(rpath);
    memset(&lv, 0, sizeof(lv));
    lv.mask = LVIF_TEXT | LVIF_PARAM;
    lv.iItem = (int)SendMessageA(g_queue, LVM_GETITEMCOUNT, 0, 0);
    lv.pszText = "";
    lv.lParam = (LPARAM)q;
    row = (int)SendMessageA(g_queue, LVM_INSERTITEMA, 0, (LPARAM)&lv);
    queue_text(row, 0, AU(lpath));
    queue_text(row, 1, upload ? "-->" : "<--");
    ra = w2u(rpath); queue_text(row, 2, ra); mem_free(ra);
    if (isdir) str_ncpy(sz, U("(katalog)"), sizeof(sz)); else fmt_size(size, sz);
    queue_text(row, 3, sz);
    queue_text(row, 4, U("W kolejce"));
    return q->id;
}
static void queue_remove_row(int row)
{
    LVITEMA lv; memset(&lv, 0, sizeof(lv));
    lv.mask = LVIF_PARAM; lv.iItem = row;
    if (SendMessageA(g_queue, LVM_GETITEMA, 0, (LPARAM)&lv) && lv.lParam) {
        qitem *q = (qitem *)lv.lParam;
        mem_free(q->lpath); mem_free(q->rpath); mem_free(q);
    }
    SendMessageA(g_queue, LVM_DELETEITEM, row, 0);
}

static void start_transfer(int upload, const char *lpath, const WCHAR *rpath, u64 size, int isdir)
{
    job *j = (job *)mem_alloc(sizeof(job));
    j->type = upload ? J_UPLOAD : J_DOWNLOAD;
    j->lpath = str_dup(lpath);
    j->rpath = w_dup(rpath);
    j->isdir = isdir;
    j->qid = queue_add(upload, lpath, rpath, size, isdir);
    enqueue(j);
}

/* transfery wybranych elementow; dst_* = katalog docelowy */
static void transfer_selection(pane *src, const char *dst_local, const WCHAR *dst_remote)
{
    int idx[4096], n, i;
    if (!g_connected) { addlog(1, U("Brak połączenia z serwerem")); return; }
    if ((src->remote && !dst_local) || (!src->remote && !dst_remote)) return;
    n = list_selected(src, idx, 4096);
    for (i = 0; i < n; i++) {
        item *it = list_item(src, idx[i]);
        if (!it || it->kind == K_UP || it->kind == K_DRIVE) continue;
        if (src->remote) {
            char lp[MAX_PATH], *nm;
            WCHAR *rp;
            if (!dst_local[0]) { addlog(1, U("Wybierz lokalny katalog docelowy")); return; }
            nm = str_dup(it->name); safe_local_name(nm);
            lp_join(lp, dst_local, nm); mem_free(nm);
            rp = rp_join(src->rpath, it->wname);
            start_transfer(0, lp, rp, it->size, it->kind != K_FILE);
            mem_free(rp);
        } else {
            char lp[MAX_PATH];
            WCHAR *wn, *rp;
            WCHAR sh[96], inner[1024];
            rp_split(dst_remote, sh, inner);
            if (!sh[0]) { addlog(1, U("Otwórz najpierw udział na serwerze (nie można wysyłać do listy udziałów)")); return; }
            lp_join(lp, src->lpath, it->name);
            wn = a2w(it->name);
            rp = rp_join(dst_remote, wn);
            start_transfer(1, lp, rp, it->size, it->kind == K_DIR);
            mem_free(wn); mem_free(rp);
        }
    }
}

/* ================================================================== watek roboczy */
static void enqueue(job *j)
{
    EnterCriticalSection(&g_jcs);
    if (g_jtail) g_jtail->next = j; else g_jhead = j;
    g_jtail = j;
    LeaveCriticalSection(&g_jcs);
    SetEvent(g_wevent);
}
static void job_free(job *j)
{
    mem_free(j->lpath); mem_free(j->rpath); mem_free(j->rpath2);
    mem_wipe(j->pass, sizeof(j->pass));
    mem_free(j);
}
static void wlog(int lvl, const char *utf8)
{
    char *b = (char *)mem_alloc(1024);
    utf8_to_ui(utf8, b, 1024);
    PostMessageA(g_main, WM_W_LOG, lvl, (LPARAM)b);
}
static void wlogf_st(const char *what, const WCHAR *path, u32 st)
{
    char b[1200], *a = path ? w2u(path) : 0, e[256];
    utf8_to_ui(smb_strerror(st), e, sizeof(e));
    wsprintfA(b, "%s%s%s: %s", U(what), a ? " " : "", a ? a : "", e);
    mem_free(a);
    {
        char *c = str_dup(b);
        PostMessageA(g_main, WM_W_LOG, 1, (LPARAM)c);
    }
}
static void conn_log(void *ud, int lvl, const char *msg) { (void)ud; wlog(lvl == 1 ? 1 : 0, msg); }

static void w_state(void)
{
    PostMessageA(g_main, WM_W_STATE, g_conn.connected, 0);
}

static u32 w_tree(const WCHAR *rpath, u32 *tid, WCHAR *inner)
{
    WCHAR share[96];
    u32 st;
    rp_split(rpath, share, inner);
    if (!share[0]) return 0xC0000033;
    st = smb_tree_connect(&g_conn, share, tid);
    return st;
}

/* ---------- listowanie ---------- */
typedef struct lctx { item *arr; int n, cap; } lctx;
static int share_cb(void *ud, const WCHAR *name, u32 type, const WCHAR *remark)
{
    lctx *l = (lctx *)ud;
    item *it;
    if ((type & 0xFFFF) != 0) return 0;      /* tylko udzialy dyskowe */
    it = item_new(&l->arr, &l->n, &l->cap);
    it->kind = K_SHARE;
    it->wname = w_dup(name);
    it->name = w2a(name, -1);
    it->type = w2u(remark); it->own_type = 1;
    it->icon = -2;
    {   /* udzialy administracyjne (C$, ADMIN$) i inne z $ na koncu sa "ukryte" */
        u32 nl = w_len(name);
        it->hidden = (type & 0x80000000u) || (nl && name[nl - 1] == '$');
    }
    return 0;
}
static int dir_cb(void *ud, const WCHAR *name, u32 nlen, const smb_fileinfo *fi)
{
    lctx *l = (lctx *)ud;
    item *it = item_new(&l->arr, &l->n, &l->cap);
    it->kind = (fi->attr & ATTR_DIRECTORY) ? K_DIR : K_FILE;
    it->wname = w_dupn(name, nlen);
    it->name = w2a(name, nlen);
    it->attr = fi->attr; it->size = it->kind == K_DIR ? 0 : fi->size; it->mtime = fi->mtime;
    it->icon = -1;
    return 0;
}
static void w_list(const WCHAR *path)
{
    listing *ls = (listing *)mem_alloc(sizeof(listing));
    lctx l; u32 st, tid;
    WCHAR inner[1024];
    memset(&l, 0, sizeof(l));
    ls->path = w_dup(path);
    if (!g_conn.connected) st = SMBE_NET;
    else if (path[0] == '/' && path[1] == 0) {
        st = smb_enum_shares(&g_conn, share_cb, &l);
        if (st != ST_OK) wlogf_st("Nie udało się pobrać listy udziałów (wpisz ścieżkę ręcznie, np. /udzial)", 0, st);
    } else {
        st = w_tree(path, &tid, inner);
        if (st == ST_OK) st = smb_query_dir(&g_conn, tid, inner, dir_cb, &l);
        if (st != ST_OK) wlogf_st("Nie można wyświetlić katalogu", path, st);
        else {
            char b[1200], *a = w2u(path);
            wsprintfA(b, U("Wyświetlono katalog %s (elementów: %d)"), a, l.n);
            mem_free(a);
            PostMessageA(g_main, WM_W_LOG, 0, (LPARAM)str_dup(b));
        }
    }
    ls->items = l.arr; ls->n = l.n; ls->status = st;
    if (st != ST_OK) { items_free(l.arr, l.n); ls->items = 0; ls->n = 0; }
    PostMessageA(g_main, WM_W_LIST, 0, (LPARAM)ls);
}

/* ---------- postep ---------- */
typedef struct prog { int qid; u64 done, total; DWORD t0, last; int files, skipped; char file[MAX_PATH]; } prog;
static void prog_post(prog *p, int force)
{
    DWORD now = GetTickCount();
    xprog *x;
    if (!force && now - p->last < 250) return;
    p->last = now;
    x = (xprog *)mem_alloc(sizeof(xprog));
    x->done = p->done; x->total = p->total;
    x->rate = (now - p->t0) > 300 ? (u32)((p->done * 1000) / (now - p->t0 + 1)) : 0;
    str_ncpy(x->file, p->file, MAX_PATH);
    PostMessageA(g_main, WM_W_XPROG, p->qid, (LPARAM)x);
}

static int ask_exists(prog *pg, const char *name, u64 ssize, u64 smtime, u64 dsize, u64 dmtime, int can_resume)
{
    askinfo a;
    int mode = g_ow_mode;
    DWORD t;
    if (g_ow_all == IDC_OVERALL || mode == IDM_OW_OVER) return IDC_OVER;
    if (g_ow_all == IDC_SKIPALL || mode == IDM_OW_SKIP) return IDC_SKIP;
    if (mode == IDM_OW_RESUME) return can_resume ? IDC_RESUME : IDC_OVER;
    memset(&a, 0, sizeof(a));
    a.name = name; a.ssize = ssize; a.dsize = dsize; a.smtime = smtime; a.dmtime = dmtime; a.can_resume = can_resume;
    t = GetTickCount();
    SendMessageA(g_main, WM_W_ASK, 0, (LPARAM)&a);
    pg->t0 += GetTickCount() - t;             /* czas namyslu uzytkownika nie liczy sie do predkosci */
    if (a.result == IDC_OVERALL) { g_ow_all = IDC_OVERALL; return IDC_OVER; }
    if (a.result == IDC_SKIPALL) { g_ow_all = IDC_SKIPALL; return IDC_SKIP; }
    return a.result;
}

static u32 close_nocancel(u32 tid, const u8 fid[16])
{
    volatile LONG *c = g_conn.cancel;
    u32 st;
    g_conn.cancel = 0;
    st = smb_close(&g_conn, tid, fid);
    g_conn.cancel = c;
    return st;
}

/* ---------- pobieranie ---------- */
static u32 dl_file(prog *pg, u32 tid, const WCHAR *inner, const char *lpath)
{
    u8 fid[16], *buf;
    smb_fileinfo fi;
    HANDLE h;
    u64 off = 0;
    u32 st, chunk = smb_chunk(&g_conn), got;
    DWORD wr;
    WIN32_FIND_DATAA fd;
    HANDLE fh;
    int resume = 0;
    const char *bn = str_rchr(lpath, '\\');
    str_ncpy(pg->file, bn ? bn + 1 : lpath, MAX_PATH);
    st = smb_create(&g_conn, tid, inner, FA_GENERIC_READ, SHARE_ALL & ~4u, DISP_OPEN, OPT_NON_DIRECTORY, 0, fid, &fi);
    if (st != ST_OK) return st;
    fh = FindFirstFileA(lpath, &fd);
    if (fh != INVALID_HANDLE_VALUE) {
        u64 ls = ((u64)fd.nFileSizeHigh << 32) | fd.nFileSizeLow;
        u64 lm = ((u64)fd.ftLastWriteTime.dwHighDateTime << 32) | fd.ftLastWriteTime.dwLowDateTime;
        int r;
        FindClose(fh);
        r = ask_exists(pg, AU(lpath), fi.size, fi.mtime, ls, lm, ls < fi.size);
        if (r == IDC_SKIP) { close_nocancel(tid, fid); pg->done += fi.size; pg->skipped++; return ST_OK; }
        if (r == IDCANCEL || r == 0) { close_nocancel(tid, fid); return SMBE_CANCEL; }
        if (r == IDC_RESUME && ls < fi.size) { resume = 1; off = ls; }
    }
    if (resume) {
        LONG hi;
        h = CreateFileA(lpath, GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h != INVALID_HANDLE_VALUE) { hi = (LONG)(off >> 32); SetFilePointer(h, (LONG)off, &hi, FILE_BEGIN); }
    } else {
        SetFileAttributesA(lpath, FILE_ATTRIBUTE_NORMAL);
        h = CreateFileA(lpath, GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    }
    if (h == INVALID_HANDLE_VALUE) {
        char b[MSGBUF];
        wsprintfA(b, U("Nie można utworzyć pliku lokalnego %s"), AU(lpath));
        PostMessageA(g_main, WM_W_LOG, 1, (LPARAM)str_dup(b));
        close_nocancel(tid, fid);
        return ST_ACCESS_DENIED;
    }
    pg->done += off;
    buf = (u8 *)mem_alloc(chunk);
    while (off < fi.size) {
        u32 want = (fi.size - off) > chunk ? chunk : (u32)(fi.size - off);
        if (g_cancel) { st = SMBE_CANCEL; break; }
        st = smb_read(&g_conn, tid, fid, off, want, buf, &got);
        if (st == ST_END_OF_FILE) { st = ST_OK; break; }
        if (st != ST_OK) break;
        if (!got) break;
        if (!WriteFile(h, buf, got, &wr, NULL) || wr != got) { st = 0xC000007F; break; }
        off += got; pg->done += got;
        prog_post(pg, 0);
    }
    mem_free(buf);
    if (st == ST_OK && fi.mtime) {
        FILETIME ft;
        ft.dwLowDateTime = (DWORD)fi.mtime; ft.dwHighDateTime = (DWORD)(fi.mtime >> 32);
        SetFileTime(h, NULL, NULL, &ft);
    }
    CloseHandle(h);
    close_nocancel(tid, fid);
    if (st == SMBE_CANCEL && !resume) DeleteFileA(lpath);
    if (st == ST_OK) pg->files++;
    return st;
}

typedef struct dent { WCHAR *name; smb_fileinfo fi; } dent;
typedef struct dlist { dent *a; int n, cap; } dlist;
static int dlist_cb(void *ud, const WCHAR *name, u32 nlen, const smb_fileinfo *fi)
{
    dlist *d = (dlist *)ud;
    if (d->n == d->cap) { d->cap = d->cap ? d->cap * 2 : 32; d->a = (dent *)mem_realloc(d->a, d->cap * sizeof(dent)); }
    d->a[d->n].name = w_dupn(name, nlen);
    d->a[d->n].fi = *fi;
    d->n++;
    return 0;
}
static void dlist_free(dlist *d) { int i; for (i = 0; i < d->n; i++) mem_free(d->a[i].name); mem_free(d->a); d->a = 0; d->n = d->cap = 0; }

static WCHAR *inner_join(const WCHAR *inner, const WCHAR *name)
{
    u32 n = w_len(inner) + w_len(name) + 2;
    WCHAR *r = (WCHAR *)mem_alloc(n * 2);
    w_ncpy(r, inner, n);
    if (r[0]) w_ncat(r, L"\\", n);
    w_ncat(r, name, n);
    return r;
}

static u32 dl_dir(prog *pg, u32 tid, const WCHAR *inner, const char *lpath, int depth)
{
    dlist d;
    u32 st;
    int i;
    if (depth > 64) return SMBE_PROTO;
    memset(&d, 0, sizeof(d));
    if (!CreateDirectoryA(lpath, NULL) && GetLastError() != ERROR_ALREADY_EXISTS) {
        DWORD a = GetFileAttributesA(lpath);
        if (a == 0xFFFFFFFF || !(a & FILE_ATTRIBUTE_DIRECTORY)) return ST_ACCESS_DENIED;
    }
    st = smb_query_dir(&g_conn, tid, inner, dlist_cb, &d);
    if (st != ST_OK) { dlist_free(&d); return st; }
    for (i = 0; i < d.n && st == ST_OK; i++) if (!(d.a[i].fi.attr & ATTR_DIRECTORY)) pg->total += d.a[i].fi.size;
    for (i = 0; i < d.n; i++) {
        WCHAR *ci = inner_join(inner, d.a[i].name);
        char lp[MAX_PATH], *nm = w2a(d.a[i].name, -1);
        u32 s;
        safe_local_name(nm);
        lp_join(lp, lpath, nm);
        mem_free(nm);
        if (d.a[i].fi.attr & ATTR_DIRECTORY) s = dl_dir(pg, tid, ci, lp, depth + 1);
        else s = dl_file(pg, tid, ci, lp);
        if (s != ST_OK) {
            wlogf_st("Błąd pobierania", ci, s);
            if (s == SMBE_CANCEL || s == SMBE_NET) { mem_free(ci); st = s; break; }
            st = s;                           /* kontynuuj z pozostalymi */
        }
        mem_free(ci);
    }
    dlist_free(&d);
    return st;
}

/* ---------- wysylanie ---------- */
static u32 ul_file(prog *pg, u32 tid, const WCHAR *inner, const char *lpath)
{
    HANDLE h;
    u8 fid[16], *buf;
    smb_fileinfo fi, rfi;
    u64 off = 0, size;
    DWORD hi = 0, rd;
    u32 st, chunk = smb_chunk(&g_conn), wr;
    FILETIME ft;
    int resume = 0;
    const char *bn = str_rchr(lpath, '\\');
    str_ncpy(pg->file, bn ? bn + 1 : lpath, MAX_PATH);
    h = CreateFileA(lpath, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        char b[MSGBUF];
        wsprintfA(b, U("Nie można otworzyć pliku lokalnego %s"), AU(lpath));
        PostMessageA(g_main, WM_W_LOG, 1, (LPARAM)str_dup(b));
        return ST_ACCESS_DENIED;
    }
    size = GetFileSize(h, &hi); size |= (u64)hi << 32;
    GetFileTime(h, NULL, NULL, &ft);
    if (smb_stat(&g_conn, tid, inner, &rfi) == ST_OK) {
        u64 lm = ((u64)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
        char *rn = w2u(inner);
        int r = ask_exists(pg, rn, size, lm, rfi.size, rfi.mtime, rfi.size < size && !(rfi.attr & ATTR_DIRECTORY));
        mem_free(rn);
        if (r == IDC_SKIP) { CloseHandle(h); pg->done += size; pg->skipped++; return ST_OK; }
        if (r == IDCANCEL || r == 0) { CloseHandle(h); return SMBE_CANCEL; }
        if (r == IDC_RESUME && rfi.size < size) { resume = 1; off = rfi.size; }
    }
    st = smb_create(&g_conn, tid, inner, FA_GENERIC_WRITE, SHARE_ALL & ~4u, resume ? DISP_OPEN_IF : DISP_OVERWRITE_IF,
                    OPT_NON_DIRECTORY, ATTR_ARCHIVE, fid, &fi);
    if (st != ST_OK) { CloseHandle(h); return st; }
    if (off) { LONG h2 = (LONG)(off >> 32); SetFilePointer(h, (LONG)off, &h2, FILE_BEGIN); pg->done += off; }
    buf = (u8 *)mem_alloc(chunk);
    while (off < size) {
        if (g_cancel) { st = SMBE_CANCEL; break; }
        if (!ReadFile(h, buf, chunk, &rd, NULL)) { st = ST_ACCESS_DENIED; break; }
        if (!rd) break;
        {
            u32 p = 0;
            while (p < rd) {
                st = smb_write(&g_conn, tid, fid, off + p, buf + p, rd - p, &wr);
                if (st != ST_OK) break;
                if (!wr) { st = SMBE_PROTO; break; }
                p += wr;
            }
            if (st != ST_OK) break;
        }
        off += rd; pg->done += rd;
        prog_post(pg, 0);
    }
    mem_free(buf);
    CloseHandle(h);
    if (st == ST_OK) smb_set_times(&g_conn, tid, fid, ((u64)ft.dwHighDateTime << 32) | ft.dwLowDateTime);
    close_nocancel(tid, fid);
    if (st == ST_OK) pg->files++;
    return st;
}

static u32 ul_dir(prog *pg, u32 tid, const WCHAR *inner, const char *lpath, int depth)
{
    char pat[MAX_PATH];
    WIN32_FIND_DATAA fd;
    HANDLE h;
    u32 st;
    if (depth > 64) return SMBE_PROTO;
    st = smb_mkdir(&g_conn, tid, inner);
    if (st != ST_OK && st != ST_OBJECT_NAME_COLLISION) return st;
    st = ST_OK;
    lp_join(pat, lpath, "*.*");
    h = FindFirstFileA(pat, &fd);
    if (h == INVALID_HANDLE_VALUE) return ST_OK;
    do {
        if (!lstrcmpA(fd.cFileName, ".") || !lstrcmpA(fd.cFileName, "..")) continue;
        if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) pg->total += ((u64)fd.nFileSizeHigh << 32) | fd.nFileSizeLow;
    } while (FindNextFileA(h, &fd));
    FindClose(h);
    h = FindFirstFileA(pat, &fd);
    if (h == INVALID_HANDLE_VALUE) return ST_OK;
    do {
        char lp[MAX_PATH];
        WCHAR *wn, *ci;
        u32 s;
        if (!lstrcmpA(fd.cFileName, ".") || !lstrcmpA(fd.cFileName, "..")) continue;
        lp_join(lp, lpath, fd.cFileName);
        wn = a2w(fd.cFileName);
        ci = inner_join(inner, wn);
        mem_free(wn);
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) s = ul_dir(pg, tid, ci, lp, depth + 1);
        else s = ul_file(pg, tid, ci, lp);
        if (s != ST_OK) {
            wlogf_st("Błąd wysyłania", ci, s);
            st = s;
            if (s == SMBE_CANCEL || s == SMBE_NET) { mem_free(ci); break; }
        }
        mem_free(ci);
    } while (FindNextFileA(h, &fd));
    FindClose(h);
    return st;
}

/* ---------- usuwanie rekurencyjne ---------- */
static u32 rm_tree(u32 tid, const WCHAR *inner, int depth)
{
    dlist d;
    u32 st;
    int i;
    if (depth > 64) return SMBE_PROTO;
    memset(&d, 0, sizeof(d));
    st = smb_query_dir(&g_conn, tid, inner, dlist_cb, &d);
    for (i = 0; i < d.n && st == ST_OK; i++) {
        WCHAR *ci = inner_join(inner, d.a[i].name);
        if (g_cancel) st = SMBE_CANCEL;
        else if (d.a[i].fi.attr & ATTR_DIRECTORY) st = rm_tree(tid, ci, depth + 1);
        else st = smb_delete(&g_conn, tid, ci, 0);
        if (st != ST_OK) wlogf_st("Nie można usunąć", ci, st);
        mem_free(ci);
    }
    dlist_free(&d);
    if (st == ST_OK) st = smb_delete(&g_conn, tid, inner, 1);
    return st;
}

static void post_rchanged(const WCHAR *path)
{
    WCHAR *p = w_dup(path);
    rp_parent(p);
    PostMessageA(g_main, WM_W_RCHANGED, 0, (LPARAM)p);
}
static void post_lchanged(const char *lpath)
{
    char *p = str_dup(lpath), *s = str_rchr(p, '\\');
    if (s) s[1] = 0;
    PostMessageA(g_main, WM_W_LCHANGED, 0, (LPARAM)p);
}

static void w_transfer(job *j)
{
    prog pg;
    u32 st, tid;
    WCHAR inner[1024];
    char *err = 0;
    memset(&pg, 0, sizeof(pg));
    pg.qid = j->qid; pg.t0 = GetTickCount();
    if (!g_conn.connected) st = SMBE_NET;
    else {
        st = w_tree(j->rpath, &tid, inner);
        if (st == ST_OK) {
            if (j->type == J_DOWNLOAD) {
                if (j->isdir) st = dl_dir(&pg, tid, inner, j->lpath, 0);
                else { smb_fileinfo fi; if (smb_stat(&g_conn, tid, inner, &fi) == ST_OK) pg.total = fi.size; st = dl_file(&pg, tid, inner, j->lpath); }
            } else {
                if (j->isdir) st = ul_dir(&pg, tid, inner, j->lpath, 0);
                else {
                    WIN32_FIND_DATAA fd; HANDLE fh = FindFirstFileA(j->lpath, &fd);
                    if (fh != INVALID_HANDLE_VALUE) { pg.total = ((u64)fd.nFileSizeHigh << 32) | fd.nFileSizeLow; FindClose(fh); }
                    st = ul_file(&pg, tid, inner, j->lpath);
                }
            }
        }
    }
    prog_post(&pg, 1);
    if (st != ST_OK) {
        char e[256];
        utf8_to_ui(smb_strerror(st), e, sizeof(e));
        err = str_dup(e);
        wlogf_st(j->type == J_DOWNLOAD ? "Pobieranie nie powiodło się" : "Wysyłanie nie powiodło się", j->rpath, st);
    } else {
        char b[1200], sz[32], *a = w2u(j->rpath);
        DWORD ms = GetTickCount() - pg.t0;
        fmt_size_short(pg.done, sz);
        if (!pg.files && pg.skipped) wsprintfA(b, U("Pominięto %s (plik docelowy istnieje)"), a);
        else if (j->isdir)
            wsprintfA(b, j->type == J_DOWNLOAD ? U("Pobrano katalog %s: plików %d, pominiętych %d (%s w %lu,%lu s)")
                                               : U("Wysłano katalog %s: plików %d, pominiętych %d (%s w %lu,%lu s)"),
                      a, pg.files, pg.skipped, sz, ms / 1000, (ms % 1000) / 100);
        else
            wsprintfA(b, j->type == J_DOWNLOAD ? U("Pobrano %s (%s w %lu,%lu s)") : U("Wysłano %s (%s w %lu,%lu s)"),
                      a, sz, ms / 1000, (ms % 1000) / 100);
        mem_free(a);
        PostMessageA(g_main, WM_W_LOG, 0, (LPARAM)str_dup(b));
    }
    PostMessageA(g_main, WM_W_XDONE, j->qid, (LPARAM)err);
    if (j->type == J_DOWNLOAD) post_lchanged(j->lpath); else post_rchanged(j->rpath);
    if (st == SMBE_NET) w_state();
}

static DWORD WINAPI worker(LPVOID arg)
{
    (void)arg;
    for (;;) {
        job *j;
        WaitForSingleObject(g_wevent, INFINITE);
        for (;;) {
            u32 st, tid;
            WCHAR inner[1024];
            EnterCriticalSection(&g_jcs);
            j = g_jhead;
            if (j) { g_jhead = j->next; if (!g_jhead) g_jtail = 0; }
            LeaveCriticalSection(&g_jcs);
            if (!j) break;
            g_cancel = 0;
            PostMessageA(g_main, WM_W_BUSY, 1, 0);
            switch (j->type) {
            case J_QUIT:
                smb_disconnect(&g_conn);
                job_free(j);
                return 0;
            case J_CONNECT: {
                smb_opts o;
                memset(&o, 0, sizeof(o));
                o.host = j->host; o.port = j->port; o.user = j->user; o.domain = j->domain; o.pass = j->pass;
                o.require_encryption = j->enc; o.min_dialect = j->smb3only ? 0x0300 : 0;
                g_conn.cancel = &g_cancel;
                st = smb_connect(&g_conn, &o);
                if (st != ST_OK) wlogf_st("Nie udało się połączyć", 0, st);
                w_state();
                if (st == ST_OK) w_list(j->rpath);
                break; }
            case J_DISCONNECT:
                if (g_conn.connected) { smb_disconnect(&g_conn); wlog(0, "Rozłączono z serwerem"); }
                w_state();
                break;
            case J_LIST:
                w_list(j->rpath);
                if (!g_conn.connected) w_state();
                break;
            case J_DOWNLOAD: case J_UPLOAD:
                w_transfer(j);
                break;
            case J_MKDIR:
                st = w_tree(j->rpath, &tid, inner);
                if (st == ST_OK) st = smb_mkdir(&g_conn, tid, inner);
                if (st != ST_OK) wlogf_st("Nie można utworzyć katalogu", j->rpath, st);
                else { char b[1100], *a = w2u(j->rpath); wsprintfA(b, U("Utworzono katalog %s"), a); mem_free(a); PostMessageA(g_main, WM_W_LOG, 0, (LPARAM)str_dup(b)); }
                post_rchanged(j->rpath);
                break;
            case J_DELETE:
                st = w_tree(j->rpath, &tid, inner);
                if (st == ST_OK) st = j->isdir ? rm_tree(tid, inner, 0) : smb_delete(&g_conn, tid, inner, 0);
                if (st != ST_OK) wlogf_st("Nie można usunąć", j->rpath, st);
                else { char b[1100], *a = w2u(j->rpath); wsprintfA(b, U("Usunięto %s"), a); mem_free(a); PostMessageA(g_main, WM_W_LOG, 0, (LPARAM)str_dup(b)); }
                post_rchanged(j->rpath);
                break;
            case J_RENAME: {
                WCHAR inner2[1024], sh2[96];
                st = w_tree(j->rpath, &tid, inner);
                rp_split(j->rpath2, sh2, inner2);
                if (st == ST_OK) st = smb_rename(&g_conn, tid, inner, inner2, 0);
                if (st != ST_OK) wlogf_st("Nie można zmienić nazwy", j->rpath, st);
                post_rchanged(j->rpath);
                break; }
            }
            job_free(j);
            EnterCriticalSection(&g_jcs);
            if (!g_jhead) g_ow_all = 0;
            LeaveCriticalSection(&g_jcs);
            PostMessageA(g_main, WM_W_BUSY, 0, 0);
        }
    }
}

/* ================================================================== dialogi */
typedef struct inputdlg { const char *title, *prompt; char text[MAX_PATH]; int password; } inputdlg;
static INT_PTR CALLBACK input_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    inputdlg *d = (inputdlg *)GetWindowLongA(h, DWL_USER);
    switch (m) {
    case WM_INITDIALOG:
        d = (inputdlg *)l;
        SetWindowLongA(h, DWL_USER, (LONG)l);
        ui_caption(h, d->title);
        ui_item(h, IDC_PROMPT, d->prompt);
        if (d->password) SendDlgItemMessageA(h, IDC_TEXT, EM_SETPASSWORDCHAR, '*', 0);
        SetDlgItemTextA(h, IDC_TEXT, d->text);
        ui_item(h, IDCANCEL, U("Anuluj"));
        SendDlgItemMessageA(h, IDC_TEXT, EM_SETSEL, 0, -1);
        SetFocus(GetDlgItem(h, IDC_TEXT));
        return FALSE;
    case WM_COMMAND:
        if (LOWORD(w) == IDOK) { GetDlgItemTextA(h, IDC_TEXT, d->text, MAX_PATH); EndDialog(h, IDOK); return TRUE; }
        if (LOWORD(w) == IDCANCEL) { EndDialog(h, IDCANCEL); return TRUE; }
    }
    return FALSE;
}
static int input_box(const char *title, const char *prompt, char *text)
{
    inputdlg d;
    d.title = title; d.prompt = prompt; d.password = 0;
    str_ncpy(d.text, text, MAX_PATH);
    if (DialogBoxParamA(g_inst, MAKEINTRESOURCEA(IDD_INPUT), g_main, input_proc, (LPARAM)&d) != IDOK) return 0;
    str_ncpy(text, d.text, MAX_PATH);
    return text[0] != 0;
}
/* pytanie o haslo; 1 = OK (haslo moze byc puste), 0 = anulowano */
static int ask_password(const char *what, char *pass, u32 passsz)
{
    inputdlg d;
    char pr[400];
    int r;
    str_ncpy(pr, AU(what), 300);
    str_ncat(pr, U(" - hasło:"), sizeof(pr));
    d.title = U("Logowanie"); d.prompt = pr; d.password = 1; d.text[0] = 0;
    r = (int)DialogBoxParamA(g_inst, MAKEINTRESOURCEA(IDD_INPUT), g_main, input_proc, (LPARAM)&d) == IDOK;
    if (r) str_ncpy(pass, d.text, passsz);
    mem_wipe(d.text, sizeof(d.text));
    return r;
}

static INT_PTR CALLBACK exists_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    switch (m) {
    case WM_INITDIALOG: {
        askinfo *a = (askinfo *)l;
        char b[1400], s1[32], s2[32], t1[32], t2[32];
        SetWindowLongA(h, DWL_USER, (LONG)l);
        fmt_size(a->ssize, s1); fmt_size(a->dsize, s2); fmt_filetime(a->smtime, t1); fmt_filetime(a->dmtime, t2);
        wsprintfA(b, U("Plik docelowy już istnieje:\r\n%s\r\n\r\nŹródło:  %s B   %s\r\nCel:        %s B   %s"),
                  a->name, s1, t1, s2, t2);
        ui_item(h, IDC_PROMPT, b);
        ui_caption(h, U("Plik istnieje"));
        ui_item(h, IDC_OVER, U("&Nadpisz"));
        ui_item(h, IDC_OVERALL, U("Nadpisz &wszystkie"));
        ui_item(h, IDC_RESUME, U("W&znów"));
        ui_item(h, IDC_SKIP, U("&Pomiń"));
        ui_item(h, IDC_SKIPALL, U("Pomiń ws&zystkie"));
        ui_item(h, IDCANCEL, U("P&rzerwij"));
        EnableWindow(GetDlgItem(h, IDC_RESUME), a->can_resume);
        MessageBeep(MB_ICONQUESTION);
        return TRUE; }
    case WM_COMMAND: {
        int id = LOWORD(w);
        if (id == IDC_OVER || id == IDC_OVERALL || id == IDC_RESUME || id == IDC_SKIP || id == IDC_SKIPALL || id == IDCANCEL) {
            askinfo *a = (askinfo *)GetWindowLongA(h, DWL_USER);
            a->result = id;
            EndDialog(h, id);
            return TRUE;
        }
        break; }
    }
    return FALSE;
}

/* ================================================================== ustawienia (INI) */
static void ini_host_key(int i, char *sec) { wsprintfA(sec, "Host%d", i); }
static void load_history(void)
{
    int i, n = GetPrivateProfileIntA("Hosts", "Count", 0, g_ini);
    char sec[16], host[256];
    SendMessageA(g_host, CB_RESETCONTENT, 0, 0);
    for (i = 0; i < n && i < 15; i++) {
        ini_host_key(i, sec);
        GetPrivateProfileStringA(sec, "Host", "", host, sizeof(host), g_ini);
        if (host[0]) SendMessageA(g_host, CB_ADDSTRING, 0, (LPARAM)host);
    }
}
static void fill_from_history(const char *host)
{
    int i, n = GetPrivateProfileIntA("Hosts", "Count", 0, g_ini);
    char sec[16], h[256], v[256];
    for (i = 0; i < n; i++) {
        ini_host_key(i, sec);
        GetPrivateProfileStringA(sec, "Host", "", h, sizeof(h), g_ini);
        if (!lstrcmpiA(h, host)) {
            GetPrivateProfileStringA(sec, "Port", "445", v, sizeof(v), g_ini); SetWindowTextA(g_port, v);
            GetPrivateProfileStringA(sec, "User", "", v, sizeof(v), g_ini); SetWindowTextA(g_user, v);
            SendMessageA(g_enc, BM_SETCHECK, GetPrivateProfileIntA(sec, "Encrypt", 0, g_ini) ? BST_CHECKED : BST_UNCHECKED, 0);
            SetWindowTextA(g_pass, "");
            return;
        }
    }
}
static void save_history(const char *host, const char *port, const char *user, int enc)
{
    int i, n = GetPrivateProfileIntA("Hosts", "Count", 0, g_ini), j = 1;
    char sec[16], sec2[16], h[256], v[256];
    /* przesun wpisy, nowy na poczatek (bez duplikatow) */
    struct { char h[256], p[16], u[128]; int e; } list[16];
    int m = 0;
    for (i = 0; i < n && i < 15; i++) {
        ini_host_key(i, sec);
        GetPrivateProfileStringA(sec, "Host", "", h, sizeof(h), g_ini);
        if (!h[0] || !lstrcmpiA(h, host)) continue;
        str_ncpy(list[m].h, h, 256);
        GetPrivateProfileStringA(sec, "Port", "445", list[m].p, 16, g_ini);
        GetPrivateProfileStringA(sec, "User", "", list[m].u, 128, g_ini);
        list[m].e = GetPrivateProfileIntA(sec, "Encrypt", 0, g_ini);
        m++;
    }
    ini_host_key(0, sec);
    WritePrivateProfileStringA(sec, "Host", host, g_ini);
    WritePrivateProfileStringA(sec, "Port", port, g_ini);
    WritePrivateProfileStringA(sec, "User", user, g_ini);
    WritePrivateProfileStringA(sec, "Encrypt", enc ? "1" : "0", g_ini);
    for (i = 0; i < m && j < 15; i++, j++) {
        ini_host_key(j, sec2);
        WritePrivateProfileStringA(sec2, "Host", list[i].h, g_ini);
        WritePrivateProfileStringA(sec2, "Port", list[i].p, g_ini);
        WritePrivateProfileStringA(sec2, "User", list[i].u, g_ini);
        WritePrivateProfileStringA(sec2, "Encrypt", list[i].e ? "1" : "0", g_ini);
    }
    wsprintfA(v, "%d", j);
    WritePrivateProfileStringA("Hosts", "Count", v, g_ini);
    load_history();
    SetWindowTextA(g_host, host);
}
static void save_settings(void)
{
    char v[32];
    RECT rc;
    wsprintfA(v, "%d", g_logH); WritePrivateProfileStringA("Window", "LogHeight", v, g_ini);
    wsprintfA(v, "%d", g_queueH); WritePrivateProfileStringA("Window", "QueueHeight", v, g_ini);
    wsprintfA(v, "%d", g_split); WritePrivateProfileStringA("Window", "Split", v, g_ini);
    wsprintfA(v, "%d", g_ow_mode); WritePrivateProfileStringA("Options", "Overwrite", v, g_ini);
    wsprintfA(v, "%d", g_smb3only); WritePrivateProfileStringA("Options", "Smb3Only", v, g_ini);
    wsprintfA(v, "%d", g_showhidden); WritePrivateProfileStringA("Options", "ShowHidden", v, g_ini);
    WritePrivateProfileStringA("Window", "LocalDir", g_lp.lpath, g_ini);
    if (!IsIconic(g_main) && !IsZoomed(g_main) && GetWindowRect(g_main, &rc)) {
        wsprintfA(v, "%d", rc.right - rc.left); WritePrivateProfileStringA("Window", "Width", v, g_ini);
        wsprintfA(v, "%d", rc.bottom - rc.top); WritePrivateProfileStringA("Window", "Height", v, g_ini);
    }
}

/* ================================================================== akcje GUI */
static void update_menu(void)
{
    int i;
    for (i = IDM_OW_ASK; i <= IDM_OW_RESUME; i++) CheckMenuItem(g_menu, i, MF_BYCOMMAND | (i == g_ow_mode ? MF_CHECKED : MF_UNCHECKED));
    CheckMenuItem(g_menu, IDM_SMB3ONLY, MF_BYCOMMAND | (g_smb3only ? MF_CHECKED : MF_UNCHECKED));
    CheckMenuItem(g_menu, IDM_SHOWHIDDEN, MF_BYCOMMAND | (g_showhidden ? MF_CHECKED : MF_UNCHECKED));
    CheckMenuItem(g_menu, IDM_LANG_EN, MF_BYCOMMAND | (g_lang == LANG_EN ? MF_CHECKED : MF_UNCHECKED));
    CheckMenuItem(g_menu, IDM_LANG_PL, MF_BYCOMMAND | (g_lang == LANG_PL ? MF_CHECKED : MF_UNCHECKED));
    EnableMenuItem(g_menu, IDM_DISCONNECT, MF_BYCOMMAND | (g_connected ? MF_ENABLED : MF_GRAYED));
    EnableMenuItem(g_menu, IDM_OPENSHARE, MF_BYCOMMAND | (g_connected ? MF_ENABLED : MF_GRAYED));
    CheckMenuItem(g_menu, IDM_GATEWAY, MF_BYCOMMAND | (gw_running() ? MF_CHECKED : MF_UNCHECKED));
    EnableMenuItem(g_menu, IDM_GATEWAY, MF_BYCOMMAND | ((g_connected || gw_running()) ? MF_ENABLED : MF_GRAYED));
    EnableWindow(g_btn_disc, g_connected);
}

static void remote_list(const WCHAR *path)
{
    job *j, *k;
    int dup = 0;
    EnterCriticalSection(&g_jcs);
    for (k = g_jhead; k; k = k->next) if (k->type == J_LIST && w_eq(k->rpath, path)) dup = 1;
    LeaveCriticalSection(&g_jcs);
    if (dup) return;
    j = (job *)mem_alloc(sizeof(job));
    j->type = J_LIST;
    j->rpath = w_dup(path);
    enqueue(j);
}

static void remote_go(const WCHAR *path)
{
    WCHAR p[1024];
    if (!g_connected) { addlog(1, U("Brak połączenia z serwerem")); return; }
    w_ncpy(p, path, 1024);
    rp_normalize(p);
    remote_list(p);
}

static void cancel_pending(void)
{
    job *j, *keep = 0, *kt = 0, *nx;
    EnterCriticalSection(&g_jcs);
    for (j = g_jhead; j; j = nx) {
        nx = j->next; j->next = 0;
        if (j->type == J_DOWNLOAD || j->type == J_UPLOAD) {
            int row = queue_find(j->qid);
            if (row >= 0) queue_text(row, 4, U("Anulowano"));
            {
                LVITEMA lv; memset(&lv, 0, sizeof(lv)); lv.mask = LVIF_PARAM; lv.iItem = row;
                if (row >= 0 && SendMessageA(g_queue, LVM_GETITEMA, 0, (LPARAM)&lv) && lv.lParam) ((qitem *)lv.lParam)->failed = 1;
            }
            job_free(j);
        } else {
            if (kt) kt->next = j; else keep = j;
            kt = j;
        }
    }
    g_jhead = keep; g_jtail = kt;
    g_cancel = 1;
    LeaveCriticalSection(&g_jcs);
}

static void do_connect(const char *startpath, int smb3, const char *desc)
{
    char host[256], port[16], user[256], pass[128], *p, *sh = 0;
    job *j;
    WCHAR *wsh;
    GetWindowTextA(g_host, host, sizeof(host));
    GetWindowTextA(g_port, port, sizeof(port));
    GetWindowTextA(g_user, user, sizeof(user));
    GetWindowTextA(g_pass, pass, sizeof(pass));
    {   /* akceptuj \\host\udzial, smb://host/udzial, host/udzial */
        char *h = host;
        while (*h == ' ') h++;
        if ((h[0] | 32) == 's' && (h[1] | 32) == 'm' && (h[2] | 32) == 'b' && h[3] == ':') h += 4;
        while (*h == '\\' || *h == '/') h++;
        if (h != host) memmove(host, h, str_len(h) + 1);
        for (p = host; *p; p++) if (*p == '/' || *p == '\\') { *p = 0; sh = p + 1; break; }
        p = str_chr(host, ':');
        if (p) { *p = 0; str_ncpy(port, p + 1, sizeof(port)); }
    }
    if (!host[0]) { addlog(1, U("Podaj adres serwera")); SetFocus(g_host); return; }
    j = (job *)mem_alloc(sizeof(job));
    j->type = J_CONNECT;
    str_ncpy(j->host, host, sizeof(j->host));
    {
        int pn = 0; char *q;
        for (q = port; *q >= '0' && *q <= '9'; q++) pn = pn * 10 + (*q - '0');
        j->port = (u16)(pn > 0 && pn < 65536 ? pn : 445);
    }
    p = str_chr(user, '\\');
    if (p) { *p = 0; str_ncpy(j->domain, user, sizeof(j->domain)); str_ncpy(j->user, p + 1, sizeof(j->user)); *p = '\\'; }
    else if ((p = str_chr(user, '@')) != 0) { str_ncpy(j->user, user, sizeof(j->user)); }
    else str_ncpy(j->user, user, sizeof(j->user));
    str_ncpy(j->pass, pass, sizeof(j->pass));
    j->enc = SendMessageA(g_enc, BM_GETCHECK, 0, 0) == BST_CHECKED;
    j->smb3only = g_smb3only || smb3;
    str_ncpy(g_lc.host, j->host, sizeof(g_lc.host)); str_ncpy(g_lc.user, j->user, sizeof(g_lc.user));
    str_ncpy(g_lc.dom, j->domain, sizeof(g_lc.dom)); str_ncpy(g_lc.pass, j->pass, sizeof(g_lc.pass));
    g_lc.port = j->port; g_lc.enc = j->enc; g_lc.smb3 = j->smb3only;
    {
        WCHAR root[1024];
        root[0] = '/'; root[1] = 0;
        if (startpath && *startpath) sh = (char *)startpath;   /* sciezka z zapisanego polaczenia */
        if (sh && *sh) { wsh = a2w(sh); w_ncat(root, wsh, 1024); mem_free(wsh); rp_normalize(root); }
        j->rpath = w_dup(root);
        if (startpath && *startpath) sh = 0;
    }
    extra_clear();
    {
        char hp[300];
        str_ncpy(hp, host, sizeof(hp));
        if (sh && *sh) { str_ncat(hp, "/", sizeof(hp)); str_ncat(hp, sh, sizeof(hp)); }
        save_history(hp, port[0] ? port : "445", user, j->enc);
    }
    mem_wipe(pass, sizeof(pass));
    if (g_connected || g_busy) {
        cancel_pending();
        {
            job *d = (job *)mem_alloc(sizeof(job));
            d->type = J_DISCONNECT;
            enqueue(d);
        }
    }
    {
        char b[MSGBUF];
        if (desc && *desc) {
            char d[300];
            str_ncpy(d, desc, sizeof(d));
            wsprintfA(b, U("Łączenie z %s (%s)..."), AU(d), AU(host));
            str_ncpy(g_conn_desc, d, sizeof(g_conn_desc));
        } else {
            wsprintfA(b, U("Łączenie z %s..."), AU(host));
            str_ncpy(g_conn_desc, host, sizeof(g_conn_desc));
        }
        addlog(2, b);
    }
    enqueue(j);
}

static void do_disconnect(void)
{
    job *d;
    cancel_pending();
    d = (job *)mem_alloc(sizeof(job));
    d->type = J_DISCONNECT;
    enqueue(d);
}

/* ================================================================== zapisane polaczenia */
#define MAX_SITES 64
typedef struct site {
    char name[64], host[256], port[8], user[200], pass[128], path[512], ldir[MAX_PATH];
    int savepass, enc, smb3;
} site;
static site *g_sites;
static int g_nsites;
static HMENU g_sitemenu;
static int g_sd_cur = -1;

/* Win9x nie ma DPAPI ani innego magazynu hasel - haslo w INI jest tylko zaciemnione (XOR + hex). */
static const char g_pwkey[] = "Retro" "SMB/ini/pw";      /* nie zmieniac: odczyt zapisanych juz hasel */
static void pw_encode(const char *in, char *out, u32 outsz)
{
    static const char hx[] = "0123456789abcdef";
    u32 i, k = 3, kl = sizeof(g_pwkey) - 1;
    str_ncpy(out, "x1:", outsz);
    for (i = 0; in[i] && k + 2 < outsz; i++) {
        u8 c = (u8)((u8)in[i] ^ (u8)g_pwkey[i % kl] ^ (u8)(i * 7));
        out[k++] = hx[c >> 4]; out[k++] = hx[c & 15];
    }
    out[k] = 0;
}
static int hexv(char c) { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1; }
static void pw_decode(const char *in, char *out, u32 outsz)
{
    u32 i = 0, kl = sizeof(g_pwkey) - 1;
    out[0] = 0;
    if (in[0] != 'x' || in[1] != '1' || in[2] != ':') return;
    in += 3;
    while (in[0] && in[1] && i + 1 < outsz) {
        int a = hexv(in[0]), b = hexv(in[1]);
        if (a < 0 || b < 0) break;
        out[i] = (char)((u8)((a << 4) | b) ^ (u8)g_pwkey[i % kl] ^ (u8)(i * 7));
        i++; in += 2;
    }
    out[i] = 0;
}

static void sites_menu(void)
{
    int i;
    if (!g_sitemenu) return;
    while (GetMenuItemCount(g_sitemenu) > 0) DeleteMenu(g_sitemenu, 0, MF_BYPOSITION);
    if (!g_nsites) ui_menu(g_sitemenu, MF_STRING | MF_GRAYED, IDM_SITE0 + MAX_SITES, U("(brak zapisanych połączeń)"));
    for (i = 0; i < g_nsites; i++) {
        char b[300];
        if (i < 9) wsprintfA(b, "&%d  %s", i + 1, AU(g_sites[i].name));
        else a2ub(g_sites[i].name, b, sizeof(b));
        ui_menu(g_sitemenu, MF_STRING, IDM_SITE0 + i, b);
    }
}

static void sites_load(void)
{
    int i, n = GetPrivateProfileIntA("Sites", "Count", 0, g_ini);
    char sec[16], v[300];
    if (!g_sites) g_sites = (site *)mem_alloc(MAX_SITES * sizeof(site));
    for (i = 0; i < g_nsites; i++) mem_wipe(g_sites[i].pass, sizeof(g_sites[i].pass));
    if (n > MAX_SITES) n = MAX_SITES;
    g_nsites = 0;
    for (i = 0; i < n; i++) {
        site *s = &g_sites[g_nsites];
        memset(s, 0, sizeof(*s));
        wsprintfA(sec, "Site%d", i);
        GetPrivateProfileStringA(sec, "Host", "", s->host, sizeof(s->host), g_ini);
        if (!s->host[0]) continue;
        GetPrivateProfileStringA(sec, "Name", "", s->name, sizeof(s->name), g_ini);
        GetPrivateProfileStringA(sec, "Port", "445", s->port, sizeof(s->port), g_ini);
        GetPrivateProfileStringA(sec, "User", "", s->user, sizeof(s->user), g_ini);
        GetPrivateProfileStringA(sec, "Path", "", s->path, sizeof(s->path), g_ini);
        GetPrivateProfileStringA(sec, "LocalDir", "", s->ldir, sizeof(s->ldir), g_ini);
        s->enc = GetPrivateProfileIntA(sec, "Encrypt", 0, g_ini);
        s->smb3 = GetPrivateProfileIntA(sec, "Smb3Only", 0, g_ini);
        s->savepass = GetPrivateProfileIntA(sec, "SavePassword", 0, g_ini);
        if (s->savepass) {
            GetPrivateProfileStringA(sec, "Password", "", v, sizeof(v), g_ini);
            pw_decode(v, s->pass, sizeof(s->pass));
            mem_wipe(v, sizeof(v));
        }
        if (!s->name[0]) str_ncpy(s->name, s->host, sizeof(s->name));
        g_nsites++;
    }
    sites_menu();
}

static void sites_save(void)
{
    int i, old = GetPrivateProfileIntA("Sites", "Count", 0, g_ini);
    char sec[16], v[300];
    for (i = 0; i < old || i < g_nsites; i++) { wsprintfA(sec, "Site%d", i); WritePrivateProfileStringA(sec, NULL, NULL, g_ini); }
    for (i = 0; i < g_nsites; i++) {
        site *s = &g_sites[i];
        wsprintfA(sec, "Site%d", i);
        WritePrivateProfileStringA(sec, "Name", s->name, g_ini);
        WritePrivateProfileStringA(sec, "Host", s->host, g_ini);
        WritePrivateProfileStringA(sec, "Port", s->port[0] ? s->port : "445", g_ini);
        WritePrivateProfileStringA(sec, "User", s->user, g_ini);
        WritePrivateProfileStringA(sec, "Path", s->path, g_ini);
        WritePrivateProfileStringA(sec, "LocalDir", s->ldir, g_ini);
        WritePrivateProfileStringA(sec, "Encrypt", s->enc ? "1" : "0", g_ini);
        WritePrivateProfileStringA(sec, "Smb3Only", s->smb3 ? "1" : "0", g_ini);
        WritePrivateProfileStringA(sec, "SavePassword", s->savepass ? "1" : "0", g_ini);
        if (s->savepass && s->pass[0]) {
            pw_encode(s->pass, v, sizeof(v));
            WritePrivateProfileStringA(sec, "Password", v, g_ini);
            mem_wipe(v, sizeof(v));
        }
    }
    wsprintfA(v, "%d", g_nsites);
    WritePrivateProfileStringA("Sites", "Count", v, g_ini);
    WritePrivateProfileStringA(NULL, NULL, NULL, g_ini);   /* oproznij bufor INI (Win9x) */
    sites_menu();
}

static void connect_site(const site *s)
{
    char pass[128];
    str_ncpy(pass, s->pass, sizeof(pass));
    if (!s->savepass && !pass[0] && s->user[0]) {
        if (!ask_password(s->name, pass, sizeof(pass))) return;
    }
    SetWindowTextA(g_host, s->host);
    SetWindowTextA(g_port, s->port[0] ? s->port : "445");
    SetWindowTextA(g_user, s->user);
    SetWindowTextA(g_pass, pass);
    SendMessageA(g_enc, BM_SETCHECK, s->enc ? BST_CHECKED : BST_UNCHECKED, 0);
    if (s->ldir[0] && GetFileAttributesA(s->ldir) != 0xFFFFFFFF) local_go(s->ldir);
    do_connect(s->path, s->smb3, s->name);
    mem_wipe(pass, sizeof(pass));
}

/* ---------- okno menedzera polaczen ---------- */
static void sd_enable(HWND h, int on)
{
    int id;
    for (id = IDC_S_NAME; id <= IDC_S_LDIR; id++) EnableWindow(GetDlgItem(h, id), on);
    EnableWindow(GetDlgItem(h, IDC_S_DEL), on);
    EnableWindow(GetDlgItem(h, IDC_S_CONNECT), on);
}
static void sd_load(HWND h, int i)
{
    static const site empty;
    const site *s = (i >= 0 && i < g_nsites) ? &g_sites[i] : &empty;
    SetDlgItemTextA(h, IDC_S_NAME, s->name);
    SetDlgItemTextA(h, IDC_S_HOST, s->host);
    SetDlgItemTextA(h, IDC_S_PORT, s->port);
    SetDlgItemTextA(h, IDC_S_USER, s->user);
    SetDlgItemTextA(h, IDC_S_PASS, s->pass);
    SetDlgItemTextA(h, IDC_S_PATH, s->path);
    SetDlgItemTextA(h, IDC_S_LDIR, s->ldir);
    CheckDlgButton(h, IDC_S_SAVEPASS, s->savepass ? BST_CHECKED : BST_UNCHECKED);
    CheckDlgButton(h, IDC_S_ENC, s->enc ? BST_CHECKED : BST_UNCHECKED);
    CheckDlgButton(h, IDC_S_SMB3, s->smb3 ? BST_CHECKED : BST_UNCHECKED);
    sd_enable(h, s != &empty);
}
static void sd_store(HWND h)
{
    site *s;
    char *p;
    if (g_sd_cur < 0 || g_sd_cur >= g_nsites) return;
    s = &g_sites[g_sd_cur];
    GetDlgItemTextA(h, IDC_S_NAME, s->name, sizeof(s->name));
    GetDlgItemTextA(h, IDC_S_HOST, s->host, sizeof(s->host));
    GetDlgItemTextA(h, IDC_S_PORT, s->port, sizeof(s->port));
    GetDlgItemTextA(h, IDC_S_USER, s->user, sizeof(s->user));
    GetDlgItemTextA(h, IDC_S_PASS, s->pass, sizeof(s->pass));
    GetDlgItemTextA(h, IDC_S_PATH, s->path, sizeof(s->path));
    GetDlgItemTextA(h, IDC_S_LDIR, s->ldir, sizeof(s->ldir));
    s->savepass = IsDlgButtonChecked(h, IDC_S_SAVEPASS) == BST_CHECKED;
    s->enc = IsDlgButtonChecked(h, IDC_S_ENC) == BST_CHECKED;
    s->smb3 = IsDlgButtonChecked(h, IDC_S_SMB3) == BST_CHECKED;
    for (p = s->host; *p == ' '; p++) {}
    if (p != s->host) memmove(s->host, p, str_len(p) + 1);
    if (!s->name[0]) str_ncpy(s->name, s->host[0] ? s->host : U("Nowy serwer"), sizeof(s->name));
    {   /* odswiez nazwe na liscie, nie gubiac biezacego zaznaczenia */
        char cur[80];
        int sel = (int)SendDlgItemMessageA(h, IDC_S_LIST, LB_GETCURSEL, 0, 0);
        cur[0] = 0;
        if ((int)SendDlgItemMessageA(h, IDC_S_LIST, LB_GETTEXTLEN, g_sd_cur, 0) < (int)sizeof(cur))
            SendDlgItemMessageA(h, IDC_S_LIST, LB_GETTEXT, g_sd_cur, (LPARAM)cur);
        if (lstrcmpA(cur, s->name)) {
            SendDlgItemMessageA(h, IDC_S_LIST, LB_DELETESTRING, g_sd_cur, 0);
            SendDlgItemMessageA(h, IDC_S_LIST, LB_INSERTSTRING, g_sd_cur, (LPARAM)s->name);
            SendDlgItemMessageA(h, IDC_S_LIST, LB_SETCURSEL, sel, 0);
        }
    }
}
static INT_PTR CALLBACK sites_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    switch (m) {
    case WM_INITDIALOG: {
        int i, sel = (int)l;
        ui_caption(h, U("Zapisane serwery"));
        ui_item(h, IDC_S_L0, U("Zapisane połączenia:"));
        ui_item(h, IDC_S_L1, U("Nazwa:"));
        ui_item(h, IDC_S_L2, U("Serwer:"));
        ui_item(h, IDC_S_L3, U("Port:"));
        ui_item(h, IDC_S_L4, U("Użytkownik:"));
        ui_item(h, IDC_S_L5, U("Hasło:"));
        ui_item(h, IDC_S_L6, U("Ścieżka zdalna:"));
        ui_item(h, IDC_S_L7, U("Katalog lokalny:"));
        ui_item(h, IDC_S_SAVEPASS, U("Zapisz hasło"));
        ui_item(h, IDC_S_ENC, U("Szyfruj (AES-128-CCM)"));
        ui_item(h, IDC_S_SMB3, U("Wymagaj SMB 3.x"));
        ui_item(h, IDC_S_NOTE, U("Ścieżka zdalna może wskazywać udział ukryty, np. /C$ lub /dane$/archiwum. "
                                         "Zapisane hasło jest w sambzilla.ini tylko zaciemnione, nie zaszyfrowane."));
        ui_item(h, IDC_S_NEW, U("&Nowe"));
        ui_item(h, IDC_S_DEL, U("&Usuń"));
        ui_item(h, IDC_S_CONNECT, U("&Połącz"));
        ui_item(h, IDOK, U("&Zapisz"));
        ui_item(h, IDCANCEL, U("Anuluj"));
        SendDlgItemMessageA(h, IDC_S_NAME, EM_LIMITTEXT, 63, 0);
        SendDlgItemMessageA(h, IDC_S_HOST, EM_LIMITTEXT, 250, 0);
        SendDlgItemMessageA(h, IDC_S_PORT, EM_LIMITTEXT, 5, 0);
        SendDlgItemMessageA(h, IDC_S_USER, EM_LIMITTEXT, 199, 0);
        SendDlgItemMessageA(h, IDC_S_PASS, EM_LIMITTEXT, 120, 0);
        SendDlgItemMessageA(h, IDC_S_PATH, EM_LIMITTEXT, 500, 0);
        SendDlgItemMessageA(h, IDC_S_LDIR, EM_LIMITTEXT, MAX_PATH - 1, 0);
        for (i = 0; i < g_nsites; i++) SendDlgItemMessageA(h, IDC_S_LIST, LB_ADDSTRING, 0, (LPARAM)g_sites[i].name);
        g_sd_cur = g_nsites ? ((sel >= 0 && sel < g_nsites) ? sel : 0) : -1;
        if (g_sd_cur >= 0) SendDlgItemMessageA(h, IDC_S_LIST, LB_SETCURSEL, g_sd_cur, 0);
        sd_load(h, g_sd_cur);
        SetFocus(GetDlgItem(h, g_nsites ? IDC_S_LIST : IDC_S_NEW));
        return FALSE; }
    case WM_COMMAND:
        switch (LOWORD(w)) {
        case IDC_S_LIST:
            if (HIWORD(w) == LBN_SELCHANGE) {
                int i = (int)SendDlgItemMessageA(h, IDC_S_LIST, LB_GETCURSEL, 0, 0);
                sd_store(h);
                g_sd_cur = i;
                sd_load(h, i);
            } else if (HIWORD(w) == LBN_DBLCLK) PostMessageA(h, WM_COMMAND, IDC_S_CONNECT, 0);
            return TRUE;
        case IDC_S_NEW: {
            site *s;
            if (g_nsites >= MAX_SITES) { MessageBeep(MB_ICONEXCLAMATION); return TRUE; }
            sd_store(h);
            s = &g_sites[g_nsites];
            memset(s, 0, sizeof(*s));
            str_ncpy(s->name, U("Nowy serwer"), sizeof(s->name));
            str_ncpy(s->port, "445", sizeof(s->port));
            g_sd_cur = g_nsites++;
            SendDlgItemMessageA(h, IDC_S_LIST, LB_ADDSTRING, 0, (LPARAM)s->name);
            SendDlgItemMessageA(h, IDC_S_LIST, LB_SETCURSEL, g_sd_cur, 0);
            sd_load(h, g_sd_cur);
            SetFocus(GetDlgItem(h, IDC_S_NAME));
            SendDlgItemMessageA(h, IDC_S_NAME, EM_SETSEL, 0, -1);
            return TRUE; }
        case IDC_S_DEL:
            if (g_sd_cur < 0 || g_sd_cur >= g_nsites) return TRUE;
            mem_wipe(g_sites[g_sd_cur].pass, sizeof(g_sites[g_sd_cur].pass));
            memmove(&g_sites[g_sd_cur], &g_sites[g_sd_cur + 1], (g_nsites - g_sd_cur - 1) * sizeof(site));
            g_nsites--;
            mem_wipe(&g_sites[g_nsites], sizeof(site));
            SendDlgItemMessageA(h, IDC_S_LIST, LB_DELETESTRING, g_sd_cur, 0);
            if (g_sd_cur >= g_nsites) g_sd_cur = g_nsites - 1;
            if (g_sd_cur >= 0) SendDlgItemMessageA(h, IDC_S_LIST, LB_SETCURSEL, g_sd_cur, 0);
            sd_load(h, g_sd_cur);
            return TRUE;
        case IDC_S_CONNECT:
            sd_store(h);
            if (g_sd_cur < 0) return TRUE;
            if (!g_sites[g_sd_cur].host[0]) {
                ui_msgbox(h, U("Podaj adres serwera."), U("Zapisane serwery"), MB_OK | MB_ICONEXCLAMATION);
                SetFocus(GetDlgItem(h, IDC_S_HOST));
                return TRUE;
            }
            EndDialog(h, 1000 + g_sd_cur);
            return TRUE;
        case IDOK: sd_store(h); EndDialog(h, IDOK); return TRUE;
        case IDCANCEL: EndDialog(h, IDCANCEL); return TRUE;
        }
        break;
    }
    return FALSE;
}

static void open_sites(int sel)
{
    int r, i, ci = -1;
    site *tmp = 0;
    r = (int)DialogBoxParamA(g_inst, MAKEINTRESOURCEA(IDD_SITES), g_main, sites_proc, (LPARAM)sel);
    if (r != IDOK && r < 1000) { sites_load(); return; }    /* Anuluj: odrzuc zmiany */
    if (r >= 1000 && r - 1000 < g_nsites) {
        ci = r - 1000;
        tmp = (site *)mem_alloc(sizeof(site));
        *tmp = g_sites[ci];
    }
    /* usun wpisy bez adresu, potem zapisz */
    for (i = 0; i < g_nsites; ) {
        if (!g_sites[i].host[0]) { memmove(&g_sites[i], &g_sites[i + 1], (g_nsites - i - 1) * sizeof(site)); g_nsites--; }
        else i++;
    }
    sites_save();
    for (i = 0; i < g_nsites; i++) if (!g_sites[i].savepass) mem_wipe(g_sites[i].pass, sizeof(g_sites[i].pass));
    if (tmp) { connect_site(tmp); mem_wipe(tmp, sizeof(site)); mem_free(tmp); }
}

static void save_current_site(void)
{
    char name[MAX_PATH], host[256], pass[128], b[MSGBUF];
    site *s;
    int i, idx;
    GetWindowTextA(g_host, host, sizeof(host));
    if (!host[0]) { addlog(1, U("Najpierw wpisz adres serwera")); SetFocus(g_host); return; }
    str_ncpy(name, host, 64);
    if (!input_box(U("Zapis serwera"), U("Nazwa zapisanego połączenia:"), name)) return;
    name[63] = 0;
    for (idx = -1, i = 0; i < g_nsites; i++) if (!lstrcmpiA(g_sites[i].name, name)) idx = i;
    if (idx < 0) {
        if (g_nsites >= MAX_SITES) { addlog(1, U("Osiągnięto limit zapisanych połączeń")); return; }
        idx = g_nsites++;
    }
    s = &g_sites[idx];
    memset(s, 0, sizeof(*s));
    str_ncpy(s->name, name, sizeof(s->name));
    str_ncpy(s->host, host, sizeof(s->host));
    GetWindowTextA(g_port, s->port, sizeof(s->port));
    GetWindowTextA(g_user, s->user, sizeof(s->user));
    s->enc = SendMessageA(g_enc, BM_GETCHECK, 0, 0) == BST_CHECKED;
    s->smb3 = g_smb3only;
    if (g_connected && !(g_rp.rpath[0] == '/' && g_rp.rpath[1] == 0)) {
        char *a = w2a(g_rp.rpath, -1);
        str_ncpy(s->path, a, sizeof(s->path));
        mem_free(a);
    }
    GetWindowTextA(g_pass, pass, sizeof(pass));
    if (pass[0] && ui_msgbox(g_main, U("Zapisać także hasło?\r\n\r\nHasło trafi do pliku sambzilla.ini. Windows 9x nie ma bezpiecznego "
                                         "magazynu haseł, więc jest tam tylko zaciemnione: każdy, kto ma dostęp do tego pliku, może je odczytać."),
                               U("Zapis serwera"), MB_YESNO | MB_ICONQUESTION) == IDYES) {
        s->savepass = 1;
        str_ncpy(s->pass, pass, sizeof(s->pass));
    }
    mem_wipe(pass, sizeof(pass));
    sites_save();
    if (!s->savepass) mem_wipe(s->pass, sizeof(s->pass));
    wsprintfA(b, U("Zapisano połączenie \"%s\""), AU(s->name));
    addlog(0, b);
}

/* ---------- otwieranie udzialu po nazwie (ukryte: C$, ADMIN$, nieogloszone) ---------- */
static void open_share(void)
{
    char name[MAX_PATH], *p;
    WCHAR root[1024], *w;
    if (!g_connected) { addlog(1, U("Brak połączenia z serwerem")); return; }
    name[0] = 0;
    if (!input_box(U("Otwórz zasób"), U("Nazwa udziału, także ukrytego (np. C$, ADMIN$, dane$/katalog):"), name)) return;
    p = name;
    while (*p == ' ') p++;
    if (p[0] == '\\' && p[1] == '\\') {       /* \\serwer\udzial -> pomin nazwe serwera */
        p += 2;
        while (*p && *p != '\\' && *p != '/') p++;
    }
    while (*p == '\\' || *p == '/') p++;
    if (!*p) return;
    w = a2w(p);
    root[0] = '/'; root[1] = 0;
    w_ncat(root, w, 1024);
    mem_free(w);
    remote_go(root);
}


/* ================================================================== bramka: udzial jako dysk sieciowy */
#define GW_TIMER 77

static void gw_logcb(int lvl, const char *utf8) { wlog(lvl == 1 ? 1 : 0, utf8); }

/* wpisuje "<ip> SAMBZILLA #PRE" do LMHOSTS (zastepujac poprzedni wpis bramki) i przeladowuje pamiec nazw NetBIOS */
static int gw_lmhosts(const char *ip)
{
    char path[MAX_PATH], *buf, *out, line[80];
    HANDLE f;
    DWORD sz, n, i, o = 0;
    OSVERSIONINFOA vi;
    vi.dwOSVersionInfoSize = sizeof(vi);
    GetVersionExA(&vi);
    if (vi.dwPlatformId == VER_PLATFORM_WIN32_NT) { GetSystemDirectoryA(path, MAX_PATH - 30); str_ncat(path, "\\drivers\\etc\\lmhosts", MAX_PATH); }
    else { GetWindowsDirectoryA(path, MAX_PATH - 30); str_ncat(path, "\\LMHOSTS", MAX_PATH); }
    f = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) return 0;
    sz = GetFileSize(f, NULL);
    if (sz != 0xFFFFFFFF && sz < 1000000) {
        buf = (char *)mem_alloc(sz + 1);
        out = (char *)mem_alloc(sz + 100);
        if (ReadFile(f, buf, sz, &n, NULL)) {
            buf[n] = 0;
            for (i = 0; i < n;) {                          /* przepisz wszystkie wiersze poza wpisem bramki */
                DWORD e = i, k;
                int ours = 0;
                while (e < n && buf[e] != '\n') e++;
                if (e < n) e++;
                static const char *const mine[] = { GW_NAME, "RETRO" "SMB" };      /* takze nazwa sprzed zmiany */
                for (k = 0; k < 2 && !ours; k++) {
                    DWORD l = str_len(mine[k]), q, m;
                    for (q = i; q + l <= e && !ours; q++) {
                        for (m = 0; m < l; m++) {
                            char ch = buf[q + m];
                            if (ch >= 'a' && ch <= 'z') ch -= 32;
                            if (ch != mine[k][m]) break;
                        }
                        if (m == l) ours = 1;
                    }
                }
                if (!ours) { memcpy(out + o, buf + i, e - i); o += e - i; }
                i = e;
            }
            if (o && out[o - 1] != '\n') { out[o++] = '\r'; out[o++] = '\n'; }
            wsprintfA(line, "%-16s " GW_NAME "  #PRE\r\n", ip);
            memcpy(out + o, line, str_len(line)); o += str_len(line);
            SetFilePointer(f, 0, NULL, FILE_BEGIN);
            WriteFile(f, out, o, &n, NULL);
            SetEndOfFile(f);
        }
        mem_free(buf);
        mem_free(out);
    }
    CloseHandle(f);
    {   /* nbtstat -R: zaladuj wpisy #PRE do pamieci podrecznej nazw */
        STARTUPINFOA si;
        PROCESS_INFORMATION pi;
        char cmd[32];
        memset(&si, 0, sizeof(si));
        si.cb = sizeof(si); si.dwFlags = STARTF_USESHOWWINDOW; si.wShowWindow = SW_HIDE;
        str_ncpy(cmd, "nbtstat -R", sizeof(cmd));
        if (CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
            WaitForSingleObject(pi.hProcess, 10000);
            CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        } else addlog(1, U("Nie udało się uruchomić nbtstat -R (nazwa bramki może być widoczna dopiero po restarcie)"));
    }
    return 1;
}

typedef DWORD (WINAPI *wnetadd_fn)(LPNETRESOURCEA, LPCSTR, LPCSTR, DWORD);
static void gw_map(const char *share)
{
    char unc[300], drv[4], msg[MSGBUF];
    HMODULE m;
    wnetadd_fn add;
    NETRESOURCEA nr;
    DWORD mask = GetLogicalDrives(), e;
    int d;
    for (d = 'Z'; d >= 'D' && (mask & (1u << (d - 'A'))); d--) {}
    if (d < 'D') { addlog(1, U("Brak wolnej litery dysku")); return; }
    drv[0] = (char)d; drv[1] = ':'; drv[2] = 0;
    wsprintfA(unc, "\\\\" GW_NAME "\\%s", share);
    m = LoadLibraryA("mpr.dll");
    add = m ? (wnetadd_fn)GetProcAddress(m, "WNetAddConnection2A") : 0;
    if (!add) { addlog(1, U("Brak mpr.dll - zmapuj dysk ręcznie")); return; }
    memset(&nr, 0, sizeof(nr));
    nr.dwType = RESOURCETYPE_DISK;
    nr.lpLocalName = drv;
    nr.lpRemoteName = unc;
    e = add(&nr, "", NULL, 0);
    if (e == NO_ERROR) {
        wsprintfA(msg, U("Zmapowano %s jako dysk %s"), AU(unc), drv);
        addlog(2, msg);
        {
            char root[4]; root[0] = drv[0]; root[1] = ':'; root[2] = '\\'; root[3] = 0;
            ShellExecuteA(g_main, "open", root, NULL, NULL, SW_SHOWNORMAL);
        }
    } else {
        wsprintfA(msg, U("Nie udało się zmapować %s (błąd %u). Spróbuj: net use * %s"), AU(unc), (unsigned)e, AU(unc));
        addlog(1, msg);
    }
}

static void gw_toggle(void)
{
    gw_opts o;
    int e;
    char share[200], msg[MSGBUF];
    if (gw_running()) {
        gw_stop();
        gw_poll();
        KillTimer(g_main, GW_TIMER);
        addlog(2, U("Bramka zatrzymana"));
        update_menu();
        return;
    }
    if (!g_connected || !g_lc.host[0]) { addlog(1, U("Najpierw połącz się z serwerem - bramka użyje tego samego konta")); return; }
    memset(&o, 0, sizeof(o));
    o.host = g_lc.host; o.port = g_lc.port; o.user = g_lc.user; o.domain = g_lc.dom; o.pass = g_lc.pass;
    o.enc = g_lc.enc; o.smb3only = g_lc.smb3;
    o.trace = GetPrivateProfileIntA("Options", "GatewayTrace", 0, g_ini);   /* 1 = slad do %WINDIR%\\GWTRACE.TXT */
    o.bind_ip = "127.0.0.1";
    e = gw_start(&o, gw_logcb);
    if (e) {
        if (e == WSAEADDRINUSE || e == WSAEACCES)
            wsprintfA(msg, U("Port 139 jest zajęty (błąd %d). Na Windows NT/2000/XP zajmuje go usługa NetBIOS systemu - bramka działa tam tylko po jej wyłączeniu na karcie sieciowej lub z kartą Microsoft Loopback."), e);
        else wsprintfA(msg, U("Nie udało się uruchomić bramki (błąd %d)"), e);
        addlog(1, msg);
        ui_msgbox(g_main, msg, U("Bramka"), MB_ICONERROR);
        return;
    }
    SetTimer(g_main, GW_TIMER, 250, NULL);     /* dziennik bramki odbierany w watku okna */
    gw_lmhosts("127.0.0.1");
    addlog(2, U("Bramka działa: serwer " GW_NAME " na 127.0.0.1:139 (tylko ten komputer)"));
    share[0] = 0;
    if (g_rp.rpath[0] == '/' && g_rp.rpath[1]) {
        WCHAR t[200], *q;
        w_ncpy(t, g_rp.rpath + 1, 200);
        for (q = t; *q; q++) if (*q == '/' || *q == '\\') { *q = 0; break; }
        if (!WideCharToMultiByte(CP_ACP, 0, t, -1, share, sizeof(share), NULL, NULL)) share[0] = 0;
    }
    if (share[0]) {
        wsprintfA(msg, U("Bramka działa. Udziały serwera są dostępne jako \\\\" GW_NAME "\\nazwa_udziału (np. net use * \\\\" GW_NAME "\\%s).\n\nZmapować teraz udział \"%s\" jako dysk sieciowy?"), AU(share), AU(share));
        if (ui_msgbox(g_main, msg, U("Bramka"), MB_YESNO | MB_ICONQUESTION) == IDYES) gw_map(share);
    } else {
        ui_msgbox(g_main, U("Bramka działa. Udziały serwera są dostępne jako \\\\" GW_NAME "\\nazwa_udziału - użyj \"Mapuj dysk sieciowy\" lub polecenia net use.\n\nAby od razu zmapować dysk, wejdź najpierw do udziału w prawym panelu."), U("Bramka"), MB_ICONINFORMATION);
    }
    update_menu();
}
static void open_item(pane *p, int idx)
{
    item *it = list_item(p, idx);
    if (!it) return;
    if (!p->remote) {
        char np[MAX_PATH];
        switch (it->kind) {
        case K_UP: local_parent(); break;
        case K_DRIVE: str_ncpy(np, it->name, MAX_PATH); str_ncat(np, "\\", MAX_PATH); local_go(np); break;
        case K_DIR: lp_join(np, p->lpath, it->name); local_go(np); break;
        case K_FILE: transfer_selection(p, "", g_rp.rpath); break;
        }
    } else {
        WCHAR *np;
        switch (it->kind) {
        case K_UP: { WCHAR t[1024]; w_ncpy(t, p->rpath, 1024); rp_parent(t); remote_go(t); break; }
        case K_SHARE: case K_DIR: np = rp_join(p->rpath, it->wname); remote_go(np); mem_free(np); break;
        case K_FILE: transfer_selection(p, g_lp.lpath, 0); break;
        }
    }
}

static void do_mkdir(pane *p)
{
    char name[MAX_PATH];
    name[0] = 0;
    if (!input_box(U("Utwórz katalog"), U("Nazwa nowego katalogu:"), name)) return;
    if (!p->remote) {
        char np[MAX_PATH];
        if (!p->lpath[0]) return;
        lp_join(np, p->lpath, name);
        if (!CreateDirectoryA(np, NULL)) addlog(1, U("Nie można utworzyć katalogu"));
        local_load(p);
    } else {
        WCHAR sh[96], inner[1024], *wn;
        job *j;
        rp_split(p->rpath, sh, inner);
        if (!sh[0]) { addlog(1, U("Nie można tworzyć katalogów na liście udziałów")); return; }
        wn = a2w(name);
        j = (job *)mem_alloc(sizeof(job));
        j->type = J_MKDIR;
        j->rpath = rp_join(p->rpath, wn);
        mem_free(wn);
        enqueue(j);
    }
}

static void do_delete(pane *p)
{
    int idx[4096], n, i, cnt = 0;
    char msg[400];
    n = list_selected(p, idx, 4096);
    for (i = 0; i < n; i++) { item *it = list_item(p, idx[i]); if (it && (it->kind == K_DIR || it->kind == K_FILE)) cnt++; }
    if (!cnt) return;
    wsprintfA(msg, U("Czy na pewno usunąć zaznaczone elementy (%d)%s?"), cnt, p->remote ? U(" z serwera (nieodwracalnie)") : U(" (do Kosza)"));
    if (ui_msgbox(g_main, msg, APPNAME, MB_YESNO | MB_ICONQUESTION) != IDYES) return;
    if (!p->remote) {
        char *list = (char *)mem_alloc(cnt * MAX_PATH + 2), *q = list;
        SHFILEOPSTRUCTA op;
        for (i = 0; i < n; i++) {
            item *it = list_item(p, idx[i]);
            if (!it || (it->kind != K_DIR && it->kind != K_FILE)) continue;
            lp_join(q, p->lpath, it->name);
            q += str_len(q) + 1;
        }
        *q = 0;
        memset(&op, 0, sizeof(op));
        op.hwnd = g_main; op.wFunc = FO_DELETE; op.pFrom = list;
        op.fFlags = FOF_ALLOWUNDO | FOF_NOCONFIRMATION;
        SHFileOperationA(&op);
        mem_free(list);
        local_load(p);
    } else {
        for (i = 0; i < n; i++) {
            item *it = list_item(p, idx[i]);
            job *j;
            if (!it || (it->kind != K_DIR && it->kind != K_FILE)) continue;
            j = (job *)mem_alloc(sizeof(job));
            j->type = J_DELETE;
            j->isdir = it->kind == K_DIR;
            j->rpath = rp_join(p->rpath, it->wname);
            enqueue(j);
        }
    }
}

static void do_refresh(pane *p)
{
    if (p->remote) { if (g_connected) remote_list(p->rpath); }
    else local_load(p);
}

static void show_context(pane *p)
{
    HMENU m = CreatePopupMenu();
    POINT pt;
    int sel = (int)SendMessageA(p->list, LVM_GETSELECTEDCOUNT, 0, 0);
    UINT en = sel ? MF_ENABLED : MF_GRAYED;
    g_ctx_pane = p;
    if (p->remote) ui_menu(m, MF_STRING | ((sel && g_connected) ? MF_ENABLED : MF_GRAYED), IDM_DOWNLOAD, U("&Pobierz"));
    else ui_menu(m, MF_STRING | ((sel && g_connected) ? MF_ENABLED : MF_GRAYED), IDM_UPLOAD, U("&Wyślij"));
    ui_menu(m, MF_STRING | (sel == 1 ? MF_ENABLED : MF_GRAYED), IDM_OPEN, U("&Otwórz"));
    AppendMenuA(m, MF_SEPARATOR, 0, NULL);
    ui_menu(m, MF_STRING, IDM_MKDIR, U("&Utwórz katalog..."));
    ui_menu(m, MF_STRING | (sel == 1 ? MF_ENABLED : MF_GRAYED), IDM_RENAME, U("Zmień &nazwę\tF2"));
    ui_menu(m, MF_STRING | en, IDM_DELETE, U("&Usuń\tDel"));
    AppendMenuA(m, MF_SEPARATOR, 0, NULL);
    ui_menu(m, MF_STRING, IDM_REFRESH, U("&Odśwież\tF5"));
    GetCursorPos(&pt);
    TrackPopupMenu(m, TPM_LEFTALIGN | TPM_RIGHTBUTTON, pt.x, pt.y, 0, g_main, NULL);
    DestroyMenu(m);
}

static void begin_rename(pane *p)
{
    int idx;
    item *it;
    if (list_selected(p, &idx, 1) != 1) return;
    it = list_item(p, idx);
    if (!it || (it->kind != K_DIR && it->kind != K_FILE)) return;
    SetFocus(p->list);
    SendMessageA(p->list, LVM_EDITLABELA, idx, 0);
}

static void end_rename(pane *p, int idx, const WCHAR *wn)
{
    item *it = list_item(p, idx);
    char *newname;
    if (!it || !wn || !wn[0]) return;
    if (ui_nt && it->wname && w_eq(wn, it->wname)) return;
    newname = w2a(wn, -1);
    if (!(ui_nt && it->wname) && !lstrcmpA(newname, it->name)) { mem_free(newname); return; }   /* bez zmian */
    if (!p->remote) {
        char a[MAX_PATH], b[MAX_PATH];
        lp_join(a, p->lpath, it->name);
        lp_join(b, p->lpath, newname);
        if (!MoveFileA(a, b)) addlog(1, U("Nie można zmienić nazwy"));
        local_load(p);
    } else {
        job *j = (job *)mem_alloc(sizeof(job));
        j->type = J_RENAME;
        j->rpath = rp_join(p->rpath, it->wname);
        j->rpath2 = rp_join(p->rpath, wn);
        enqueue(j);
    }
    mem_free(newname);
}

/* ================================================================== uklad okna */
static const char *const g_lbltxt[4] = { N_("Serwer:"), N_("Port:"), N_("Użytkownik:"), N_("Hasło:") };
static int g_qc_h = 30;
static void layout(void)
{
    RECT rc, sr;
    int W, H, sh, y, x, top, bottom, lw, ph = 22, i;
    static const int full[] = { 130, 42, 110, 90 };
    int fw[4], bw;
    HWND ctl[4];
    GetClientRect(g_main, &rc);
    W = rc.right; H = rc.bottom;
    if (W <= 0 || H <= 0) return;
    SendMessageA(g_status, WM_SIZE, 0, 0);
    GetWindowRect(g_status, &sr);
    sh = sr.bottom - sr.top;
    {   /* czesci paska stanu */
        int parts[2];
        parts[0] = W * 55 / 100; parts[1] = -1;
        SendMessageA(g_status, SB_SETPARTS, 2, (LPARAM)parts);
    }
    /* pasek szybkiego polaczenia */
    ctl[0] = g_host; ctl[1] = g_port; ctl[2] = g_user; ctl[3] = g_pass;
    bw = ui_textw(U("Rozłącz")) + 20; if (bw < 70) bw = 70;
    y = 6 + ui_textw(U("Szyfruj")) + 28 + 2 * (bw + 4);      /* waskie okno (640x480): zwez pola, by przyciski byly widoczne */
    for (i = 0; i < 4; i++) { fw[i] = full[i]; y += ui_textw(U(g_lbltxt[i])) + 12 + fw[i]; }
    for (y -= W; y > 0;) {
        int d = 0;
        for (i = 0; i < 4 && y > 0; i++) if (i != 1 && fw[i] > 48) { fw[i]--; y--; d = 1; }
        if (!d) break;
    }
    x = 6; y = 5;
    for (i = 0; i < 4; i++) {
        lw = ui_textw(U(g_lbltxt[i])) + 2;
        MoveWindow(g_lbl[i], x, y + 4, lw, 16, TRUE); x += lw + 2;
        MoveWindow(ctl[i], x, y, fw[i], i == 0 ? 200 : 21, TRUE); x += fw[i] + 8;
    }
    lw = ui_textw(U("Szyfruj")) + 22;
    MoveWindow(g_enc, x, y + 2, lw, 18, TRUE); x += lw + 6;
    lw = bw;
    MoveWindow(g_btn_conn, x, y - 1, lw, 23, TRUE); x += lw + 4;
    MoveWindow(g_btn_disc, x, y - 1, lw, 23, TRUE);
    g_qc_h = 30;

    /* ograniczenia */
    if (g_logH < 30) g_logH = 30;
    if (g_queueH < 40) g_queueH = 40;
    if (g_logH + g_queueH > H - g_qc_h - sh - 120) {
        int avail = H - g_qc_h - sh - 120;
        if (avail < 70) avail = 70;
        g_logH = avail * 40 / 100; g_queueH = avail - g_logH;
    }
    if (g_split < 150) g_split = 150;
    if (g_split > 850) g_split = 850;

    y = g_qc_h;
    MoveWindow(g_log, 0, y, W, g_logH, TRUE);
    top = y + g_logH + SPL;
    bottom = H - sh - g_queueH - SPL;
    {
        int lx = 0, lwid = W * g_split / 1000 - SPL / 2, rx = lwid + SPL, rwid = W - rx;
        pane *ps[2];
        int px[2], pw[2], k;
        ps[0] = &g_lp; ps[1] = &g_rp; px[0] = lx; px[1] = rx; pw[0] = lwid; pw[1] = rwid;
        for (k = 0; k < 2; k++) {
            lw = ui_textw(k ? U("Zdalna:") : U("Lokalna:")) + 4;
            MoveWindow(ps[k]->label, px[k] + 3, top + 4, lw, 16, TRUE);
            MoveWindow(ps[k]->path, px[k] + lw + 5, top, pw[k] - lw - 6, ph, TRUE);
            MoveWindow(ps[k]->list, px[k], top + ph + 2, pw[k], bottom - top - ph - 2, TRUE);
        }
    }
    MoveWindow(g_queue, 0, H - sh - g_queueH, W, g_queueH, TRUE);
    InvalidateRect(g_main, NULL, TRUE);
}

static int split_hit(int x, int y)
{
    RECT rc, sr;
    int sh, top, bottom, vx;
    GetClientRect(g_main, &rc);
    GetWindowRect(g_status, &sr);
    sh = sr.bottom - sr.top;
    top = g_qc_h + g_logH;
    bottom = rc.bottom - sh - g_queueH - SPL;
    if (y >= top && y < top + SPL) return 1;
    if (y >= bottom && y < bottom + SPL) return 2;
    vx = rc.right * g_split / 1000 - SPL / 2;
    if (y > top + SPL && y < bottom && x >= vx && x < vx + SPL) return 3;
    return 0;
}

/* ================================================================== tworzenie okna */
static HWND mk(DWORD ex, const char *cls, const char *txt, DWORD style, int id)
{
    HWND h = CreateWindowExA(ex, cls, txt, style | WS_CHILD | WS_VISIBLE, 0, 0, 10, 10, g_main, (HMENU)(INT_PTR)id, g_inst, NULL);
    set_font(h);
    return h;
}

static void list_columns(HWND list, int insert)
{
    static const char *const names[] = { N_("Nazwa"), N_("Rozmiar"), N_("Typ"), N_("Zmodyfikowano") };
    static const char *const qn[] = { N_("Plik lokalny"), N_("Kierunek"), N_("Plik zdalny"), N_("Rozmiar"), N_("Status") };
    static const int widths[] = { 140, 70, 80, 100 }, qw[] = { 27, 9, 27, 10, 27 };     /* kolejka: % szerokosci okna */
    int i, q = list == g_queue;
    RECT rc;
    GetClientRect(g_main, &rc);
    for (i = 0; i < (q ? 5 : 4); i++)
        ui_col(list, i, i == (q ? 3 : 1) ? LVCFMT_RIGHT : LVCFMT_LEFT, q ? qw[i] * (rc.right - 24) / 100 : widths[i], U(q ? qn[i] : names[i]), insert);
}

static void make_list(pane *p, int id)
{
    p->list = mk(WS_EX_CLIENTEDGE, WC_LISTVIEWA, "",
                 LVS_REPORT | LVS_SHOWSELALWAYS | LVS_SHAREIMAGELISTS | LVS_EDITLABELS | WS_TABSTOP, id);
    SendMessageA(p->list, LVM_SETEXTENDEDLISTVIEWSTYLE, 0x20 /*FULLROWSELECT*/, 0x20);
    SendMessageA(p->list, LVM_SETIMAGELIST, LVSIL_SMALL, (LPARAM)g_sysimg);
    list_columns(p->list, 1);
}

static void build_menu(void)
{
    HMENU f = CreatePopupMenu(), t = CreatePopupMenu(), ow = CreatePopupMenu(), lg = CreatePopupMenu(), h = CreatePopupMenu(), v = CreatePopupMenu();
    g_menu = CreateMenu();
    g_sitemenu = CreatePopupMenu();
    ui_menu(f, MF_STRING, IDM_SITES, U("&Menedżer połączeń...\tCtrl+S"));
    ui_menu(f, MF_POPUP, (UINT_PTR)g_sitemenu, U("Zapisane &połączenia"));
    ui_menu(f, MF_STRING, IDM_SAVESITE, U("Zapisz &bieżące połączenie..."));
    AppendMenuA(f, MF_SEPARATOR, 0, NULL);
    ui_menu(f, MF_STRING, IDM_FOCUSHOST, U("Szybkie połą&czenie\tCtrl+L"));
    ui_menu(f, MF_STRING, IDM_OPENSHARE, U("&Otwórz udział (także ukryty)...\tCtrl+U"));
    ui_menu(f, MF_STRING, IDM_DISCONNECT, U("&Rozłącz"));
    AppendMenuA(f, MF_SEPARATOR, 0, NULL);
    ui_menu(f, MF_STRING, IDM_GATEWAY, U("Montuj jako &dysk sieciowy Windows (bramka)..."));
    AppendMenuA(f, MF_SEPARATOR, 0, NULL);
    ui_menu(f, MF_STRING, IDM_SMB3ONLY, U("Wymagaj &SMB 3.x (odrzuć SMB 2.x)"));
    AppendMenuA(f, MF_SEPARATOR, 0, NULL);
    ui_menu(f, MF_STRING, IDM_EXIT, U("&Zakończ"));
    ui_menu(v, MF_STRING, IDM_REFRESH, U("&Odśwież\tF5"));
    ui_menu(v, MF_STRING, IDM_SHOWHIDDEN, U("Pokaż &ukryte udziały ($)"));
    ui_menu(v, MF_STRING, IDM_CLEARLOG, U("&Wyczyść dziennik"));
    AppendMenuA(v, MF_SEPARATOR, 0, NULL);
    ui_menu(lg, MF_STRING, IDM_LANG_EN, "&English");
    ui_menu(lg, MF_STRING, IDM_LANG_PL, "&Polski");
    ui_menu(v, MF_POPUP, (UINT_PTR)lg, U("&Język"));
    ui_menu(ow, MF_STRING, IDM_OW_ASK, U("&Pytaj"));
    ui_menu(ow, MF_STRING, IDM_OW_OVER, U("&Nadpisuj"));
    ui_menu(ow, MF_STRING, IDM_OW_RESUME, U("&Wznawiaj, jeśli mniejszy"));
    ui_menu(ow, MF_STRING, IDM_OW_SKIP, U("P&omijaj"));
    ui_menu(t, MF_STRING, IDM_CANCEL, U("&Przerwij wszystkie transfery\tEsc"));
    ui_menu(t, MF_STRING, IDM_CLEARFAILED, U("&Usuń nieudane z kolejki"));
    AppendMenuA(t, MF_SEPARATOR, 0, NULL);
    ui_menu(t, MF_POPUP, (UINT_PTR)ow, U("&Gdy plik istnieje"));
    ui_menu(h, MF_STRING, IDM_ABOUT, U("&O programie..."));
    ui_menubar(g_menu, f, U("&Plik"));
    ui_menubar(g_menu, v, U("&Widok"));
    ui_menubar(g_menu, t, U("&Transfer"));
    ui_menubar(g_menu, h, U("Pomo&c"));
    SetMenu(g_main, g_menu);
}

/* teksty i czcionki kontrolek w biezacym jezyku */
static void show_state(void)
{
    if (g_connected) {
        char b[MSGBUF], d[200];
        wsprintfA(d, "%s%s%s", smb_dialect_name(g_conn.dialect),
                  g_conn.signing ? U(", podpisywanie") : "", g_conn.encrypt_all ? U(", szyfrowanie AES-128-CCM") : "");
        wsprintfA(b, U("Połączono: %s (%s)"), AU(g_conn_desc), d);
        set_status(0, b);
    } else set_status(0, U("Niepołączony"));
}
static void label_controls(void)
{
    HWND f[14];
    int i, n = 0;
    for (i = 0; i < 4; i++) { f[n++] = g_lbl[i]; ui_text(g_lbl[i], U(g_lbltxt[i])); }
    f[n++] = g_enc; f[n++] = g_btn_conn; f[n++] = g_btn_disc; f[n++] = g_lp.label; f[n++] = g_rp.label;
    f[n++] = g_log; f[n++] = g_lp.list; f[n++] = g_rp.list; f[n++] = g_queue; f[n++] = g_status;
    ui_listmode(g_lp.list); ui_listmode(g_rp.list); ui_listmode(g_queue);
    for (i = 0; i < n; i++) SendMessageA(f[i], WM_SETFONT, (WPARAM)ui_font(), TRUE);
    ui_text(g_enc, U("Szyfruj")); ui_text(g_btn_conn, U("Połąc&z")); ui_text(g_btn_disc, U("&Rozłącz"));
    ui_text(g_lp.label, U("Lokalna:")); ui_text(g_rp.label, U("Zdalna:"));
    show_state();
}
static void set_language(int lang)
{
    HMENU old = g_menu;
    if (lang == g_lang) return;
    g_lang = lang;
    WritePrivateProfileStringA("Options", "Language", lang == LANG_PL ? "pl" : "en", g_ini);
    ui_setup(g_inst);
    label_controls();
    list_columns(g_lp.list, 0); list_columns(g_rp.list, 0); list_columns(g_queue, 0);
    build_menu();
    sites_menu();
    DestroyMenu(old);
    update_menu();
    g_ntc = 0; g_dir_icon = -1;              /* opisy typow plikow w nowym kodowaniu */
    layout();
    local_load(&g_lp);
    if (g_connected) remote_list(g_rp.rpath);
}

static void create_controls(void)
{
    SHFILEINFOA sfi;
    char wd[MAX_PATH];
    g_font = (HFONT)GetStockObject(DEFAULT_GUI_FONT);
    memset(&sfi, 0, sizeof(sfi));
    g_sysimg = (HIMAGELIST)SHGetFileInfoA("C:\\", 0, &sfi, sizeof(sfi), SHGFI_SYSICONINDEX | SHGFI_SMALLICON);

    g_lbl[0] = mk(0, "STATIC", "", SS_LEFT, -1);
    g_host = mk(0, "COMBOBOX", "", CBS_DROPDOWN | CBS_AUTOHSCROLL | WS_VSCROLL | WS_TABSTOP, IDC_HOST);
    g_lbl[1] = mk(0, "STATIC", "", SS_LEFT, -1);
    g_port = mk(WS_EX_CLIENTEDGE, "EDIT", "445", ES_AUTOHSCROLL | ES_NUMBER | WS_TABSTOP, IDC_PORT);
    g_lbl[2] = mk(0, "STATIC", "", SS_LEFT, -1);
    g_user = mk(WS_EX_CLIENTEDGE, "EDIT", "", ES_AUTOHSCROLL | WS_TABSTOP, IDC_USER);
    g_lbl[3] = mk(0, "STATIC", "", SS_LEFT, -1);
    g_pass = mk(WS_EX_CLIENTEDGE, "EDIT", "", ES_AUTOHSCROLL | ES_PASSWORD | WS_TABSTOP, IDC_PASS);
    g_enc = mk(0, "BUTTON", "", BS_AUTOCHECKBOX | WS_TABSTOP, IDC_ENC);
    g_btn_conn = mk(0, "BUTTON", "", BS_DEFPUSHBUTTON | WS_TABSTOP, IDC_CONNECT);
    g_btn_disc = mk(0, "BUTTON", "", BS_PUSHBUTTON | WS_TABSTOP, IDC_DISCONNECT);
    SendMessageA(g_host, CB_LIMITTEXT, 250, 0);
    SendMessageA(g_pass, EM_LIMITTEXT, 120, 0);
    SendMessageA(g_user, EM_LIMITTEXT, 200, 0);

    g_log = ui_edit(WS_EX_CLIENTEDGE, ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL | WS_VSCROLL, g_main, IDC_LOG, g_inst);

    g_lp.label = mk(0, "STATIC", "", SS_LEFT, -1);
    g_lp.path = mk(WS_EX_CLIENTEDGE, "EDIT", "", ES_AUTOHSCROLL | WS_TABSTOP, IDC_LPATH);
    make_list(&g_lp, IDC_LLIST);
    g_rp.label = mk(0, "STATIC", "", SS_LEFT, -1);
    g_rp.path = ui_edit(WS_EX_CLIENTEDGE, ES_AUTOHSCROLL | WS_TABSTOP, g_main, IDC_RPATH, g_inst);
    set_font(g_rp.path);
    make_list(&g_rp, IDC_RLIST);
    g_rp.remote = 1;
    g_rp.rpath[0] = '/';

    g_queue = mk(WS_EX_CLIENTEDGE, WC_LISTVIEWA, "", LVS_REPORT | LVS_SHOWSELALWAYS | WS_TABSTOP, IDC_QUEUE);
    SendMessageA(g_queue, LVM_SETEXTENDEDLISTVIEWSTYLE, 0x20, 0x20);
    list_columns(g_queue, 1);
    g_status = CreateStatusWindowA(WS_CHILD | WS_VISIBLE | SBARS_SIZEGRIP, "", g_main, IDC_STATUS);
    label_controls();
    build_menu();
    load_history();
    sites_load();

    GetPrivateProfileStringA("Window", "LocalDir", "", wd, sizeof(wd), g_ini);
    if (!wd[0] || GetFileAttributesA(wd) == 0xFFFFFFFF) {
        GetCurrentDirectoryA(sizeof(wd), wd);
    }
    local_go(wd);
    pane_fill(&g_rp, 0, 0);
    pane_set_path_text(&g_rp);
    DragAcceptFiles(g_main, TRUE);
    update_menu();
}

/* ================================================================== obsluga powiadomien */
static void on_getdispinfo(NMLVDISPINFOA *di, int wide)     /* wide: NMLVDISPINFOW - ten sam uklad pol */
{
    item *it = (item *)di->item.lParam;
    char b[64], *nm = 0;
    const char *s = "";
    if (!it || !(di->item.mask & LVIF_TEXT)) return;
    switch (di->item.iSubItem) {
    case 0: s = nm = it->wname ? w2u(it->wname) : a2u(it->name); break;
    case 1: if (it->kind == K_FILE) { fmt_size(it->size, b); s = b; } break;
    case 2: if (it->type) s = it->type; break;
    case 3: if (it->mtime) { fmt_filetime(it->mtime, b); s = b; } break;
    }
    if (wide) { WCHAR *w = u2w(s); w_ncpy((WCHAR *)di->item.pszText, w, di->item.cchTextMax); mem_free(w); }
    else str_ncpy(di->item.pszText, s, di->item.cchTextMax);
    mem_free(nm);
}

static void finish_drag(POINT pt)
{
    pane *src = g_drag_pane, *dst;
    HWND tgt;
    g_drag_pane = 0;
    ReleaseCapture();
    SetCursor(LoadCursor(NULL, IDC_ARROW));
    ClientToScreen(g_main, &pt);
    tgt = WindowFromPoint(pt);
    dst = pane_of(tgt);
    if (!dst || dst == src) return;
    {   /* upuszczono na katalog? */
        LVHITTESTINFO ht;
        item *it = 0;
        memset(&ht, 0, sizeof(ht));
        ht.pt = pt; ScreenToClient(dst->list, &ht.pt);
        if (tgt == dst->list && SendMessageA(dst->list, LVM_HITTEST, 0, (LPARAM)&ht) >= 0) it = list_item(dst, ht.iItem);
        if (dst->remote) {
            WCHAR *target = (it && (it->kind == K_DIR || it->kind == K_SHARE)) ? rp_join(dst->rpath, it->wname) : w_dup(dst->rpath);
            transfer_selection(src, 0, target);
            mem_free(target);
        } else {
            char lp[MAX_PATH];
            if (it && it->kind == K_DIR) lp_join(lp, dst->lpath, it->name);
            else str_ncpy(lp, dst->lpath, MAX_PATH);
            transfer_selection(src, lp, 0);
        }
    }
}

static void on_dropfiles(HDROP hd)
{
    POINT pt; RECT rc;
    UINT n, i;
    DragQueryPoint(hd, &pt);
    ClientToScreen(g_main, &pt);
    GetWindowRect(g_rp.list, &rc);
    if (PtInRect(&rc, pt) && g_connected) {
        WCHAR sh[96], inner[1024];
        rp_split(g_rp.rpath, sh, inner);
        if (!sh[0]) addlog(1, U("Otwórz najpierw udział na serwerze"));
        else {
            n = DragQueryFileA(hd, 0xFFFFFFFF, NULL, 0);
            for (i = 0; i < n; i++) {
                char f[MAX_PATH], *bn;
                WCHAR *wn, *rp;
                DWORD a;
                u64 size = 0;
                DragQueryFileA(hd, i, f, MAX_PATH);
                a = GetFileAttributesA(f);
                bn = str_rchr(f, '\\'); bn = bn ? bn + 1 : f;
                wn = a2w(bn);
                rp = rp_join(g_rp.rpath, wn);
                if (!(a & FILE_ATTRIBUTE_DIRECTORY)) {
                    WIN32_FIND_DATAA fd; HANDLE fh = FindFirstFileA(f, &fd);
                    if (fh != INVALID_HANDLE_VALUE) { size = ((u64)fd.nFileSizeHigh << 32) | fd.nFileSizeLow; FindClose(fh); }
                }
                start_transfer(1, f, rp, size, (a != 0xFFFFFFFF) && (a & FILE_ATTRIBUTE_DIRECTORY));
                mem_free(wn); mem_free(rp);
            }
        }
    } else {
        GetWindowRect(g_lp.list, &rc);
        if (PtInRect(&rc, pt)) {
            char f[MAX_PATH], *s;
            DragQueryFileA(hd, 0, f, MAX_PATH);
            if (!(GetFileAttributesA(f) & FILE_ATTRIBUTE_DIRECTORY)) { s = str_rchr(f, '\\'); if (s) s[1] = 0; }
            local_go(f);
        }
    }
    DragFinish(hd);
}

static LRESULT on_notify(NMHDR *nh)
{
    pane *p = pane_of(nh->hwndFrom);
    if (p) {
        switch (nh->code) {
        case LVN_GETDISPINFOA: case LVN_GETDISPINFOW: on_getdispinfo((NMLVDISPINFOA *)nh, nh->code == LVN_GETDISPINFOW); return 0;
        case NM_DBLCLK: {
            int idx = (int)SendMessageA(p->list, LVM_GETNEXTITEM, (WPARAM)-1, LVNI_FOCUSED);
            if (idx >= 0 && SendMessageA(p->list, LVM_GETITEMSTATE, idx, LVIS_SELECTED)) open_item(p, idx);
            return 0; }
        case NM_RCLICK: show_context(p); return 0;
        case LVN_COLUMNCLICK: {
            NMLISTVIEW *lv = (NMLISTVIEW *)nh;
            if (p->sortcol == lv->iSubItem) p->sortdesc = !p->sortdesc; else { p->sortcol = lv->iSubItem; p->sortdesc = 0; }
            SendMessageA(p->list, LVM_SORTITEMS, (WPARAM)p, (LPARAM)item_cmp);
            return 0; }
        case LVN_KEYDOWN: {
            NMLVKEYDOWN *kd = (NMLVKEYDOWN *)nh;
            if (kd->wVKey == VK_BACK) {
                if (p->remote) { WCHAR t[1024]; w_ncpy(t, p->rpath, 1024); if (!(t[0] == '/' && !t[1])) { rp_parent(t); remote_go(t); } }
                else if (p->lpath[0]) local_parent();
            } else if (kd->wVKey == VK_DELETE) do_delete(p);
            else if (kd->wVKey == VK_F5) do_refresh(p);
            else if (kd->wVKey == VK_F2) begin_rename(p);
            return 0; }
        case LVN_BEGINDRAG:
            if (g_connected) { g_drag_pane = p; SetCapture(g_main); SetCursor(LoadCursor(NULL, IDC_UPARROW)); }
            return 0;
        case LVN_BEGINLABELEDITA: case LVN_BEGINLABELEDITW: {
            NMLVDISPINFOA *di = (NMLVDISPINFOA *)nh;
            item *it = (item *)di->item.lParam;
            if (!it) it = list_item(p, di->item.iItem);
            if (!it || (it->kind != K_DIR && it->kind != K_FILE)) return TRUE;
            if (!ui_nt) {                     /* edytujemy w stronie kodowej systemu, nie w kodowaniu listy */
                HWND e = (HWND)SendMessageA(p->list, LVM_GETEDITCONTROL, 0, 0);
                set_font(e);
                SetWindowTextA(e, it->name);
            }
            return FALSE; }
        case LVN_ENDLABELEDITA: case LVN_ENDLABELEDITW: {
            NMLVDISPINFOA *di = (NMLVDISPINFOA *)nh;
            if (di->item.pszText) {
                WCHAR *w = nh->code == LVN_ENDLABELEDITW ? w_dup((WCHAR *)di->item.pszText) : a2w(di->item.pszText);
                end_rename(p, di->item.iItem, w);
                mem_free(w);
            }
            return FALSE; }
        }
    } else if (nh->hwndFrom == g_queue && nh->code == NM_RCLICK) {
        HMENU m = CreatePopupMenu();
        POINT pt;
        ui_menu(m, MF_STRING, IDM_CANCEL, U("&Przerwij wszystkie transfery"));
        ui_menu(m, MF_STRING, IDM_CLEARFAILED, U("&Usuń nieudane/anulowane"));
        ui_menu(m, MF_STRING, IDM_QREMOVE, U("Usuń &zaznaczone (nieaktywne)"));
        GetCursorPos(&pt);
        TrackPopupMenu(m, TPM_LEFTALIGN | TPM_RIGHTBUTTON, pt.x, pt.y, 0, g_main, NULL);
        DestroyMenu(m);
    }
    return 0;
}

static pane *focused_pane(void)
{
    HWND f = GetFocus();
    pane *p = pane_of(f);
    return p ? p : &g_lp;
}

static void on_command(int id, int code, HWND ctl)
{
    pane *p;
    (void)ctl;
    if (id >= IDM_SITE0 && id < IDM_SITE0 + MAX_SITES) {
        if (id - IDM_SITE0 < g_nsites) connect_site(&g_sites[id - IDM_SITE0]);
        return;
    }
    switch (id) {
    case IDM_SITES: open_sites(-1); break;
    case IDM_SAVESITE: save_current_site(); break;
    case IDM_OPENSHARE: open_share(); break;
    case IDM_GATEWAY: gw_toggle(); break;
    case IDM_LANG_EN: case IDM_LANG_PL: set_language(id == IDM_LANG_PL ? LANG_PL : LANG_EN); break;
    case IDM_SHOWHIDDEN:
        g_showhidden = !g_showhidden;
        update_menu();
        if (g_connected && g_rp.rpath[0] == '/' && g_rp.rpath[1] == 0) remote_list(g_rp.rpath);
        break;
    case IDOK: {          /* Enter (IsDialogMessage) */
        HWND f = GetFocus();
        if (f == g_lp.path) { char b[MAX_PATH]; GetWindowTextA(g_lp.path, b, MAX_PATH); local_go(b); }
        else if (f == g_rp.path) { WCHAR *w = ui_gettextw(g_rp.path); remote_go(w); mem_free(w); }
        else if (pane_of(f)) {
            p = pane_of(f);
            {
                int i = (int)SendMessageA(p->list, LVM_GETNEXTITEM, (WPARAM)-1, LVNI_FOCUSED);
                if (i >= 0) open_item(p, i);
            }
        } else if (f == g_host || GetParent(f) == g_host || f == g_port || f == g_user || f == g_pass || f == g_btn_conn || f == g_enc) do_connect(0, 0, 0);
        break; }
    case IDCANCEL: break;
    case IDC_CONNECT: do_connect(0, 0, 0); break;
    case IDC_DISCONNECT: case IDM_DISCONNECT: do_disconnect(); break;
    case IDC_HOST:
        if (code == CBN_SELCHANGE) {
            char h[256];
            int i = (int)SendMessageA(g_host, CB_GETCURSEL, 0, 0);
            if (i >= 0) { SendMessageA(g_host, CB_GETLBTEXT, i, (LPARAM)h); fill_from_history(h); }
        }
        break;
    case IDM_EXIT: PostMessageA(g_main, WM_CLOSE, 0, 0); break;
    case IDM_FOCUSHOST: SetFocus(g_host); break;
    case IDM_UPLOAD: if (g_ctx_pane) transfer_selection(g_ctx_pane, "", g_rp.rpath); break;
    case IDM_DOWNLOAD: if (g_ctx_pane) transfer_selection(g_ctx_pane, g_lp.lpath, 0); break;
    case IDM_OPEN:
        if (g_ctx_pane) { int i = (int)SendMessageA(g_ctx_pane->list, LVM_GETNEXTITEM, (WPARAM)-1, LVNI_SELECTED); if (i >= 0) open_item(g_ctx_pane, i); }
        break;
    case IDM_MKDIR: if (g_ctx_pane) do_mkdir(g_ctx_pane); break;
    case IDM_RENAME: if (g_ctx_pane) begin_rename(g_ctx_pane); break;
    case IDM_DELETE: if (g_ctx_pane) do_delete(g_ctx_pane); break;
    case IDM_REFRESH: do_refresh(g_ctx_pane ? g_ctx_pane : focused_pane()); g_ctx_pane = 0; break;
    case IDM_OW_ASK: case IDM_OW_OVER: case IDM_OW_SKIP: case IDM_OW_RESUME: g_ow_mode = id; update_menu(); break;
    case IDM_SMB3ONLY: g_smb3only = !g_smb3only; update_menu(); break;
    case IDM_CANCEL:
        if (g_busy || SendMessageA(g_queue, LVM_GETITEMCOUNT, 0, 0)) {
            cancel_pending();
            addlog(2, U("Przerwano transfery"));
        }
        break;
    case IDM_PARENT: do_refresh(focused_pane()); break;
    case IDM_CLEARLOG: SetWindowTextA(g_log, ""); break;
    case IDM_CLEARFAILED: case IDM_QREMOVE: {
        int i;
        for (i = (int)SendMessageA(g_queue, LVM_GETITEMCOUNT, 0, 0) - 1; i >= 0; i--) {
            LVITEMA lv; memset(&lv, 0, sizeof(lv)); lv.mask = LVIF_PARAM | LVIF_STATE; lv.iItem = i; lv.stateMask = LVIS_SELECTED;
            SendMessageA(g_queue, LVM_GETITEMA, 0, (LPARAM)&lv);
            if (lv.lParam && ((qitem *)lv.lParam)->failed && (id == IDM_CLEARFAILED || (lv.state & LVIS_SELECTED))) queue_remove_row(i);
        }
        break; }
    case IDM_ABOUT:
        ui_msgbox(g_main, U(APPNAME " " APPVER "\r\n\r\nKlient plików SMB 2.0.2 / 2.1 / 3.0 / 3.0.2 / 3.1.1\r\n"
                              "dla Windows 95, 98, ME, NT 4.0, 2000 i XP.\r\n\r\n"
                              "Uwierzytelnianie NTLMv2 (SPNEGO), podpisywanie AES-CMAC / HMAC-SHA256,\r\n"
                              "szyfrowanie AES-128-CCM, integralność wstępnego uwierzytelnienia SHA-512.\r\n\r\n"
                              "Adres serwera: host, host:port, host/udział lub \\\\host\\udział.\r\n"
                              "Użytkownik: nazwa lub DOMENA\\nazwa (puste = anonimowo).\r\n"
                              "Udziały ukryte (C$, ADMIN$, nieogłaszane): Plik > Otwórz udział (Ctrl+U)\r\n"
                              "lub wpisz ścieżkę, np. /C$, w polu ścieżki zdalnej."),
                    U("O programie"), MB_OK | MB_ICONINFORMATION);
        break;
    }
}

static LRESULT CALLBACK main_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    switch (m) {
    case WM_CREATE:
        g_main = h;
        create_controls();
        return 0;
    case WM_ACTIVATE:                         /* po oknie dialogowym przywroc fokus kontrolce, nie samemu oknu */
        if (LOWORD(w) == WA_INACTIVE) { HWND f = GetFocus(); if (f && f != h && IsChild(h, f)) g_lastfocus = f; return 0; }
        if (g_lastfocus && !HIWORD(w)) SetFocus(g_lastfocus);
        return 0;
    case WM_SETFOCUS: SetFocus(g_lastfocus && IsWindowEnabled(g_lastfocus) ? g_lastfocus : g_host); return 0;
    case WM_SIZE: layout(); return 0;
    case WM_GETMINMAXINFO: {
        MINMAXINFO *mm = (MINMAXINFO *)l;
        mm->ptMinTrackSize.x = 560; mm->ptMinTrackSize.y = 400;
        return 0; }
    case WM_SETCURSOR:
        if ((HWND)w == h && LOWORD(l) == HTCLIENT && !g_drag_pane) {
            POINT pt; int s;
            GetCursorPos(&pt); ScreenToClient(h, &pt);
            s = g_drag_split ? g_drag_split : split_hit(pt.x, pt.y);
            if (s) { SetCursor(LoadCursor(NULL, s == 3 ? IDC_SIZEWE : IDC_SIZENS)); return TRUE; }
        }
        break;
    case WM_LBUTTONDOWN: {
        int s = split_hit((short)LOWORD(l), (short)HIWORD(l));
        if (s) { g_drag_split = s; SetCapture(h); }
        return 0; }
    case WM_MOUSEMOVE: {
        int x = (short)LOWORD(l), y = (short)HIWORD(l);
        if (g_drag_split) {
            RECT rc, sr; int sh;
            GetClientRect(h, &rc); GetWindowRect(g_status, &sr); sh = sr.bottom - sr.top;
            if (g_drag_split == 1) g_logH = y - g_qc_h - SPL / 2;
            else if (g_drag_split == 2) g_queueH = rc.bottom - sh - y - SPL / 2;
            else if (rc.right > 0) g_split = (x * 1000) / rc.right;
            layout();
        } else if (g_drag_pane) {
            POINT pt; HWND t; pane *d;
            pt.x = x; pt.y = y; ClientToScreen(h, &pt);
            t = WindowFromPoint(pt); d = pane_of(t);
            SetCursor(LoadCursor(NULL, (d && d != g_drag_pane) ? IDC_UPARROW : IDC_NO));
        }
        return 0; }
    case WM_LBUTTONUP:
        if (g_drag_split) { g_drag_split = 0; ReleaseCapture(); }
        else if (g_drag_pane) { POINT pt; pt.x = (short)LOWORD(l); pt.y = (short)HIWORD(l); finish_drag(pt); }
        return 0;
    case WM_CAPTURECHANGED:
        if ((HWND)l != h) { g_drag_split = 0; g_drag_pane = 0; }
        return 0;
    case WM_NOTIFYFORMAT: return ui_nt ? NFR_UNICODE : NFR_ANSI;
    case WM_MEASUREITEM: if (ui_measure((MEASUREITEMSTRUCT *)l)) return TRUE; break;
    case WM_DRAWITEM: if (ui_draw((DRAWITEMSTRUCT *)l)) return TRUE; break;
    case WM_MENUCHAR: { LRESULT r = ui_menuchar((HMENU)l, LOWORD(w)); if (r) return r; break; }
    case WM_NOTIFY: return on_notify((NMHDR *)l);
    case WM_COMMAND: on_command(LOWORD(w), HIWORD(w), (HWND)l); return 0;
    case WM_DROPFILES: on_dropfiles((HDROP)w); return 0;
    case WM_W_LOG: { char *s = (char *)l; addlog((int)w, s); mem_free(s); return 0; }
    case WM_W_BUSY:
        g_busy = (int)w;
        if (!w) set_status(1, "");
        else if (!g_connected) set_status(1, U("Pracuję..."));
        return 0;
    case WM_W_STATE: {
        char t[400];
        g_connected = (int)w;
        if (g_connected) {
            wsprintfA(t, "%s - %s", APPNAME, g_conn_desc);
        } else {
            str_ncpy(t, APPNAME, sizeof(t));
            extra_clear();
            pane_fill(&g_rp, 0, 0);
            g_rp.rpath[0] = '/'; g_rp.rpath[1] = 0;
            SetWindowTextA(g_rp.path, "");
        }
        SetWindowTextA(h, t);
        show_state();
        update_menu();
        return 0; }
    case WM_W_LIST: {
        listing *ls = (listing *)l;
        if (ls->status == ST_OK || (ls->path[0] == '/' && ls->path[1] == 0)) {
            item *arr = ls->items;
            int n = ls->n, i, cap = n;
            if (ls->path[0] == '/' && ls->path[1] == 0) {
                int k, o = 0;
                if (!g_showhidden) {      /* odfiltruj udzialy ukryte */
                    for (i = 0; i < n; i++) {
                        if (arr[i].hidden) {
                            mem_free(arr[i].name); mem_free(arr[i].wname);
                            if (arr[i].own_type) mem_free(arr[i].type);
                        } else arr[o++] = arr[i];
                    }
                    n = o;
                }
                for (k = 0; k < g_nextra; k++) {   /* dolacz udzialy otwarte recznie */
                    item *it;
                    int found = 0;
                    for (i = 0; i < n; i++) if (w_ieq(arr[i].wname, g_extra[k])) found = 1;
                    if (found) continue;
                    arr = (item *)mem_realloc(arr, (n + 1) * sizeof(item));
                    it = &arr[n++]; memset(it, 0, sizeof(*it));
                    it->kind = K_SHARE; it->hidden = 2;
                    it->wname = w_dup(g_extra[k]);
                    it->name = w2a(g_extra[k], -1);
                    it->type = (char *)U("Udział otwarty ręcznie");
                }
            } else {
                item *up;
                extra_note(ls->path);
                arr = (item *)mem_realloc(arr, (n + 1) * sizeof(item));
                cap = n + 1;
                up = &arr[n]; memset(up, 0, sizeof(*up));
                up->kind = K_UP; up->name = str_dup(".."); up->type = "";
                n++;
            }
            for (i = 0; i < n; i++) {
                item *it = &arr[i];
                if (it->kind == K_SHARE) {
                    int ic; char *ty;
                    shell_type(it->name, 1, &ic, &ty);
                    it->icon = ic;
                    if (it->hidden == 1) {
                        char b[400];
                        int has = it->type && it->type[0];
                        str_ncpy(b, U("Udział ukryty"), sizeof(b));
                        if (has) { str_ncat(b, " - ", sizeof(b)); str_ncat(b, it->type, sizeof(b)); }
                        if (it->own_type) mem_free(it->type);
                        it->type = str_dup(b); it->own_type = 1;
                    } else if (!it->type || !it->type[0]) { if (it->own_type) mem_free(it->type); it->type = (char *)U("Udział sieciowy"); it->own_type = 0; }
                } else if (it->kind == K_UP) { char *ty; shell_type("..", 1, &it->icon, &ty); }
                else shell_type(it->name, it->kind == K_DIR, &it->icon, &it->type);
            }
            (void)cap;
            w_ncpy(g_rp.rpath, ls->path, 1024);
            pane_fill(&g_rp, arr, n);
            pane_set_path_text(&g_rp);
        } else {
            pane_set_path_text(&g_rp);
        }
        mem_free(ls->path); mem_free(ls);
        return 0; }
    case WM_W_XPROG: {
        xprog *x = (xprog *)l;
        int row = queue_find((int)w);
        if (row >= 0) {
            char b[MSGBUF], d[32], tt[32], r[32];
            fmt_size_short(x->done, d);
            fmt_size_short(x->total, tt);
            fmt_size_short(x->rate, r);
            if (x->total) wsprintfA(b, "%d%%  %s / %s  (%s/s)  %s", (int)((x->done * 100) / (x->total ? x->total : 1)), d, tt, r, AU(x->file));
            else wsprintfA(b, "%s  (%s/s)  %s", d, r, AU(x->file));
            queue_text(row, 4, b);
            wsprintfA(b, U("Transfer: %s/s"), r);
            set_status(1, b);
        }
        mem_free(x);
        return 0; }
    case WM_W_XDONE: {
        char *err = (char *)l;
        int row = queue_find((int)w);
        if (row >= 0) {
            if (!err) queue_remove_row(row);
            else {
                char b[300];
                LVITEMA lv; memset(&lv, 0, sizeof(lv)); lv.mask = LVIF_PARAM; lv.iItem = row;
                wsprintfA(b, "%s %s", U("Błąd:"), err);
                queue_text(row, 4, b);
                if (SendMessageA(g_queue, LVM_GETITEMA, 0, (LPARAM)&lv) && lv.lParam) ((qitem *)lv.lParam)->failed = 1;
            }
        }
        mem_free(err);
        return 0; }
    case WM_W_ASK: {
        askinfo *a = (askinfo *)l;
        a->result = (int)DialogBoxParamA(g_inst, MAKEINTRESOURCEA(IDD_EXISTS), h, exists_proc, (LPARAM)a);
        return a->result; }
    case WM_W_RCHANGED: {
        WCHAR *p = (WCHAR *)l;
        if (g_connected && w_eq(p, g_rp.rpath)) remote_list(g_rp.rpath);
        mem_free(p);
        return 0; }
    case WM_W_LCHANGED: {
        char *p = (char *)l;
        if (!lstrcmpiA(p, g_lp.lpath)) local_load(&g_lp);
        mem_free(p);
        return 0; }
    case WM_TIMER:
        if (w == GW_TIMER) { gw_poll(); return 0; }
        break;
    case WM_CLOSE: {
        job *j;
        gw_stop();
        save_settings();
        cancel_pending();
        j = (job *)mem_alloc(sizeof(job));
        j->type = J_QUIT;
        enqueue(j);
        if (WaitForSingleObject(g_wthread, 4000) == WAIT_TIMEOUT) TerminateThread(g_wthread, 0);
        DestroyWindow(h);
        return 0; }
    case WM_DESTROY: PostQuitMessage(0); return 0;
    }
    return DefWindowProcA(h, m, w, l);
}

/* dopisuje nazwe pliku do katalogu w g_ini; ustawienia spod dawnej nazwy programu sa przejmowane */
static void ini_name(void)
{
    char old[MAX_PATH];
    str_ncpy(old, g_ini, sizeof(old)); str_ncat(old, "retro" "smb.ini", sizeof(old));
    str_ncat(g_ini, "sambzilla.ini", sizeof(g_ini));
    if (GetFileAttributesA(g_ini) == 0xFFFFFFFF) CopyFileA(old, g_ini, TRUE);
}

/* ================================================================== punkt wejscia */
static int app_main(void)
{
    WNDCLASSA wc;
    MSG msg;
    RECT wa;
    int W, H;
    DWORD tid;
    HACCEL acc;
    ACCEL ac[5];
    g_inst = GetModuleHandleA(NULL);
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOOPENFILEERRORBOX);
    InitCommonControls();
    rnd_init();
    {
        char *s;
        GetModuleFileNameA(NULL, g_ini, sizeof(g_ini));
        s = str_rchr(g_ini, '\\');
        if (s) s[1] = 0; else g_ini[0] = 0;
        ini_name();
        {   /* folder programu tylko do odczytu (CD, udzial sieciowy) -> katalog Windows */
            HANDLE fh = CreateFileA(g_ini, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                                    OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (fh == INVALID_HANDLE_VALUE) {
                UINT n = GetWindowsDirectoryA(g_ini, sizeof(g_ini) - 16);
                if (n && n < sizeof(g_ini) - 16) {
                    if (g_ini[n - 1] != '\\') str_ncat(g_ini, "\\", sizeof(g_ini));
                    ini_name();
                }
            } else CloseHandle(fh);
        }
    }
    {
        char v[8];
        GetPrivateProfileStringA("Options", "Language", "en", v, sizeof(v), g_ini);
        g_lang = (v[0] | 32) == 'p' ? LANG_PL : LANG_EN;
    }
    ui_setup(g_inst);
    if (!smb_net_init()) { ui_msgbox(NULL, U("Nie można zainicjować Winsock (wsock32.dll)."), APPNAME, MB_ICONERROR); return 1; }
    g_logH = GetPrivateProfileIntA("Window", "LogHeight", 96, g_ini);
    g_queueH = GetPrivateProfileIntA("Window", "QueueHeight", 120, g_ini);
    g_split = GetPrivateProfileIntA("Window", "Split", 500, g_ini);
    g_ow_mode = GetPrivateProfileIntA("Options", "Overwrite", IDM_OW_ASK, g_ini);
    if (g_ow_mode < IDM_OW_ASK || g_ow_mode > IDM_OW_RESUME) g_ow_mode = IDM_OW_ASK;
    g_smb3only = GetPrivateProfileIntA("Options", "Smb3Only", 0, g_ini);
    g_showhidden = GetPrivateProfileIntA("Options", "ShowHidden", 1, g_ini);

    InitializeCriticalSection(&g_jcs);
    g_wevent = CreateEventA(NULL, FALSE, FALSE, NULL);
    smb_init(&g_conn);
    g_conn.log = conn_log;
    g_conn.cancel = &g_cancel;

    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = main_proc;
    wc.hInstance = g_inst;
    wc.hIcon = LoadIconA(g_inst, MAKEINTRESOURCEA(IDI_APP));
    wc.hCursor = LoadCursor(NULL, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
    wc.lpszClassName = "SambZillaMain";
    RegisterClassA(&wc);

    SystemParametersInfoA(SPI_GETWORKAREA, 0, &wa, 0);
    W = GetPrivateProfileIntA("Window", "Width", 800, g_ini);
    H = GetPrivateProfileIntA("Window", "Height", 580, g_ini);
    if (W > wa.right - wa.left) W = wa.right - wa.left;
    if (H > wa.bottom - wa.top) H = wa.bottom - wa.top;
    if (W < 560) W = 560;
    if (H < 400) H = 400;
    g_wthread = CreateThread(NULL, 0, worker, NULL, 0, &tid);
    CreateWindowExA(WS_EX_ACCEPTFILES, "SambZillaMain", APPNAME, WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
                    wa.left + (wa.right - wa.left - W) / 2, wa.top + (wa.bottom - wa.top - H) / 2, W, H,
                    NULL, NULL, g_inst, NULL);
    if (!g_main) return 1;
    ShowWindow(g_main, SW_SHOWNORMAL);
    UpdateWindow(g_main);
    addlog(0, U(APPNAME " " APPVER " gotowy. Wpisz adres serwera i kliknij Połącz."));
    SetFocus(g_host);

    ac[0].fVirt = FVIRTKEY | FCONTROL; ac[0].key = 'L'; ac[0].cmd = IDM_FOCUSHOST;
    ac[1].fVirt = FVIRTKEY; ac[1].key = VK_ESCAPE; ac[1].cmd = IDM_CANCEL;
    ac[2].fVirt = FVIRTKEY; ac[2].key = VK_F5; ac[2].cmd = IDM_PARENT;
    ac[3].fVirt = FVIRTKEY | FCONTROL; ac[3].key = 'S'; ac[3].cmd = IDM_SITES;
    ac[4].fVirt = FVIRTKEY | FCONTROL; ac[4].key = 'U'; ac[4].cmd = IDM_OPENSHARE;
    acc = CreateAcceleratorTableA(ac, 5);

    while (GetMessageA(&msg, NULL, 0, 0) > 0) {
        /* podczas edycji nazwy w liscie nie przechwytuj klawiszy */
        HWND f = GetFocus();
        int editing = f && (GetParent(f) == g_lp.list || GetParent(f) == g_rp.list);
        if (!editing) {
            if (TranslateAcceleratorA(g_main, acc, &msg)) continue;
            if (IsDialogMessageA(g_main, &msg)) continue;
        }
        TranslateMessage(&msg);
        DispatchMessageA(&msg);
    }
    return 0;
}

void __stdcall WinMainCRTStartup(void)
{
    ExitProcess((UINT)app_main());
}
