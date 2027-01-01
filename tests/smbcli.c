/* smbcli.c - test integracyjny rdzenia SMB (budowany ze zwyklym CRT, tylko do testow)
 * smbcli host port user pass share [-e] [-d 0x0300]
 */
#include "../src/smb2.h"
#include <stdio.h>
#include <stdlib.h>

static void lg(void *ud, int lvl, const char *m) { char b[512]; (void)ud; utf8_to_acp(m, b, sizeof(b)); printf("  [%s] %s\n", lvl == 1 ? "ERR" : "log", b); }
static int fails;
#define CHECK(what, st) do { u32 _s = (st); if (_s != ST_OK) { fails++; { char _b[256]; utf8_to_acp(smb_strerror(_s), _b, 256); printf("FAIL %s: %s (0x%08X)\n", what, _b, _s); }; } else printf("OK   %s\n", what); } while (0)

static int share_cb(void *ud, const WCHAR *name, u32 type, const WCHAR *rem)
{
    char *a = w2a(name, -1), *r = w2a(rem, -1);
    (void)ud;
    printf("     udzial: %-16s typ=0x%08X  %s\n", a, type, r);
    mem_free(a); mem_free(r);
    return 0;
}
static int nfiles;
static int dir_cb(void *ud, const WCHAR *name, u32 nlen, const smb_fileinfo *fi)
{
    char *a = w2a(name, nlen), sz[32];
    (void)ud;
    fmt_size(fi->size, sz);
    printf("     %s %-24s %12s\n", (fi->attr & ATTR_DIRECTORY) ? "<DIR>" : "     ", a, sz);
    mem_free(a);
    nfiles++;
    return 0;
}

int main(int argc, char **argv)
{
    smb_conn c;
    smb_opts o;
    u32 tid, st, i, got, w, total = 300000 + 123;
    u8 fid[16], *data, *back;
    WCHAR *share;
    int a;
    smb_fileinfo fi;
    if (argc < 6) { printf("smbcli host port user pass share [-e] [-d 0x0300]\n"); return 2; }
    memset(&o, 0, sizeof(o));
    o.host = argv[1]; o.port = (u16)atoi(argv[2]); o.user = argv[3]; o.pass = argv[4]; o.domain = "";
    for (a = 6; a < argc; a++) {
        if (!strcmp(argv[a], "-e")) o.require_encryption = 1;
        else if (!strcmp(argv[a], "-d") && a + 1 < argc) o.min_dialect = (int)strtol(argv[++a], 0, 16);
        else if (!strcmp(argv[a], "-D") && a + 1 < argc) o.domain = argv[++a];
    }
    share = a2w(argv[5]);
    smb_net_init();
    rnd_init();
    smb_init(&c);
    c.log = lg;
    st = smb_connect(&c, &o);
    CHECK("connect", st);
    if (st) return 1;
    printf("     dialekt=%s signing=%d encrypt_all=%d\n", smb_dialect_name(c.dialect), c.signing, c.encrypt_all);
    CHECK("enum shares", smb_enum_shares(&c, share_cb, 0));
    st = smb_tree_connect(&c, share, &tid);
    CHECK("tree connect", st);
    if (st) return 1;
    smb_delete(&c, tid, L"rsmb_test\\big.bin", 0);
    smb_delete(&c, tid, L"rsmb_test\\big2.bin", 0);
    smb_delete(&c, tid, L"rsmb_test", 1);
    CHECK("mkdir", smb_mkdir(&c, tid, L"rsmb_test"));
    CHECK("mkdir (duplikat -> oczekiwany blad)", smb_mkdir(&c, tid, L"rsmb_test") == ST_OBJECT_NAME_COLLISION ? ST_OK : SMBE_PROTO);

    data = (u8 *)malloc(total); back = (u8 *)malloc(total);
    for (i = 0; i < total; i++) data[i] = (u8)(i * 7 + (i >> 9));
    st = smb_create(&c, tid, L"rsmb_test/big.bin", FA_GENERIC_WRITE, SHARE_ALL, DISP_OVERWRITE_IF, OPT_NON_DIRECTORY, ATTR_NORMAL, fid, 0);
    CHECK("create for write", st);
    for (i = 0; i < total && st == ST_OK; i += w) {
        u32 n = total - i; if (n > smb_chunk(&c)) n = smb_chunk(&c);
        st = smb_write(&c, tid, fid, i, data + i, n, &w);
        if (st == ST_OK && w == 0) st = SMBE_PROTO;
    }
    CHECK("write 300 KB", st);
    CHECK("set mtime", smb_set_times(&c, tid, fid, 0x01D0000000000000ULL));
    CHECK("close", smb_close(&c, tid, fid));
    CHECK("stat", smb_stat(&c, tid, L"rsmb_test\\big.bin", &fi));
    printf("     rozmiar=%u mtime_ok=%d\n", (u32)fi.size, fi.mtime == 0x01D0000000000000ULL);
    if (fi.size != total) { fails++; printf("FAIL rozmiar\n"); }

    st = smb_create(&c, tid, L"rsmb_test\\big.bin", FA_GENERIC_READ, SHARE_ALL, DISP_OPEN, OPT_NON_DIRECTORY, 0, fid, 0);
    CHECK("open for read", st);
    for (i = 0; st == ST_OK;) {
        st = smb_read(&c, tid, fid, i, smb_chunk(&c), back + i, &got);
        if (st == ST_END_OF_FILE) { st = ST_OK; break; }
        if (st == ST_OK && !got) break;
        i += got;
        if (i >= total) break;
    }
    CHECK("read back", st);
    smb_close(&c, tid, fid);
    if (i != total || memcmp(data, back, total)) { fails++; printf("FAIL dane niezgodne (%u bajtow)\n", i); }
    else printf("OK   dane zgodne\n");

    CHECK("rename", smb_rename(&c, tid, L"rsmb_test\\big.bin", L"rsmb_test\\big2.bin", 0));
    nfiles = 0;
    CHECK("list dir", smb_query_dir(&c, tid, L"rsmb_test", dir_cb, 0));
    if (nfiles != 1) { fails++; printf("FAIL liczba plikow %d\n", nfiles); }
    nfiles = 0;
    CHECK("list root", smb_query_dir(&c, tid, L"", dir_cb, 0));
    { u32 s2 = smb_delete(&c, tid, L"rsmb_test", 1); printf("     rmdir niepusty -> 0x%08X\n", s2); if (s2 == ST_OK) { fails++; printf("FAIL niepusty katalog usuniety?\n"); } }
    CHECK("delete file", smb_delete(&c, tid, L"rsmb_test\\big2.bin", 0));
    CHECK("rmdir", smb_delete(&c, tid, L"rsmb_test", 1));
    CHECK("bad share -> oczekiwany blad", smb_tree_connect(&c, L"nie_ma_takiego", &tid) == ST_BAD_NETWORK_NAME ? ST_OK : SMBE_PROTO);
    smb_disconnect(&c);
    printf(fails ? "\n%d NIEPOWODZEN\n" : "\nWszystko OK\n", fails);
    return fails ? 1 : 0;
}
