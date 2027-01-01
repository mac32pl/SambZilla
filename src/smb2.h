/* smb2.h - klient SMB 2.0.2 / 2.1 / 3.0 / 3.0.2 / 3.1.1 przez TCP 445 */
#ifndef SMB2_H
#define SMB2_H
#include "rt.h"
#include <winsock.h>
#include "crypto.h"

/* NTSTATUS */
#define ST_OK                       0x00000000
#define ST_PENDING                  0x00000103
#define ST_BUFFER_OVERFLOW          0x80000005
#define ST_NO_MORE_FILES            0x80000006
#define ST_MORE_PROCESSING          0xC0000016
#define ST_END_OF_FILE              0xC0000011
#define ST_ACCESS_DENIED            0xC0000022
#define ST_OBJECT_NAME_NOT_FOUND    0xC0000034
#define ST_OBJECT_NAME_COLLISION    0xC0000035
#define ST_OBJECT_PATH_NOT_FOUND    0xC000003A
#define ST_LOGON_FAILURE            0xC000006D
#define ST_BAD_NETWORK_NAME         0xC00000CC
/* bledy lokalne (nie-NTSTATUS) */
#define SMBE_NET       0xE0000001   /* blad gniazda / rozlaczenie */
#define SMBE_PROTO     0xE0000002   /* nieprawidlowa odpowiedz */
#define SMBE_CRYPTO    0xE0000003   /* blad deszyfrowania/podpisu */
#define SMBE_CANCEL    0xE0000004
#define SMBE_NOTSUP    0xE0000005
#define SMBE_RESOLVE   0xE0000006

/* dostep / opcje CREATE */
#define FA_READ_DATA        0x00000001
#define FA_WRITE_DATA       0x00000002
#define FA_APPEND_DATA      0x00000004
#define FA_READ_EA          0x00000008
#define FA_WRITE_EA         0x00000010
#define FA_READ_ATTRIBUTES  0x00000080
#define FA_WRITE_ATTRIBUTES 0x00000100
#define FA_DELETE           0x00010000
#define FA_READ_CONTROL     0x00020000
#define FA_SYNCHRONIZE      0x00100000
#define FA_GENERIC_READ     0x00120089
#define FA_GENERIC_WRITE    0x00120116
#define FA_MAXIMUM_ALLOWED  0x02000000

#define SHARE_ALL           0x00000007
#define DISP_OPEN           1
#define DISP_CREATE         2
#define DISP_OPEN_IF        3
#define DISP_OVERWRITE_IF   5
#define OPT_DIRECTORY       0x00000001
#define OPT_NON_DIRECTORY   0x00000040
#define OPT_DELETE_ON_CLOSE 0x00001000

#define ATTR_READONLY  0x01
#define ATTR_HIDDEN    0x02
#define ATTR_SYSTEM    0x04
#define ATTR_DIRECTORY 0x10
#define ATTR_ARCHIVE   0x20
#define ATTR_NORMAL    0x80

typedef struct smb_fileinfo {
    u64 ctime, atime, mtime, chtime, size, alloc;
    u32 attr;
} smb_fileinfo;

typedef void (*smb_log_fn)(void *ud, int level, const char *msg);   /* level: 0 status, 1 blad, 2 szczegoly */
typedef int  (*smb_dir_fn)(void *ud, const WCHAR *name, u32 nlen, const smb_fileinfo *fi);
typedef int  (*smb_share_fn)(void *ud, const WCHAR *name, u32 type, const WCHAR *remark);

typedef struct smb_tree { WCHAR name[96]; u32 tid; u32 flags; int encrypt; } smb_tree;

typedef struct smb_conn {
    SOCKET s;
    int connected;
    WCHAR host[256];
    u16 dialect;
    u16 server_secmode;
    u32 server_caps;
    u32 max_read, max_write, max_trans;
    u16 cipher;                     /* 0 brak, 1 AES-128-CCM */
    u64 msg_id;
    u64 sess_id;
    u16 sess_flags;
    u8  sess_key[16];
    u8  preauth[64];
    aes128_ctx sign_aes, enc_aes, dec_aes;
    u8  sign_key[16];
    int signing, encrypt_all, can_encrypt;
    u8  nonce_prefix[3];
    u64 nonce_ctr;
    u8 *sbuf; u32 ssize;
    u8 *rbuf; u32 rsize;
    u8 *resp; u32 resp_len;         /* ostatnia odpowiedz (naglowek SMB2) */
    u32 timeout_ms;
    smb_tree trees[16]; int ntrees;
    smb_log_fn log; void *log_ud;
    volatile LONG *cancel;
    char server_domain[128];
    u32 create_action;              /* z ostatniego CREATE: 0 zastapiono, 1 otwarto, 2 utworzono, 3 nadpisano */
} smb_conn;

typedef struct smb_opts {
    const char *host;
    u16 port;
    const char *user, *domain, *pass;
    int require_encryption;
    int min_dialect;                /* np. 0x0300 aby wymusic SMB3 */
} smb_opts;

int  smb_net_init(void);
void smb_init(smb_conn *c);
u32  smb_connect(smb_conn *c, const smb_opts *o);
void smb_disconnect(smb_conn *c);

u32 smb_tree_connect(smb_conn *c, const WCHAR *share, u32 *tid);
u32 smb_create(smb_conn *c, u32 tid, const WCHAR *path, u32 access, u32 share, u32 disp, u32 opts, u32 attrs,
               u8 fid[16], smb_fileinfo *fi);
u32 smb_close(smb_conn *c, u32 tid, const u8 fid[16]);
u32 smb_read(smb_conn *c, u32 tid, const u8 fid[16], u64 off, u32 len, u8 *buf, u32 *got);
u32 smb_write(smb_conn *c, u32 tid, const u8 fid[16], u64 off, const u8 *buf, u32 len, u32 *wrote);
u32 smb_set_info(smb_conn *c, u32 tid, const u8 fid[16], u8 cls, const void *buf, u32 len);
u32 smb_query_dir(smb_conn *c, u32 tid, const WCHAR *path, smb_dir_fn cb, void *ud);
u32 smb_stat(smb_conn *c, u32 tid, const WCHAR *path, smb_fileinfo *fi);
u32 smb_mkdir(smb_conn *c, u32 tid, const WCHAR *path);
u32 smb_delete(smb_conn *c, u32 tid, const WCHAR *path, int isdir);
u32 smb_rename(smb_conn *c, u32 tid, const WCHAR *from, const WCHAR *to, int replace);
u32 smb_set_times(smb_conn *c, u32 tid, const u8 fid[16], u64 mtime);
u32 smb_enum_shares(smb_conn *c, smb_share_fn cb, void *ud);
u32 smb_query_file(smb_conn *c, u32 tid, const u8 fid[16], smb_fileinfo *fi);
u32 smb_query_fs(smb_conn *c, u32 tid, u64 *total_units, u64 *free_units, u32 *sec_per_unit, u32 *bytes_per_sec);
u32 smb_set_basic(smb_conn *c, u32 tid, const u8 fid[16], u64 ctime, u64 atime, u64 mtime, u32 attr); /* 0 = bez zmian */
u32 smb_set_eof(smb_conn *c, u32 tid, const u8 fid[16], u64 size);
u32 smb_chunk(smb_conn *c);        /* rozmiar bloku R/W */

const char *smb_strerror(u32 st);   /* tekst w UTF-8 (przepuscic przez U()) */
const char *smb_dialect_name(u16 d);

#endif
