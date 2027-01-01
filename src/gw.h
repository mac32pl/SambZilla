/* gw.h - lokalna bramka SMB1 -> SMB2/3: pozwala zamontowac udzial SMB3 jako dysk sieciowy Windows */
#ifndef GW_H
#define GW_H
#include "rt.h"

typedef void (*gw_log_fn)(int level, const char *utf8);    /* 0 status, 1 blad, 2 szczegoly */

typedef struct gw_opts {
    const char *host;
    u16 port;
    const char *user, *domain, *pass;
    int enc, smb3only;
    const char *bind_ip;        /* domyslnie 127.0.0.1 */
    u16 listen_port;            /* domyslnie 139 */
    int trace;                  /* loguj kazda komende SMB1 (diagnostyka) */
} gw_opts;

/* 0 = dziala; inaczej kod bledu Winsock (np. port 139 zajety) */
int  gw_start(const gw_opts *o, gw_log_fn log);
void gw_stop(void);
int  gw_running(void);
/* przekazuje zalegle wpisy dziennika do funkcji log; wolac z watku okna (np. z WM_TIMER) */
void gw_poll(void);

#endif
