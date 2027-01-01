/* gwtest.c - uruchamia bramke SMB1->SMB3 w konsoli (zwykly CRT, tylko do testow)
 * gwtest host port user pass listen_ip listen_port seconds [-e] [-t]
 */
#include "../src/gw.h"
#include "../src/smb2.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void lg(int lvl, const char *m)
{
    char b[700];
    utf8_to_acp(m, b, sizeof(b));
    printf("[%s] %s\n", lvl == 1 ? "ERR" : lvl == 2 ? "dbg" : "log", b);
    fflush(stdout);
}

int main(int argc, char **argv)
{
    gw_opts o;
    int e, secs;
    if (argc < 8) { printf("gwtest host port user pass listen_ip listen_port seconds [-e] [-t]\n"); return 2; }
    smb_net_init();
    memset(&o, 0, sizeof(o));
    o.host = argv[1]; o.port = (u16)atoi(argv[2]); o.user = argv[3]; o.pass = argv[4];
    o.bind_ip = argv[5]; o.listen_port = (u16)atoi(argv[6]);
    { int i; for (i = 8; i < argc; i++) { if (!strcmp(argv[i], "-e")) o.enc = 1; if (!strcmp(argv[i], "-t")) o.trace = 1; } }
    secs = atoi(argv[7]);
    e = gw_start(&o, lg);
    if (e) { printf("gw_start: blad %d\n", e); return 1; }
    printf("bramka na %s:%s przez %d s\n", argv[5], argv[6], secs);
    fflush(stdout);
    { int k; for (k = 0; k < secs * 5; k++) { Sleep(200); gw_poll(); } }
    gw_stop();
    gw_poll();
    printf("koniec\n");
    return 0;
}
