/* auth.h - NTLMSSP (NTLMv2) opakowane w SPNEGO */
#ifndef AUTH_H
#define AUTH_H
#include "rt.h"

void ntowfv2(const char *pass, const char *user, const char *domain, u8 out[16]);

typedef struct ntlm_state {
    char user[128], domain[128], pass[128];
    int anonymous;
    u8 *nego; u32 nego_len;           /* wyslana wiadomosc NEGOTIATE */
    u8 session_key[16];
    int have_key;
    char server_domain[128];          /* z TargetInfo, do logow */
} ntlm_state;

/* pierwszy token SPNEGO (NegTokenInit z NTLMSSP NEGOTIATE) */
u8 *auth_first(ntlm_state *st, u32 *len);
/* odpowiedz na wyzwanie serwera (blob SPNEGO lub surowe NTLMSSP); NULL = blad */
u8 *auth_second(ntlm_state *st, const u8 *blob, u32 blen, u32 *len);
void auth_free(ntlm_state *st);

#endif
