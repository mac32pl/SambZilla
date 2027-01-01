/* test_crypto.c - wektory testowe (RFC 1320/1321/4231/4493, FIPS 180/197, SP800-38C, MS-NLMP 4.2.4) */
#include "../src/crypto.h"
#include "../src/auth.h"

static HANDLE out;
static int fails;
static void say(const char *s) { DWORD w; WriteFile(out, s, str_len(s), &w, NULL); }

static int unhex(const char *h, u8 *o)
{
    int n = 0;
    while (h[0] && h[1]) {
        int a = h[0] <= '9' ? h[0] - '0' : (h[0] | 32) - 'a' + 10;
        int b = h[1] <= '9' ? h[1] - '0' : (h[1] | 32) - 'a' + 10;
        o[n++] = (u8)(a * 16 + b);
        h += 2;
    }
    return n;
}
static void check(const char *name, const u8 *got, u32 n, const char *exp)
{
    char hx[300];
    fmt_hex(got, n, hx);
    if (lstrcmpiA(hx, exp) == 0) { say("OK   "); say(name); say("\r\n"); }
    else { fails++; say("FAIL "); say(name); say("\r\n  got "); say(hx); say("\r\n  exp "); say(exp); say("\r\n"); }
}

int main(void)
{
    u8 o[64], k[64], d[256], t[16];
    int n, kn;
    aes128_ctx a;
    out = GetStdHandle(STD_OUTPUT_HANDLE);

    md4("abc", 3, o); check("MD4 abc", o, 16, "a448017aaf21d8525fc10ae87aa6729d");
    md4("", 0, o); check("MD4 empty", o, 16, "31d6cfe0d16ae931b73c59d7e0c089c0");
    { md5_ctx c; md5_init(&c); md5_update(&c, "abc", 3); md5_final(&c, o); check("MD5 abc", o, 16, "900150983cd24fb0d6963f7d28e17f72"); }
    { md5_ctx c; md5_init(&c); md5_update(&c, "12345678901234567890123456789012345678901234567890123456789012345678901234567890", 80);
      md5_final(&c, o); check("MD5 80", o, 16, "57edf4a22be3c955ac49da2e2107b67a"); }
    memset(k, 0x0b, 16); hmac_md5(k, 16, "Hi There", 8, o); check("HMAC-MD5", o, 16, "9294727a3638bb1c13f48ef8158bfc9d");
    { sha256_ctx c; sha256_init(&c); sha256_update(&c, "abc", 3); sha256_final(&c, o);
      check("SHA256 abc", o, 32, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"); }
    { sha256_ctx c; sha256_init(&c); sha256_update(&c, "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", 56); sha256_final(&c, o);
      check("SHA256 56", o, 32, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"); }
    { hmac_sha256_ctx c; memset(k, 0x0b, 20); hmac_sha256_init(&c, k, 20); hmac_sha256_update(&c, "Hi There", 8); hmac_sha256_final(&c, o);
      check("HMAC-SHA256", o, 32, "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"); }
    { sha512_ctx c; sha512_init(&c); sha512_update(&c, "abc", 3); sha512_final(&c, o);
      check("SHA512 abc", o, 64, "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"); }
    { sha512_ctx c; sha512_init(&c);
      sha512_update(&c, "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu", 112);
      sha512_final(&c, o);
      check("SHA512 112", o, 64, "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909"); }

    unhex("000102030405060708090a0b0c0d0e0f", k); aes128_setkey(&a, k);
    unhex("00112233445566778899aabbccddeeff", d); aes128_encrypt(&a, d, o);
    check("AES-128 FIPS197", o, 16, "69c4e0d86a7b0430d8cdb78070b4c55a");

    unhex("2b7e151628aed2a6abf7158809cf4f3c", k); aes128_setkey(&a, k);
    aes_cmac(&a, d, 0, o); check("CMAC len0", o, 16, "bb1d6929e95937287fa37d129b756746");
    n = unhex("6bc1bee22e409f96e93d7e117393172a", d); aes_cmac(&a, d, n, o); check("CMAC len16", o, 16, "070a16b46b4d4144f79bdd9dd04a287c");
    n = unhex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411", d);
    aes_cmac(&a, d, n, o); check("CMAC len40", o, 16, "dfa66747de9ae63030ca32611497c827");
    n = unhex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710", d);
    aes_cmac(&a, d, n, o); check("CMAC len64", o, 16, "51f0bebf7e3b9d92fc49741779363cfe");

    /* SP800-38C przyklady 1 i 2 */
    {
        u8 nonce[16], aad[32];
        int nl, al;
        unhex("404142434445464748494a4b4c4d4e4f", k); aes128_setkey(&a, k);
        nl = unhex("10111213141516", nonce); al = unhex("0001020304050607", aad); n = unhex("20212223", d);
        aes_ccm_encrypt(&a, nonce, nl, aad, al, d, n, t, 4);
        memcpy(d + n, t, 4); check("CCM ex1", d, n + 4, "7162015b4dac255d");
        if (aes_ccm_decrypt(&a, nonce, nl, aad, al, d, n, t, 4) != 0) { fails++; say("FAIL CCM ex1 decrypt\r\n"); }
        else check("CCM ex1 dec", d, n, "20212223");
        nl = unhex("1011121314151617", nonce); al = unhex("000102030405060708090a0b0c0d0e0f", aad);
        n = unhex("202122232425262728292a2b2c2d2e2f", d);
        aes_ccm_encrypt(&a, nonce, nl, aad, al, d, n, t, 6);
        memcpy(d + n, t, 6); check("CCM ex2", d, n + 6, "d2a1f0e051ea5f62081a7792073d593d1fc64fbfaccd");
        nl = unhex("101112131415161718191a1b", nonce); al = unhex("000102030405060708090a0b0c0d0e0f10111213", aad);
        n = unhex("202122232425262728292a2b2c2d2e2f3031323334353637", d);
        aes_ccm_encrypt(&a, nonce, nl, aad, al, d, n, t, 8);
        memcpy(d + n, t, 8); check("CCM ex3", d, n + 8, "e3b201a9f5b71a7a9b1ceaeccd97e70b6176aad9a4428aa5484392fbc1b09951");
        d[0] ^= 1;
        if (aes_ccm_decrypt(&a, nonce, nl, aad, al, d, n, t, 8) == 0) { fails++; say("FAIL CCM tamper not detected\r\n"); }
        else say("OK   CCM tamper detected\r\n");
    }

    /* MS-NLMP 4.2.4 NTLMv2 */
    {
        u8 h[16], proof[16], skey[16];
        u8 temp[128];
        int tl = 0;
        static const u8 sc[8] = { 0x01,0x23,0x45,0x67,0x89,0xab,0xcd,0xef };
        ntowfv2("Password", "User", "Domain", h);
        check("NTOWFv2", h, 16, "0c868a403bfd7a93a3001ef22ef02e3f");
        kn = unhex("01010000000000000000000000000000aaaaaaaaaaaaaaaa00000000"
                   "02000c0044006f006d00610069006e0001000c0053006500720076006500720000000000"
                   "00000000", temp);
        tl = kn;
        {
            hmac_md5_ctx c;
            hmac_md5_init(&c, h, 16); hmac_md5_update(&c, sc, 8); hmac_md5_update(&c, temp, tl); hmac_md5_final(&c, proof);
        }
        check("NTProofStr", proof, 16, "68cd0ab851e51c96aabc927bebef6a1c");
        hmac_md5(h, 16, proof, 16, skey);
        check("SessionBaseKey", skey, 16, "8de40ccadbc14a82f15cb0ad0de95ca3");
    }
    /* RC4 (RFC 6229, klucz 0102030405, pierwsze 16 bajtow strumienia) */
    unhex("0102030405", k); memset(d, 0, 16); rc4(k, 5, d, 16); check("RC4", d, 16, "b2396305f03dc027ccc3524a0a1118a8");

    rnd_bytes(o, 16);
    say(fails ? "\r\nNIEPOWODZENIA!\r\n" : "\r\nWszystkie testy OK\r\n");
    ExitProcess(fails ? 1 : 0);
}
