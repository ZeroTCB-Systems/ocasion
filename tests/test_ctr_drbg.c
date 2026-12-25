#include <stdio.h>
#include <string.h>
#include "aes256.h"
#include "ctr_drbg.h"

static int fails = 0;
static void check(int c, const char *m){ if(!c){fails++;printf("FAIL: %s\\n",m);} }

int main(void) {
    /* KAT-ish: deterministic output differs for different entropy */
    uint8_t ent1[32], ent2[32];
    for (int i=0;i<32;i++){ ent1[i]=(uint8_t)i; ent2[i]=(uint8_t)(i+1); }
    oc_ctr_drbg_t d1, d2;
    oc_ctr_drbg_init(&d1, ent1, 32, NULL, 0, NULL, 0);
    oc_ctr_drbg_init(&d2, ent2, 32, NULL, 0, NULL, 0);
    uint8_t o1[64], o2[64];
    oc_ctr_drbg_generate(&d1, o1, 64, NULL, 0);
    oc_ctr_drbg_generate(&d2, o2, 64, NULL, 0);
    check(memcmp(o1,o2,64)!=0, "different entropy -> different output");
    /* determinism: same input -> same output */
    oc_ctr_drbg_t d3;
    oc_ctr_drbg_init(&d3, ent1, 32, NULL, 0, NULL, 0);
    uint8_t o3[64];
    oc_ctr_drbg_generate(&d3, o3, 64, NULL, 0);
    check(memcmp(o1,o3,64)==0, "same entropy -> same output");
    /* AES block sanity: encrypt a known vector (not all zero) */
    oc_aes256_ctx_t c;
    uint8_t key[32]; memset(key,0,32); key[0]=1;
    oc_aes256_init(&c, key);
    uint8_t in[16], out[16]; memset(in,0,16); in[0]=2;
    oc_aes256_encrypt_block(&c, in, out);
    int nz=0; for(int i=0;i<16;i++) if(out[i]) nz=1;
    check(nz, "aes encrypt produces nonzero");
    printf("ctr_drbg tests: %s\\n", fails?"FAIL":"PASS");
    return fails;
}