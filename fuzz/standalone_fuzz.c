/*
 * standalone_fuzz.c - dependency-free mutation fuzzer for builds without
 * clang/libFuzzer. Usage: standalone_fuzz <dp|ovm|policy> <corpus_dir> <iters>
 * Deterministic PRNG; exits nonzero on invariant violation (from targets).
 */
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <dirent.h>

int oc_fuzz_dp(const uint8_t *data, size_t size);
int oc_fuzz_ovm(const uint8_t *data, size_t size);
int oc_fuzz_policy(const uint8_t *data, size_t size);

static uint64_t rng = 0x243F6A8885A308D3ull;
static uint32_t rnd(void) {
    rng ^= rng << 13;
    rng ^= rng >> 7;
    rng ^= rng << 17;
    return (uint32_t)(rng >> 11);
}

#define MAX_SEED 16
#define MAX_CORPUS 4096

int main(int argc, char **argv) {
    if (argc < 4) {
        fprintf(stderr, "usage: %s <dp|ovm|policy> <corpus_dir> <iters>\n", argv[0]);
        return 2;
    }
    const char *target = argv[1], *dir = argv[2];
    long iters = atol(argv[3]);

    int (*fn)(const uint8_t *, size_t) = NULL;
    if (!strcmp(target, "dp")) fn = oc_fuzz_dp;
    else if (!strcmp(target, "ovm")) fn = oc_fuzz_ovm;
    else if (!strcmp(target, "policy")) fn = oc_fuzz_policy;
    else { fprintf(stderr, "unknown target %s\n", target); return 2; }

    static uint8_t seeds[MAX_SEED][MAX_CORPUS];
    static size_t seed_len[MAX_SEED];
    int nseeds = 0;
    DIR *d = opendir(dir);
    if (d) {
        struct dirent *ent;
        while ((ent = readdir(d)) && nseeds < MAX_SEED) {
            if (ent->d_name[0] == '.') continue;
            char path[512];
            snprintf(path, sizeof path, "%s/%s", dir, ent->d_name);
            FILE *f = fopen(path, "rb");
            if (!f) continue;
            nseeds += fread(seeds[nseeds], 1, MAX_CORPUS, f) > 0;
            fclose(f);
        }
        closedir(d);
    }
    if (!nseeds) {
        seeds[0][0] = 0x41;
        seed_len[0] = 1;
        nseeds = 1;
        fprintf(stderr, "no seeds in %s; using empty seed\n", dir);
    }

    static uint8_t buf[MAX_CORPUS];
    long violations = 0;
    for (long i = 0; i < iters; i++) {
        int s = (int)(rnd() % (unsigned)nseeds);
        size_t n = seed_len[s];
        memcpy(buf, seeds[s], n);
        unsigned m = rnd() % 4 + 1;
        for (unsigned k = 0; k < m && n; k++) {
            switch (rnd() % 4) {
            case 0: buf[rnd() % n] ^= (uint8_t)(1u << (rnd() % 8)); break;   /* bit flip */
            case 1: buf[rnd() % n] = (uint8_t)rnd(); break;                  /* byte set */
            case 2: if (n < MAX_CORPUS) { buf[n] = (uint8_t)rnd(); n++; } break;
            case 3: n = n > 1 ? rnd() % n : n; break;                        /* truncate */
            }
        }
        if (fn(buf, n)) {
            violations++;
            fprintf(stderr, "INVARIANT VIOLATION at iter %ld (seed %d, len %zu)\n", i, s, n);
            if (violations > 5) break;
        }
    }
    printf("standalone_fuzz[%s]: %ld iters, %ld violations, %d seeds\n",
           target, iters, violations, nseeds);
    return violations ? 1 : 0;
}
