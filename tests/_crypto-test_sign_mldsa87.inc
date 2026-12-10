/* Shared sign series, following test_sign_nistp384_series. */
struct mldsa87_test {
    const char *name;
    long long pkbytes, skbytes, sigbytes;
    int raw;
    int (*keypair)(unsigned char *, unsigned char *);
    int (*sign)(unsigned char *, long long *, const unsigned char *, long long,
                const unsigned char *);
    int (*open)(unsigned char *, long long *, const unsigned char *, long long,
                const unsigned char *);
    const char *checksums[4]; /* boundary, small, big, overlap */
};

static void mldsa87_signing_seed(const unsigned char *seed) {
    knownrandombytes_clear();
    memcpy(knownrandombytes_g, seed, sizeof knownrandombytes_g);
}

static void test_sign_mldsa87_series(const struct mldsa87_test *a,
                                     long long offset, long long loops,
                                     long long maxtest,
                                     const long long *lengths,
                                     const char *expected_checksum) {
    long long plen = a->pkbytes, slen = a->skbytes;
    long long cmax = maxtest + a->sigbytes;
    /* Raw open uses the full signed message length for scratch space. */
    long long tmax = a->raw ? cmax : maxtest;
    void *p_storage = callocplus(plen);
    void *s_storage = callocplus(slen);
    void *m_storage = callocplus(maxtest);
    void *c_storage = callocplus(cmax);
    void *t_storage = callocplus(tmax);
    void *p2_storage = callocplus(plen);
    void *s2_storage = callocplus(slen);
    void *m2_storage = callocplus(maxtest);
    void *c2_storage = callocplus(cmax);
    void *t2_storage = callocplus(tmax);

    unsigned char *p = (unsigned char *) aligned(p_storage, plen) + offset;
    unsigned char *s = (unsigned char *) aligned(s_storage, slen) + offset;
    unsigned char *m = (unsigned char *) aligned(m_storage, maxtest) + offset;
    unsigned char *c = (unsigned char *) aligned(c_storage, cmax) + offset;
    unsigned char *t = (unsigned char *) aligned(t_storage, tmax) + offset;
    unsigned char *p2 = (unsigned char *) aligned(p2_storage, plen) + offset;
    unsigned char *s2 = (unsigned char *) aligned(s2_storage, slen) + offset;
    unsigned char *m2 = (unsigned char *) aligned(m2_storage, maxtest) + offset;
    unsigned char *c2 = (unsigned char *) aligned(c2_storage, cmax) + offset;
    unsigned char *t2 = (unsigned char *) aligned(t2_storage, tmax) + offset;

    checksum_clear();
    for (long long loop = 0; loop < loops; ++loop) {
        long long mlen =
            lengths ? lengths[loop] : (long long) (myrandom() % (maxtest + 1));
        long long expected_clen = mlen + a->sigbytes;
        long long capacity = a->raw ? expected_clen : mlen;
        long long clen = -1, tlen = -1;

        output_prepare(p2, p, plen);
        output_prepare(s2, s, slen);
        int result = a->keypair(p, s);
        public(&result, sizeof result);
        if (result) {
            fail("%s keypair failed\n", a->name);
            break;
        }
        public(p, plen);
        public(s, slen);
        checksum(p, plen);
        checksum(s, slen);
        output_compare(p2, p, plen, "ML-DSA keypair");
        output_compare(s2, s, slen, "ML-DSA keypair");

        output_prepare(c2, c, expected_clen);
        input_prepare(m2, m, mlen);
        memcpy(s2, s, slen);
        double_canary(s2, s, slen);
        /* Replay the same randomness for both layouts at fixed lengths. */
        unsigned char seed[sizeof knownrandombytes_g];
        if (lengths) {
            testvector(seed, sizeof seed);
            mldsa87_signing_seed(seed);
        }
        secret(m, mlen);
        secret(s, slen);
        result = a->sign(c, &clen, m, mlen, s);
        public(&result, sizeof result);
        public(s, slen);
        public(m, mlen);
        if (result || clen != expected_clen) {
            fail("%s signing failed for length %lld\n", a->name, mlen);
            break;
        }
        public(c, clen);
        checksum(c, clen);
        input_compare(m2, m, mlen, "ML-DSA sign");
        input_compare(s2, s, slen, "ML-DSA sign");
        output_compare(c2, c, clen, "ML-DSA sign");

        output_prepare(t2, t, capacity);
        memcpy(c2, c, clen);
        double_canary(c2, c, clen);
        memcpy(p2, p, plen);
        double_canary(p2, p, plen);
        if (a->open(t, &tlen, c, clen, p) != 0 || tlen != mlen ||
            memcmp(t, m2, mlen)) {
            fail("%s round trip failed for length %lld\n", a->name, mlen);
            break;
        }
        checksum(t, tlen);
        input_compare(c2, c, clen, "ML-DSA open");
        input_compare(p2, p, plen, "ML-DSA open");
        output_compare(t2, t, capacity, "ML-DSA open");

        tlen = -1;
        if (a->open(c2, &tlen, c2, clen, p) != 0 || tlen != mlen ||
            memcmp(c2, m2, mlen))
            fail("%s in-place open failed for length %lld\n", a->name, mlen);
        if (!a->raw && memcmp(c2 + mlen, c + mlen, clen - mlen))
            fail("%s in-place open overwrote the tail for length %lld\n",
                 a->name, mlen);
        output_compare(c, c2, clen, "ML-DSA in-place open");
        input_compare(p2, p, plen, "ML-DSA in-place open");

        size_t changed = myrandom() % clen;
        c[changed] ^= 1;
        memcpy(c2, c, clen);
        tlen = -1;
        if (a->open(t, &tlen, c, clen, p) != -1 || tlen != 0)
            fail("%s accepted modified input for length %lld\n", a->name, mlen);
        input_compare(c2, c, clen, "ML-DSA failed open");
        input_compare(p2, p, plen, "ML-DSA failed open");
        output_compare(t2, t, capacity, "ML-DSA failed open");

        c[changed] ^= 1;
        /* No leftover bytes may match the expected output by accident. */
        for (long long i = mlen; i < clen; ++i) c2[i] = ~c[i];
        double_canary(c, c2, expected_clen);
        if (lengths) mldsa87_signing_seed(seed);
        memcpy(c2, m2, mlen);
        secret(c2, mlen);
        secret(s, slen);
        clen = -1;
        result = a->sign(c2, &clen, c2, mlen, s);
        public(&result, sizeof result);
        public(s, slen);
        if (result || clen != expected_clen) {
            fail("%s in-place signing failed for length %lld\n", a->name, mlen);
            break;
        }
        public(c2, clen);
        input_compare(s2, s, slen, "ML-DSA in-place sign");
        output_compare(c, c2, clen, "ML-DSA in-place sign");
        if (lengths && memcmp(c, c2, clen))
            fail("%s in-place signing differs for length %lld\n", a->name,
                 mlen);
        memcpy(c, c2, clen);
        output_prepare(t2, t, capacity);
        tlen = -1;
        if (a->open(t, &tlen, c2, clen, p) != 0 || tlen != mlen ||
            memcmp(t, m2, mlen))
            fail("%s in-place signature mismatch for length %lld\n", a->name,
                 mlen);
        input_compare(c, c2, clen, "ML-DSA open after in-place sign");
        input_compare(p2, p, plen, "ML-DSA open after in-place sign");
        output_compare(t2, t, capacity, "ML-DSA open after in-place sign");
    }
    checksum_expected(expected_checksum);
    knownrandombytes_clear();
    free(t2_storage);
    free(c2_storage);
    free(m2_storage);
    free(s2_storage);
    free(p2_storage);
    free(t_storage);
    free(c_storage);
    free(m_storage);
    free(s_storage);
    free(p_storage);
}

static void test_sign_mldsa87_impl(const struct mldsa87_test *a,
                                   long long offset) {
    /* Include SHAKE256's 136-byte rate with the 64-byte raw prefix. */
    static const long long lengths[] = {
        0, 1, 2, 3, 15, 16, 17, 31, 32, 33, 47, 48, 49,
        63, 64, 65, 71, 72, 73, 111, 112, 113, 127, 128, 129,
        135, 136, 137, 255, 256, 257, 511, 512, 513,
        1023, 1024, 1025, 4095, 4096
    };
    /* In-place message moves start overlapping above one signature. */
    const long long n = a->sigbytes;
    const long long overlap[] = {n - 1, n, n + 1, 2 * n, 2 * n + 1};

    test_sign_mldsa87_series(a, offset, sizeof lengths / sizeof lengths[0],
                             4096, lengths, a->checksums[0]);
    test_sign_mldsa87_series(a, offset, sizeof overlap / sizeof overlap[0],
                             2 * n + 1, overlap, a->checksums[3]);
    test_sign_mldsa87_series(a, offset, 8, 128, NULL, a->checksums[1]);
    if (!valgrind)
        test_sign_mldsa87_series(a, offset, 64, 4096, NULL, a->checksums[2]);
}

static void test_sign_mldsa87(const char *name, void (*impl)(long long)) {
    if (targeto && strcmp(targeto, "sign")) return;
    if (targetp && strcmp(targetp, name)) return;
    for (long long offset = 0; offset < 2; ++offset) {
        if (targetoffset && atol(targetoffset) != offset) continue;
        if (offset && valgrind) break;
        printf("sign_%s offset %lld\n", name, offset);
        forked(impl, offset);
    }
}
