/*
 * Written by Matt Caswell for the OpenSSL project.
 */
/* ====================================================================
 * Copyright (c) 1998-2015 The OpenSSL Project.  All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 *
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 *
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in
 *    the documentation and/or other materials provided with the
 *    distribution.
 *
 * 3. All advertising materials mentioning features or use of this
 *    software must display the following acknowledgment:
 *    "This product includes software developed by the OpenSSL Project
 *    for use in the OpenSSL Toolkit. (http://www.openssl.org/)"
 *
 * 4. The names "OpenSSL Toolkit" and "OpenSSL Project" must not be used to
 *    endorse or promote products derived from this software without
 *    prior written permission. For written permission, please contact
 *    openssl-core@openssl.org.
 *
 * 5. Products derived from this software may not be called "OpenSSL"
 *    nor may "OpenSSL" appear in their names without prior written
 *    permission of the OpenSSL Project.
 *
 * 6. Redistributions of any form whatsoever must retain the following
 *    acknowledgment:
 *    "This product includes software developed by the OpenSSL Project
 *    for use in the OpenSSL Toolkit (http://www.openssl.org/)"
 *
 * THIS SOFTWARE IS PROVIDED BY THE OpenSSL PROJECT ``AS IS'' AND ANY
 * EXPRESSED OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR
 * PURPOSE ARE DISCLAIMED.  IN NO EVENT SHALL THE OpenSSL PROJECT OR
 * ITS CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
 * SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
 * NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
 * LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT,
 * STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED
 * OF THE POSSIBILITY OF SUCH DAMAGE.
 * ====================================================================
 *
 * This product includes cryptographic software written by Eric Young
 * (eay@cryptsoft.com).  This product includes software written by Tim
 * Hudson (tjh@cryptsoft.com).
 *
 */

#include <stdio.h>
#include <string.h>
#include <openssl/crypto.h>
#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/evp.h>
#ifndef OPENSSL_NO_RSA
# include <openssl/rsa.h>
#endif
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <openssl/pem.h>
#include <openssl/err.h>

static STACK_OF(X509) *load_certs_from_file(const char *filename)
{
    STACK_OF(X509) *certs;
    BIO *bio;
    X509 *x;

    bio = BIO_new_file(filename, "r");

    if (bio == NULL) {
        return NULL;
    }

    certs = sk_X509_new_null();
    if (certs == NULL) {
        BIO_free(bio);
        return NULL;
    }

    ERR_set_mark();
    do {
        x = PEM_read_bio_X509(bio, NULL, 0, NULL);
        if (x != NULL && !sk_X509_push(certs, x)) {
            sk_X509_pop_free(certs, X509_free);
            BIO_free(bio);
            return NULL;
        } else if (x == NULL) {
            /*
             * We probably just ran out of certs, so ignore any errors
             * generated
             */
            ERR_pop_to_mark();
        }
    } while (x != NULL);

    BIO_free(bio);

    return certs;
}

/*
 * Test for CVE-2015-1793 (Alternate Chains Certificate Forgery)
 *
 * Chain is as follows:
 *
 * rootCA (self-signed)
 *   |
 * interCA
 *   |
 * subinterCA       subinterCA (self-signed)
 *   |                   |
 * leaf ------------------
 *   |
 * bad
 *
 * rootCA, interCA, subinterCA, subinterCA (ss) all have CA=TRUE
 * leaf and bad have CA=FALSE
 *
 * subinterCA and subinterCA (ss) have the same subject name and keys
 *
 * interCA (but not rootCA) and subinterCA (ss) are in the trusted store
 * (roots.pem)
 * leaf and subinterCA are in the untrusted list (untrusted.pem)
 * bad is the certificate being verified (bad.pem)
 *
 * Versions vulnerable to CVE-2015-1793 will fail to detect that leaf has
 * CA=FALSE, and will therefore incorrectly verify bad
 *
 */
static int test_alt_chains_cert_forgery(void)
{
    int ret = 0;
    int i;
    X509 *x = NULL;
    STACK_OF(X509) *untrusted = NULL;
    BIO *bio = NULL;
    X509_STORE_CTX *sctx = NULL;
    X509_STORE *store = NULL;
    X509_LOOKUP *lookup = NULL;

    store = X509_STORE_new();
    if (store == NULL)
        goto err;

    lookup = X509_STORE_add_lookup(store, X509_LOOKUP_file());
    if (lookup == NULL)
        goto err;
    if(!X509_LOOKUP_load_file(lookup, "certs/roots.pem", X509_FILETYPE_PEM))
        goto err;

    untrusted = load_certs_from_file("certs/untrusted.pem");

    if ((bio = BIO_new_file("certs/bad.pem", "r")) == NULL)
        goto err;

    if((x = PEM_read_bio_X509(bio, NULL, 0, NULL)) == NULL)
        goto err;

    sctx = X509_STORE_CTX_new();
    if (sctx == NULL)
        goto err;

    if (!X509_STORE_CTX_init(sctx, store, x, untrusted))
        goto err;

    i = X509_verify_cert(sctx);

    if(i == 0 && X509_STORE_CTX_get_error(sctx) == X509_V_ERR_INVALID_CA) {
        /* This is the result we were expecting: Test passed */
        ret = 1;
    }
 err:
    X509_STORE_CTX_free(sctx);
    X509_free(x);
    BIO_free(bio);
    sk_X509_pop_free(untrusted, X509_free);
    X509_STORE_free(store);
    if (ret != 1)
        ERR_print_errors_fp(stderr);
    return ret;
}

static int x509_ex_idx = -1;
static int tagged_freed = 0;

static void tagged_free_cb(void *parent, void *ptr, CRYPTO_EX_DATA *ad,
                           int idx, long argl, void *argp)
{
    (void)parent;
    (void)ad;
    (void)idx;
    (void)argl;
    if (ptr != NULL && argp != NULL)
        (*(int *)argp)++;
}

static BIO *build_append_pem_bio(int mode)
{
    static const char malformed[] = "-----BEGIN CERTIFICATE-----\n"
                                    "MAA=\n"
                                    "-----END CERTIFICATE-----\n";
    BIO *mem = NULL;
    BIO *in = NULL;
    char buf[4096];
    int n;

    mem = BIO_new(BIO_s_mem());
    if (mem == NULL)
        return NULL;
    if (mode != 0) {
        in = BIO_new_file("certs/roots.pem", "r");
        if (in == NULL)
            goto err;
        while ((n = BIO_read(in, buf, sizeof(buf))) > 0) {
            if (BIO_write(mem, buf, n) != n)
                goto err;
        }
        BIO_free(in);
        in = NULL;
    }
    if (mode != 2 && BIO_puts(mem, malformed) <= 0)
        goto err;
    return mem;

 err:
    BIO_free(in);
    BIO_free(mem);
    return NULL;
}

/*
 * ALSYUNDAWY-CVE-2026-107493:
 * Verify PEM_X509_INFO_read_bio() preserves caller-supplied stack entries
 * and pops/frees only newly added entries when appending fails.
 */
static int test_pem_x509_info_read_bio_append(void)
{
    int mode;

    if (x509_ex_idx < 0) {
        x509_ex_idx = X509_get_ex_new_index(0, &tagged_freed, NULL, NULL,
                                            tagged_free_cb);
        if (x509_ex_idx < 0)
            return 0;
    }

    for (mode = 0; mode < 3; mode++) {
        BIO *in = NULL;
        BIO *mem = NULL;
        STACK_OF(X509_INFO) *sk = NULL;
        STACK_OF(X509_INFO) *ret = NULL;
        X509 *held = NULL;
        int i, n0, tagged = 0, ok = 0;

        tagged_freed = 0;
        in = BIO_new_file("certs/roots.pem", "r");
        if (in == NULL)
            goto case_err;
        sk = PEM_X509_INFO_read_bio(in, NULL, NULL, "");
        if (sk == NULL)
            goto case_err;
        n0 = sk_X509_INFO_num(sk);
        if (n0 <= 0)
            goto case_err;

        for (i = 0; i < n0; i++) {
            X509_INFO *it = sk_X509_INFO_value(sk, i);
            if (it->x509 != NULL) {
                held = it->x509;
                CRYPTO_add(&held->references, 1, CRYPTO_LOCK_X509);
                if (!X509_set_ex_data(held, x509_ex_idx, held))
                    goto case_err;
                tagged = 1;
                break;
            }
        }
        if (!tagged)
            goto case_err;

        mem = build_append_pem_bio(mode);
        if (mem == NULL)
            goto case_err;

        ret = PEM_X509_INFO_read_bio(mem, sk, NULL, "");
        if (mode == 2) {
            if (ret != sk || sk_X509_INFO_num(sk) != 2 * n0)
                goto case_err;
        } else {
            if (ret != NULL || sk_X509_INFO_num(sk) != n0)
                goto case_err;
            ERR_clear_error();
        }

        X509_free(held);
        held = NULL;
        if (tagged_freed != 0)
            goto case_err;

        sk_X509_INFO_pop_free(sk, X509_INFO_free);
        sk = NULL;
        if (tagged_freed != 1)
            goto case_err;
        ok = 1;

     case_err:
        X509_free(held);
        sk_X509_INFO_pop_free(sk, X509_INFO_free);
        BIO_free(in);
        BIO_free(mem);
        if (!ok)
            return 0;
    }

    return 1;
}

#ifndef OPENSSL_NO_RSA
static X509_NAME *make_simple_name(const char *cn)
{
    X509_NAME *nm = X509_NAME_new();
    if (nm == NULL)
        return NULL;
    if (!X509_NAME_add_entry_by_txt(nm, "CN", MBSTRING_ASC,
                                    (const unsigned char *)cn, -1, -1, 0)) {
        X509_NAME_free(nm);
        return NULL;
    }
    return nm;
}

static DIST_POINT *make_relative_dp(const char *frag_cn)
{
    DIST_POINT *dp = DIST_POINT_new();
    X509_NAME_ENTRY *ne = NULL;

    if (dp == NULL)
        return NULL;
    dp->distpoint = DIST_POINT_NAME_new();
    if (dp->distpoint == NULL)
        goto err;
    dp->distpoint->type = 1;
    dp->distpoint->name.relativename = sk_X509_NAME_ENTRY_new_null();
    if (dp->distpoint->name.relativename == NULL)
        goto err;
    ne = X509_NAME_ENTRY_create_by_txt(NULL, "OU", MBSTRING_ASC,
                                       (const unsigned char *)frag_cn, -1);
    if (ne == NULL)
        goto err;
    if (!sk_X509_NAME_ENTRY_push(dp->distpoint->name.relativename, ne)) {
        X509_NAME_ENTRY_free(ne);
        goto err;
    }
    return dp;

 err:
    DIST_POINT_free(dp);
    return NULL;
}

static X509 *reencode_x509(X509 *in)
{
    unsigned char *der = NULL;
    const unsigned char *p;
    X509 *out = NULL;
    int len = i2d_X509(in, &der);
    if (len <= 0)
        return NULL;
    p = der;
    out = d2i_X509(NULL, &p, len);
    OPENSSL_free(der);
    return out;
}

static X509_CRL *make_crl_with_idp(X509_NAME *issuer, EVP_PKEY *pkey,
                                   const char *rel_ou, long crl_num)
{
    X509_CRL *crl = NULL, *dec = NULL;
    ISSUING_DIST_POINT *idp = NULL;
    ASN1_INTEGER *num = NULL;
    ASN1_TIME *tm = NULL;
    X509_NAME_ENTRY *ne = NULL;
    unsigned char *der = NULL;
    const unsigned char *p;
    int len;

    crl = X509_CRL_new();
    if (crl == NULL || !X509_CRL_set_version(crl, 1))
        goto err;
    if (!X509_CRL_set_issuer_name(crl, issuer))
        goto err;
    tm = X509_gmtime_adj(NULL, -60);
    if (tm == NULL || !X509_CRL_set_lastUpdate(crl, tm))
        goto err;
    ASN1_TIME_free(tm);
    tm = X509_gmtime_adj(NULL, 3600);
    if (tm == NULL || !X509_CRL_set_nextUpdate(crl, tm))
        goto err;
    ASN1_TIME_free(tm);
    tm = NULL;

    num = ASN1_INTEGER_new();
    if (num == NULL || !ASN1_INTEGER_set(num, crl_num))
        goto err;
    if (!X509_CRL_add1_ext_i2d(crl, NID_crl_number, num, 0, 0))
        goto err;

    idp = ISSUING_DIST_POINT_new();
    if (idp == NULL || (idp->distpoint = DIST_POINT_NAME_new()) == NULL)
        goto err;
    idp->distpoint->type = 1;
    idp->distpoint->name.relativename = sk_X509_NAME_ENTRY_new_null();
    if (idp->distpoint->name.relativename == NULL)
        goto err;
    ne = X509_NAME_ENTRY_create_by_txt(NULL, "OU", MBSTRING_ASC,
                                       (const unsigned char *)rel_ou, -1);
    if (ne == NULL)
        goto err;
    if (!sk_X509_NAME_ENTRY_push(idp->distpoint->name.relativename, ne)) {
        X509_NAME_ENTRY_free(ne);
        goto err;
    }
    if (!X509_CRL_add1_ext_i2d(crl, NID_issuing_distribution_point, idp, 1, 0))
        goto err;

    if (X509_CRL_sign(crl, pkey, EVP_sha256()) <= 0)
        goto err;
    len = i2d_X509_CRL(crl, &der);
    if (len <= 0)
        goto err;
    p = der;
    dec = d2i_X509_CRL(NULL, &p, len);

 err:
    OPENSSL_free(der);
    ISSUING_DIST_POINT_free(idp);
    ASN1_INTEGER_free(num);
    ASN1_TIME_free(tm);
    X509_CRL_free(crl);
    return dec;
}

static X509 *make_leaf_with_rel_dps(X509_NAME *issuer, X509_NAME *subj,
                                    EVP_PKEY *pkey, EVP_PKEY *ca_pkey,
                                    int count, const char *match_ou)
{
    X509 *leaf = NULL, *dec = NULL;
    STACK_OF(DIST_POINT) *crldp = NULL;
    int i;

    leaf = X509_new();
    if (leaf == NULL || !X509_set_version(leaf, 2))
        goto err;
    if (!ASN1_INTEGER_set(X509_get_serialNumber(leaf), 42))
        goto err;
    if (!X509_set_issuer_name(leaf, issuer)
        || !X509_set_subject_name(leaf, subj))
        goto err;
    if (X509_gmtime_adj(X509_get_notBefore(leaf), -60) == NULL
        || X509_gmtime_adj(X509_get_notAfter(leaf), 3600) == NULL)
        goto err;
    if (!X509_set_pubkey(leaf, pkey))
        goto err;

    crldp = sk_DIST_POINT_new_null();
    if (crldp == NULL)
        goto err;
    for (i = 0; i < count; i++) {
        char buf[32];
        DIST_POINT *dp;
        if (i == count - 1 && match_ou != NULL) {
            dp = make_relative_dp(match_ou);
        } else {
            BIO_snprintf(buf, sizeof(buf), "DP-%d", i);
            dp = make_relative_dp(buf);
        }
        if (dp == NULL || !sk_DIST_POINT_push(crldp, dp)) {
            DIST_POINT_free(dp);
            goto err;
        }
    }
    if (!X509_add1_ext_i2d(leaf, NID_crl_distribution_points, crldp, 0, 0))
        goto err;
    if (X509_sign(leaf, ca_pkey, EVP_sha256()) <= 0)
        goto err;

    dec = reencode_x509(leaf);

 err:
    sk_DIST_POINT_pop_free(crldp, DIST_POINT_free);
    X509_free(leaf);
    return dec;
}

/*
 * ALSYUNDAWY-CVE-2026-35189 / ALSYUNDAWY-CVE-2026-121482:
 * Verify relative CRLDPs match CRLs without mutating X509->crldp->dpname
 * and reject certificates exceeding MAX_DP_NAMES (16) relative DPs.
 */
static int test_crl_crldp_relative_names(void)
{
    int ret = 0, i;
    BIGNUM *e = NULL;
    RSA *rsa = NULL;
    EVP_PKEY *pkey = NULL;
    X509_NAME *ca_name = NULL, *leaf_name = NULL;
    X509 *ca_raw = NULL, *ca = NULL, *leaf_ok = NULL, *leaf_many = NULL;
    BASIC_CONSTRAINTS *bc = NULL;
    X509_CRL *crl_other = NULL, *crl_match = NULL;
    X509_STORE *store = NULL;
    X509_STORE_CTX *ctx = NULL;

    e = BN_new();
    rsa = RSA_new();
    pkey = EVP_PKEY_new();
    if (e == NULL || rsa == NULL || pkey == NULL || !BN_set_word(e, RSA_F4))
        goto err;
    if (!RSA_generate_key_ex(rsa, 2048, e, NULL))
        goto err;
    if (!EVP_PKEY_assign_RSA(pkey, rsa))
        goto err;
    rsa = NULL;

    ca_name = make_simple_name("Test Relative CRLDP CA");
    leaf_name = make_simple_name("Test Relative CRLDP Leaf");
    if (ca_name == NULL || leaf_name == NULL)
        goto err;

    ca_raw = X509_new();
    bc = BASIC_CONSTRAINTS_new();
    if (ca_raw == NULL || bc == NULL || !X509_set_version(ca_raw, 2))
        goto err;
    bc->ca = 1;
    if (!ASN1_INTEGER_set(X509_get_serialNumber(ca_raw), 1)
        || !X509_set_issuer_name(ca_raw, ca_name)
        || !X509_set_subject_name(ca_raw, ca_name)
        || X509_gmtime_adj(X509_get_notBefore(ca_raw), -60) == NULL
        || X509_gmtime_adj(X509_get_notAfter(ca_raw), 3600) == NULL
        || !X509_set_pubkey(ca_raw, pkey)
        || !X509_add1_ext_i2d(ca_raw, NID_basic_constraints, bc, 1, 0)
        || X509_sign(ca_raw, pkey, EVP_sha256()) <= 0)
        goto err;
    ca = reencode_x509(ca_raw);
    if (ca == NULL)
        goto err;

    crl_other = make_crl_with_idp(ca_name, pkey, "MismatchOU", 1);
    crl_match = make_crl_with_idp(ca_name, pkey, "MatchOU", 2);
    leaf_ok = make_leaf_with_rel_dps(ca_name, leaf_name, pkey, pkey,
                                     3, "MatchOU");
    leaf_many = make_leaf_with_rel_dps(ca_name, leaf_name, pkey, pkey,
                                       17, "MatchOU");
    if (crl_other == NULL || crl_match == NULL
        || leaf_ok == NULL || leaf_many == NULL)
        goto err;

    store = X509_STORE_new();
    if (store == NULL
        || !X509_STORE_add_cert(store, ca)
        || !X509_STORE_add_crl(store, crl_other)
        || !X509_STORE_add_crl(store, crl_match))
        goto err;
    X509_STORE_set_flags(store, X509_V_FLAG_CRL_CHECK);

    ctx = X509_STORE_CTX_new();
    if (ctx == NULL || !X509_STORE_CTX_init(ctx, store, leaf_ok, NULL))
        goto err;
    if (X509_verify_cert(ctx) != 1)
        goto err;
    for (i = 0; i < sk_DIST_POINT_num(leaf_ok->crldp); i++) {
        DIST_POINT *dp = sk_DIST_POINT_value(leaf_ok->crldp, i);
        if (dp->distpoint != NULL && dp->distpoint->dpname != NULL)
            goto err;
    }
    X509_STORE_CTX_free(ctx);
    ctx = NULL;

    ctx = X509_STORE_CTX_new();
    if (ctx == NULL || !X509_STORE_CTX_init(ctx, store, leaf_many, NULL))
        goto err;
    if (X509_verify_cert(ctx) != 0)
        goto err;
    if (X509_STORE_CTX_get_error(ctx) != X509_V_ERR_INVALID_EXTENSION)
        goto err;
    ERR_clear_error();

    ret = 1;

 err:
    X509_STORE_CTX_free(ctx);
    X509_STORE_free(store);
    X509_CRL_free(crl_other);
    X509_CRL_free(crl_match);
    X509_free(leaf_ok);
    X509_free(leaf_many);
    X509_free(ca);
    X509_free(ca_raw);
    BASIC_CONSTRAINTS_free(bc);
    X509_NAME_free(ca_name);
    X509_NAME_free(leaf_name);
    EVP_PKEY_free(pkey);
    RSA_free(rsa);
    BN_free(e);
    return ret;
}
#else
static int test_crl_crldp_relative_names(void)
{
    return 1;
}
#endif

int main(void)
{
    CRYPTO_malloc_debug_init();
    CRYPTO_set_mem_debug_options(V_CRYPTO_MDEBUG_ALL);
    CRYPTO_mem_ctrl(CRYPTO_MEM_CHECK_ON);

    ERR_load_crypto_strings();
    OpenSSL_add_all_digests();

    if (!test_alt_chains_cert_forgery()) {
        fprintf(stderr, "Test alt chains cert forgery failed\n");
        return 1;
    }
    if (!test_pem_x509_info_read_bio_append()) {
        fprintf(stderr, "Test PEM_X509_INFO_read_bio append failed\n");
        return 1;
    }
    if (!test_crl_crldp_relative_names()) {
        fprintf(stderr, "Test relative CRLDP verification failed\n");
        return 1;
    }

    EVP_cleanup();
    CRYPTO_cleanup_all_ex_data();
    ERR_remove_thread_state(NULL);
    ERR_free_strings();
    CRYPTO_mem_leaks_fp(stderr);

    printf("PASS\n");
    return 0;
}
