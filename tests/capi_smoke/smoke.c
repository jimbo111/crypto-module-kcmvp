/*
 * C smoke test for libcrypto_module.so (built with `--features capi`).
 *
 *   capi_smoke OK        power-on must succeed, then one round trip per service family
 *   capi_smoke <CODE>    power-on must fail with CM_ERR_SERVICE and cm_last_error() == CODE,
 *                        the engine must be latched in CM_STATE_ERROR_CRITICAL and refuse service
 *
 * Exit status 0 = the expectation held. Compiled by tests/capi.rs and scripts/check_capi.sh
 * with -std=c99 -Wall -Wextra -Werror -pedantic, so it also checks that the header is valid C.
 */
#include <stdio.h>
#include <string.h>

#include "crypto_module.h"

#define CHECK(cond)                                                             \
    do {                                                                        \
        if (!(cond)) {                                                          \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);     \
            return 1;                                                           \
        }                                                                       \
    } while (0)

static const char *last_error(CmEngine *e, char *buf, size_t cap) {
    size_t n = 0;
    if (cm_last_error(e, buf, cap, &n) != CM_OK) {
        return "<cm_last_error failed>";
    }
    return buf;
}

static const uint8_t *bytes(const char *s) { return (const uint8_t *)s; }

static int services(CmEngine *e) {
    static const uint8_t key32[32] = {1,  2,  3,  4,  5,  6,  7,  8,  9,  10, 11, 12, 13, 14, 15, 16,
                                      17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32};
    static const uint8_t iv16[16] = {9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9};
    static const uint8_t msg[] = "hello from C";
    const size_t msg_len = sizeof msg - 1;
    uint8_t ct[64], pt[64], pkg[64];
    size_t n = 0, m = 0;

    /* block cipher: AES-256-CBC-PKCS7, and HIGHT-CTR with a DRBG counter */
    CHECK(cm_cipher(e, CM_ALG_AES, CM_MODE_CBC_PKCS7, CM_ENCRYPT, 0, key32, 32, iv16, 16, msg, msg_len, ct,
                    sizeof ct, &n) == CM_OK);
    CHECK(n == 16);
    CHECK(cm_cipher(e, CM_ALG_AES, CM_MODE_CBC_PKCS7, CM_DECRYPT, 0, key32, 32, iv16, 16, ct, n, pt, sizeof pt,
                    &m) == CM_OK);
    CHECK(m == msg_len && memcmp(pt, msg, msg_len) == 0);
    CHECK(cm_hight_ctr_encrypt(e, key32, 16, msg, msg_len, pkg, sizeof pkg, &n) == CM_OK);
    CHECK(n == msg_len + CM_HIGHT_CTR_OVERHEAD);
    CHECK(cm_cipher(e, CM_ALG_HIGHT, CM_MODE_CTR, CM_DECRYPT, 0, key32, 16, pkg, 8, pkg + 8, msg_len, pt,
                    sizeof pt, &m) == CM_OK);
    CHECK(m == msg_len && memcmp(pt, msg, msg_len) == 0);

    /* AEAD: AES-256-GCM with an imported key, tamper rejection, ARIA-GCM */
    {
        CmAesKey *k = NULL;
        CHECK(cm_aes256_key_import(e, key32, 32, &k) == CM_OK && k != NULL);
        CHECK(cm_aes256_gcm_encrypt(e, k, msg, msg_len, pkg, sizeof pkg, &n) == CM_OK);
        CHECK(n == msg_len + CM_GCM_OVERHEAD);
        CHECK(cm_aes256_gcm_decrypt(e, k, pkg, n, pt, sizeof pt, &m) == CM_OK);
        CHECK(m == msg_len && memcmp(pt, msg, msg_len) == 0);
        pkg[n - 1] ^= 1;
        memset(pt, 0xAA, sizeof pt);
        CHECK(cm_aes256_gcm_decrypt(e, k, pkg, n, pt, sizeof pt, &m) == CM_ERR_SERVICE);
        CHECK(m == 0 && pt[0] == 0 && pt[sizeof pt - 1] == 0);
        CHECK(cm_aes256_key_free(k) == CM_OK);
        CHECK(cm_aes256_key_free(k) == CM_ERR_INVALID_HANDLE);
        CHECK(cm_gcm_encrypt(e, CM_ALG_ARIA, key32, 24, msg, msg_len, pkg, sizeof pkg, &n) == CM_OK);
        CHECK(cm_gcm_decrypt(e, CM_ALG_ARIA, key32, 24, pkg, n, pt, sizeof pt, &m) == CM_OK);
        CHECK(m == msg_len && memcmp(pt, msg, msg_len) == 0);
    }

    /* KDF */
    {
        uint8_t a[32], b[32];
        CHECK(cm_kdf_derive(e, key32, 32, bytes("label"), 5, bytes("ctx"), 3, a, 32) == CM_OK);
        CHECK(cm_kdf_derive(e, key32, 32, bytes("label"), 5, bytes("ctx"), 3, b, 32) == CM_OK);
        CHECK(memcmp(a, b, 32) == 0);
    }

    /* ECDSA P-256 */
    {
        uint8_t sig[CM_ECDSA_P256_SIGNATURE_LEN], pub[CM_P256_PUBLIC_LEN];
        int32_t valid = -1;
        CHECK(cm_ecdsa_p256_sign(e, key32, 32, msg, msg_len, sig, sizeof sig, &n, pub, sizeof pub, &m) == CM_OK);
        CHECK(n == 64 && m == 64);
        CHECK(cm_ecdsa_p256_verify(e, pub, 64, msg, msg_len, sig, 64, &valid) == CM_OK && valid == 1);
        sig[5] ^= 1;
        CHECK(cm_ecdsa_p256_verify(e, pub, 64, msg, msg_len, sig, 64, &valid) == CM_OK && valid == 0);
    }

    /* ECDH P-256: both sides derive the same key from opaque secrets */
    {
        CmEcdhP256Key *ka = NULL, *kb = NULL;
        CmSharedSecret *za = NULL, *zb = NULL;
        uint8_t pa[CM_P256_PUBLIC_LEN], pb[CM_P256_PUBLIC_LEN], da[32], db[32];
        CHECK(cm_ecdh_p256_keygen(e, &ka, pa, sizeof pa, &n) == CM_OK && n == 64);
        CHECK(cm_ecdh_p256_keygen(e, &kb, pb, sizeof pb, &n) == CM_OK);
        CHECK(cm_ecdh_p256_validate_public_key(e, pb, 64) == CM_OK);
        CHECK(cm_ecdh_p256_agree(e, ka, pb, 64, &za) == CM_OK);
        CHECK(cm_ecdh_p256_agree(e, kb, pa, 64, &zb) == CM_OK);
        CHECK(cm_shared_secret_derive(e, za, bytes("l"), 1, bytes("c"), 1, da, 32) == CM_OK);
        CHECK(cm_shared_secret_derive(e, zb, bytes("l"), 1, bytes("c"), 1, db, 32) == CM_OK);
        CHECK(memcmp(da, db, 32) == 0);
        /* a handle of the wrong kind is rejected, not dereferenced */
        CHECK(cm_shared_secret_derive(e, (CmSharedSecret *)ka, bytes("l"), 1, bytes("c"), 1, da, 32) ==
              CM_ERR_INVALID_HANDLE);
        CHECK(cm_shared_secret_free(za) == CM_OK && cm_shared_secret_free(zb) == CM_OK);
        /* key wrapping: export ka encrypted, drop it, restore it, same agreement */
        {
            CmAesKey *kek = NULL;
            CmEcdhP256Key *restored = NULL;
            uint8_t blob[CM_P256_WRAPPED_KEY_LEN], dr[32];
            CHECK(cm_aes256_key_import(e, key32, 32, &kek) == CM_OK);
            CHECK(cm_ecdh_p256_key_wrap(e, kek, ka, pa, 64, NULL, 0, &n) == CM_ERR_BUFFER_TOO_SMALL);
            CHECK(n == CM_P256_WRAPPED_KEY_LEN && n == CM_KEY_WRAP_OVERHEAD + CM_P256_PRIVATE_LEN);
            /* the public key must be the pair of the private key */
            CHECK(cm_ecdh_p256_key_wrap(e, kek, ka, pb, 64, blob, sizeof blob, &n) == CM_ERR_SERVICE && n == 0);
            CHECK(cm_ecdh_p256_key_wrap(e, kek, ka, pa, 64, blob, sizeof blob, &n) == CM_OK && n == sizeof blob);
            CHECK(cm_ecdh_p256_key_free(ka) == CM_OK);
            ka = NULL;
            CHECK(cm_ecdh_p256_key_unwrap(e, kek, blob, n, pb, 64, &restored) == CM_ERR_SERVICE); /* wrong public key */
            CHECK(restored == NULL);
            CHECK(cm_ecdh_p256_key_unwrap(e, kek, blob, n, pa, 64, &restored) == CM_OK && restored != NULL);
            CHECK(cm_ecdh_p256_agree(e, restored, pb, 64, &za) == CM_OK);
            CHECK(cm_shared_secret_derive(e, za, bytes("l"), 1, bytes("c"), 1, dr, 32) == CM_OK);
            CHECK(memcmp(dr, db, 32) == 0);
            blob[20] ^= 1;
            CHECK(cm_ecdh_p256_key_unwrap(e, kek, blob, n, pa, 64, &ka) == CM_ERR_SERVICE && ka == NULL);
            CHECK(cm_shared_secret_free(za) == CM_OK && cm_ecdh_p256_key_free(restored) == CM_OK);
            CHECK(cm_aes256_key_free(kek) == CM_OK);
        }
        CHECK(cm_ecdh_p256_key_free(ka) == CM_OK && cm_ecdh_p256_key_free(kb) == CM_OK);
    }

    /* hybrid KEX */
    {
        static uint8_t pub[CM_HYBRID_PUBLIC_KEY_LEN], tr[CM_HYBRID_TRANSPORT_LEN];
        uint8_t ka[CM_HYBRID_SESSION_KEY_LEN], kb[CM_HYBRID_SESSION_KEY_LEN];
        size_t tl = 0, kl = 0;
        CmHybridKeyPair *kp = NULL;
        CHECK(cm_hybrid_kex_responder_keygen(e, &kp, pub, sizeof pub, &n) == CM_OK && n == sizeof pub);
        CHECK(cm_hybrid_kex_initiator_encapsulate(e, pub, sizeof pub, bytes("ctx"), 3, tr, sizeof tr, &tl, ka,
                                                  sizeof ka, &kl) == CM_OK);
        CHECK(tl == sizeof tr && kl == 32);
        CHECK(cm_hybrid_kex_responder_decapsulate(e, kp, tr, tl, bytes("ctx"), 3, kb, sizeof kb, &kl) == CM_OK);
        CHECK(memcmp(ka, kb, 32) == 0);
        CHECK(cm_hybrid_keypair_free(kp) == CM_OK);
    }

    /* argument errors */
    CHECK(cm_cipher(e, CM_ALG_AES, CM_MODE_CTR, CM_ENCRYPT, 0, key32, 32, iv16, 16, ct, 16, ct, 16, &n) ==
          CM_ERR_OVERLAP);
    CHECK(cm_cipher(e, CM_ALG_AES, CM_MODE_CTR, CM_ENCRYPT, 0, NULL, 32, iv16, 16, msg, msg_len, ct, sizeof ct,
                    &n) == CM_ERR_NULL_POINTER);
    CHECK(cm_cipher(e, CM_ALG_AES, CM_MODE_CTR, CM_ENCRYPT, 0, key32, 32, iv16, 16, msg, msg_len, NULL, 0, &n) ==
          CM_ERR_BUFFER_TOO_SMALL);
    CHECK(n == msg_len);
    return 0;
}

int main(int argc, char **argv) {
    char err[256];
    int32_t state = -1, st;
    CmEngine *e;

    if (argc != 2) {
        fprintf(stderr, "usage: %s OK|<expected power-on error code>\n", argv[0]);
        return 2;
    }
    CHECK(cm_abi_version() == CM_ABI_VERSION);
    e = cm_engine_new();
    CHECK(e != NULL);
    CHECK(cm_state(e, &state) == CM_OK && state == CM_STATE_POWER_OFF);

    st = cm_power_on(e);
    printf("cm_power_on = %d, last_error = \"%s\"\n", (int)st, st == CM_OK ? "" : last_error(e, err, sizeof err));

    if (strcmp(argv[1], "OK") == 0) {
        CHECK(st == CM_OK);
        CHECK(cm_state(e, &state) == CM_OK && state == CM_STATE_IDLE);
        if (services(e) != 0) {
            fprintf(stderr, "last_error = \"%s\"\n", last_error(e, err, sizeof err));
            return 1;
        }
        CHECK(cm_state(e, &state) == CM_OK && state == CM_STATE_IDLE);
    } else {
        uint8_t out[32];
        static const uint8_t ki[32] = {1};
        CHECK(st == CM_ERR_SERVICE);
        CHECK(strcmp(last_error(e, err, sizeof err), argv[1]) == 0);
        CHECK(cm_state(e, &state) == CM_OK && state == CM_STATE_ERROR_CRITICAL);
        /* a latched module provides no service */
        CHECK(cm_kdf_derive(e, ki, 32, NULL, 0, NULL, 0, out, 32) == CM_ERR_SERVICE);
        CHECK(cm_power_on(e) == CM_ERR_SERVICE);
    }
    CHECK(cm_engine_free(e) == CM_OK);
    CHECK(cm_engine_free(e) == CM_ERR_INVALID_HANDLE);
    CHECK(cm_engine_free(NULL) == CM_OK);
    printf("capi_smoke: expectation '%s' held\n", argv[1]);
    return 0;
}
