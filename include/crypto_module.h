/*
 * crypto_module.h -- C ABI of the KCMVP cryptographic module (libcrypto_module.so).
 *
 * The ABI exists only in builds made with the cargo feature `capi`:
 *
 *     cargo build --release --locked --features capi
 *     integrity_stamp <absolute path>/libcrypto_module.so  (writes the .hmac sidecar)
 *
 * The integrity_stamp tool is built separately; it needs the cargo feature `kcavp`:
 *
 *     cargo build --release --locked --features kcavp --bin integrity_stamp --target-dir target/tools
 *
 * This header is hand-written and must match src/capi.rs exactly;
 * scripts/check_capi.sh compares it with the symbols the shared object exports.
 *
 * ---------------------------------------------------------------------------
 * CONTRACT
 * ---------------------------------------------------------------------------
 *
 * Status codes
 *   Every function except cm_abi_version() and cm_engine_new() returns an int32_t
 *   status: CM_OK (0) or a negative CM_ERR_* class. For CM_ERR_SERVICE the module's
 *   own error code (the same string a Rust caller gets) is available from
 *   cm_last_error().
 *
 * Handles
 *   CmEngine, CmAesKey, CmEcdhP256Key, CmEcdhP224Key, CmDhParams, CmDhKey,
 *   CmSharedSecret and CmHybridKeyPair are opaque. A handle value is a token, not
 *   a pointer to memory: never dereference it, never do arithmetic on it. Tokens
 *   are never reused within a process, so a stale (freed), forged, or wrong-kind
 *   handle is detected and rejected with CM_ERR_INVALID_HANDLE; it is never
 *   dereferenced. Every handle a function hands out must be released with the
 *   matching cm_*_free(). Freeing NULL is a no-op returning CM_OK. Freeing a handle
 *   twice returns CM_ERR_INVALID_HANDLE (it is not undefined behaviour).
 *   Key and secret objects are independent of the engine that produced them and
 *   may outlive it. Their secret contents are wiped when the object is released
 *   (after the last call still using it has returned).
 *
 * Secrets never leave the module
 *   Private keys (ECDH, FFDH, hybrid) and raw shared secrets cannot be read through
 *   this ABI in plaintext; long-term private keys can be exported only encrypted
 *   (see "Private-key wrapping"). A shared secret is consumed only by cm_shared_secret_derive().
 *   Keys the application passes IN as bytes (block-cipher keys, the ECDSA private
 *   scalar, imported private keys, the KDF input key) remain the application's
 *   responsibility: wipe your own buffers. The module wipes its own copies.
 *
 * Buffers
 *   - Inputs are (pointer, length). A NULL pointer is accepted only with length 0.
 *   - Variable-size outputs are (pointer, capacity, size_t *out_len). out_len must
 *     not be NULL. On success *out_len is the number of bytes written. If the
 *     capacity is too small the call returns CM_ERR_BUFFER_TOO_SMALL and *out_len is
 *     the capacity that is sufficient (pass NULL/0 to query it); nothing is computed.
 *   - Fixed-length outputs chosen by the caller (the two KDF functions) are
 *     (pointer, length): exactly `length` bytes are written.
 *   - On ANY error every output buffer of the call is filled with zero bytes over
 *     its whole capacity, *out_len is 0 (except CM_ERR_BUFFER_TOO_SMALL, see above),
 *     every output handle is NULL and every output integer is 0. Exception: if one
 *     of the output pointers itself is rejected (NULL, overlap), the outputs listed
 *     after it in the parameter list are not touched.
 *   - No output region may overlap any other region passed to the same call (input
 *     or output, including the storage of out_len / out handles). Overlap is
 *     detected and rejected with CM_ERR_OVERLAP. In-place operation is not supported.
 *   - Argument errors (NULL, bad handle, bad id, bad length, capacity, overlap) are
 *     reported before the module state is consulted; they provide no service.
 *
 * Threading
 *   All functions may be called concurrently from any number of threads on the
 *   same handles. A handle may be freed while other threads are still inside calls
 *   using it: those calls complete normally, later calls get CM_ERR_INVALID_HANDLE.
 *   The memory the caller passes must not be written by another thread for the
 *   duration of the call (that would be a data race in the caller).
 *   cm_last_error() is per engine handle AND per calling thread.
 *   Do not fork() a process and keep using an engine in the child without calling
 *   exec; create and power on engines after fork.
 *
 * Fatal conditions
 *   If an internal invariant fails (a Rust panic), the call returns CM_ERR_PANIC,
 *   never unwinds into the caller, wipes its outputs, and the engine is latched
 *   into CM_STATE_ERROR_CRITICAL (permanent for that engine). The module must be
 *   built with unwinding panics (the default) for this guarantee.
 *
 * Module integrity
 *   cm_power_on() verifies the shared object the code was loaded from against its
 *   sidecar file `<path>.hmac` (written by the integrity_stamp tool). The library
 *   must be loaded through an ABSOLUTE path (absolute rpath/RUNPATH, or dlopen with
 *   an absolute path) and the sidecar must sit next to it; otherwise power-on fails
 *   and the engine is latched into CM_STATE_ERROR_CRITICAL:
 *     INTEGRITY_SIDECAR_REQUIRED      no sidecar next to the loaded shared object
 *     INTEGRITY_BINARY_FAILURE        the file differs from what was stamped
 *     INTEGRITY_MODULE_PATH_RELATIVE  the shared object was loaded by a relative path
 *   The file name does not matter: any shared object carrying this module needs a
 *   sidecar under its own name (a renamed copy needs `<new name>.hmac`). A missing
 *   sidecar is tolerated only when the module code is part of the process's main
 *   executable (statically linked hosts), decided by device and inode.
 *   The sidecar is looked up under the path the loader used: if the library is
 *   reached through a symlink, the sidecar must exist as `<symlink path>.hmac`.
 *   A directory in LD_LIBRARY_PATH is searched before RUNPATH; a relative entry
 *   there makes power-on fail (INTEGRITY_MODULE_PATH_RELATIVE).
 */
#ifndef CRYPTO_MODULE_H
#define CRYPTO_MODULE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define CM_ABI_VERSION 1u

/* ---- status codes ------------------------------------------------------ */
#define CM_OK                     0
#define CM_ERR_NULL_POINTER      (-1) /* a required pointer was NULL                        */
#define CM_ERR_INVALID_HANDLE    (-2) /* stale, forged, or wrong-kind handle                */
#define CM_ERR_INVALID_ARGUMENT  (-3) /* unknown id, wrong fixed length, bad combination    */
#define CM_ERR_BUFFER_TOO_SMALL  (-4) /* *out_len holds the sufficient capacity             */
#define CM_ERR_OVERLAP           (-5) /* an output region overlaps another region           */
#define CM_ERR_SERVICE           (-6) /* the module refused or failed: see cm_last_error()  */
#define CM_ERR_PANIC             (-7) /* internal fault; engine is now ERROR_CRITICAL       */

/* ---- module states (cm_state) ------------------------------------------ */
#define CM_STATE_POWER_OFF            0
#define CM_STATE_POWER_ON_SELF_TEST   1
#define CM_STATE_IDLE                 2
/* value 3 is retired (formerly CM_STATE_CRYPTO_SERVICE_READY, a state the module
 * never entered); it is never returned and will not be reused. Services run in
 * CM_STATE_IDLE only. */
#define CM_STATE_ERROR_CRITICAL       4

/* ---- block ciphers (cm_cipher, cm_gcm_*) -------------------------------- */
#define CM_ALG_AES    1 /* key 16/24/32 bytes, block 16 */
#define CM_ALG_ARIA   2 /* key 16/24/32 bytes, block 16 */
#define CM_ALG_SEED   3 /* key 16 bytes,       block 16 */
#define CM_ALG_LEA    4 /* key 16/24/32 bytes, block 16 */
#define CM_ALG_HIGHT  5 /* key 16 bytes,       block 8  */

#define CM_MODE_ECB        1 /* iv_len 0;            input multiple of the block size      */
#define CM_MODE_CBC_PKCS7  2 /* iv = block size;     PKCS#7 padding added / checked        */
#define CM_MODE_CBC_NOPAD  3 /* iv = block size;     input multiple of the block size      */
#define CM_MODE_CTR        4 /* iv = initial counter block; direction ignored              */
#define CM_MODE_OFB        5 /* iv = block size;     direction ignored                     */
#define CM_MODE_CFB        6 /* mode_param = segment size in bits (8, 64, 128; HIGHT: 8, 32, 64) */
#define CM_MODE_CFB1       7 /* mode_param = number of bits to process (MSB first)         */

#define CM_DECRYPT 0
#define CM_ENCRYPT 1

/* ---- fixed sizes -------------------------------------------------------- */
#define CM_GCM_OVERHEAD             28   /* nonce(12) + tag(16) added by *_gcm_encrypt  */
#define CM_HIGHT_CTR_OVERHEAD        8   /* initial counter prepended                    */
#define CM_KDF_MIN_KEY_LEN          16   /* cm_kdf_derive input key, bytes               */
#define CM_KDF_MAX_OUTPUT         8192
#define CM_ECDSA_P256_PRIVATE_LEN   32
#define CM_ECDSA_P256_SIGNATURE_LEN 64   /* r(32) || s(32), big-endian                   */
#define CM_P256_PUBLIC_LEN          64   /* x(32) || y(32), big-endian                   */
#define CM_P256_PRIVATE_LEN         32
#define CM_P224_PUBLIC_LEN          56   /* x(28) || y(28), big-endian                   */
#define CM_P224_PRIVATE_LEN         28
#define CM_HYBRID_PUBLIC_KEY_LEN  1248   /* ECDH x || y || ML-KEM-768 ek                 */
#define CM_HYBRID_TRANSPORT_LEN   1152   /* ephemeral ECDH x || y || ML-KEM-768 ct       */
#define CM_HYBRID_SESSION_KEY_LEN   32

/* ---- opaque handles ------------------------------------------------------ */
typedef struct CmEngine        CmEngine;
typedef struct CmAesKey        CmAesKey;        /* AES-256 key for AES-GCM            */
typedef struct CmEcdhP256Key   CmEcdhP256Key;   /* ECDH P-256 private key             */
typedef struct CmEcdhP224Key   CmEcdhP224Key;   /* ECDH P-224 private key             */
typedef struct CmDhParams      CmDhParams;      /* validated FFC domain parameters    */
typedef struct CmDhKey         CmDhKey;         /* FFDH private key                   */
typedef struct CmSharedSecret  CmSharedSecret;  /* raw Z of ECDH P-256/P-224 or FFDH  */
typedef struct CmHybridKeyPair CmHybridKeyPair; /* hybrid KEX responder key pair      */

/* ======================================================================== */
/* Lifecycle                                                                */
/* ======================================================================== */

/* ABI version of the loaded library (compare with CM_ABI_VERSION). */
uint32_t cm_abi_version(void);

/* New engine in CM_STATE_POWER_OFF. Returns NULL only on handle exhaustion or
 * internal fault. Release with cm_engine_free(). */
CmEngine *cm_engine_new(void);

/* Releases the engine (wipes its DRBG state). NULL is a no-op. */
int32_t cm_engine_free(CmEngine *engine);

/* Integrity test + power-on self-tests + DRBG seeding: POWER_OFF -> IDLE.
 * Any failure latches CM_STATE_ERROR_CRITICAL. No service works before this
 * succeeds. May be called once per engine. */
int32_t cm_power_on(CmEngine *engine);

/* Writes one of CM_STATE_* to *out_state. */
int32_t cm_state(CmEngine *engine, int32_t *out_state);

/* Copies the module error code recorded by the calling thread's most recent
 * FAILED call on this engine (UTF-8, some codes are Korean text) into buf and
 * NUL-terminates it. On success *out_len = length without the NUL (cap must be at
 * least that + 1; on CM_ERR_BUFFER_TOO_SMALL *out_len is the capacity to pass).
 * A successful call does not reset it. Empty string if nothing was recorded.
 * This function itself never changes the recorded error. */
int32_t cm_last_error(CmEngine *engine, char *buf, size_t cap, size_t *out_len);

/* ======================================================================== */
/* Block-cipher modes (caller-supplied key and IV)                          */
/* ======================================================================== */

/* One entry point for AES / ARIA / SEED / LEA / HIGHT in the seven modes above.
 * mode_param must be 0 except for CM_MODE_CFB and CM_MODE_CFB1.
 * Sufficient capacity: in_len, except CM_MODE_CBC_PKCS7 encryption:
 * (in_len / block + 1) * block. CBC_PKCS7 decryption writes fewer bytes.
 * WARNING: never reuse (key, iv) in CTR/OFB/CFB; ECB leaks equal blocks. */
int32_t cm_cipher(CmEngine *engine, int32_t alg, int32_t mode, int32_t direction,
                  size_t mode_param,
                  const uint8_t *key, size_t key_len,
                  const uint8_t *iv, size_t iv_len,
                  const uint8_t *in, size_t in_len,
                  uint8_t *out, size_t out_cap, size_t *out_len);

/* ======================================================================== */
/* AEAD (nonce drawn from the module DRBG)                                  */
/* ======================================================================== */

/* Imports a 32-byte AES-256 key; the key cannot be read back. The same handle
 * type serves as the key-encryption key for the cm_*_wrap / cm_*_unwrap functions. */
int32_t cm_aes256_key_import(CmEngine *engine, const uint8_t *key, size_t key_len,
                             CmAesKey **out_key);
int32_t cm_aes256_key_free(CmAesKey *key);

/* out = nonce(12) || ciphertext || tag(16); capacity pt_len + CM_GCM_OVERHEAD. */
int32_t cm_aes256_gcm_encrypt(CmEngine *engine, CmAesKey *key,
                              const uint8_t *pt, size_t pt_len,
                              uint8_t *out, size_t out_cap, size_t *out_len);
/* in = package produced by the function above; capacity pkg_len - CM_GCM_OVERHEAD.
 * Authentication failure returns CM_ERR_SERVICE and no plaintext. */
int32_t cm_aes256_gcm_decrypt(CmEngine *engine, CmAesKey *key,
                              const uint8_t *pkg, size_t pkg_len,
                              uint8_t *out, size_t out_cap, size_t *out_len);

/* ARIA-GCM (alg = CM_ALG_ARIA, key 16/24/32) and SEED-GCM (CM_ALG_SEED, key 16).
 * Same package format and capacities as AES-GCM. */
int32_t cm_gcm_encrypt(CmEngine *engine, int32_t alg,
                       const uint8_t *key, size_t key_len,
                       const uint8_t *pt, size_t pt_len,
                       uint8_t *out, size_t out_cap, size_t *out_len);
int32_t cm_gcm_decrypt(CmEngine *engine, int32_t alg,
                       const uint8_t *key, size_t key_len,
                       const uint8_t *pkg, size_t pkg_len,
                       uint8_t *out, size_t out_cap, size_t *out_len);

/* HIGHT-CTR with a DRBG-generated initial counter:
 * out = counter(8) || ciphertext; capacity pt_len + CM_HIGHT_CTR_OVERHEAD.
 * Decrypt with cm_cipher(CM_ALG_HIGHT, CM_MODE_CTR, iv = the first 8 bytes). */
int32_t cm_hight_ctr_encrypt(CmEngine *engine,
                             const uint8_t *key, size_t key_len,
                             const uint8_t *pt, size_t pt_len,
                             uint8_t *out, size_t out_cap, size_t *out_len);

/* ======================================================================== */
/* Key derivation                                                           */
/* ======================================================================== */

/* KBKDF HMAC-SHA-256 counter mode (SP 800-108r1). ki_len >= CM_KDF_MIN_KEY_LEN
 * (16 bytes), out_len in 1..CM_KDF_MAX_OUTPUT; exactly out_len bytes are written.
 * label and context may be empty; label must not contain a 0x00 byte. */
int32_t cm_kdf_derive(CmEngine *engine,
                      const uint8_t *ki, size_t ki_len,
                      const uint8_t *label, size_t label_len,
                      const uint8_t *context, size_t context_len,
                      uint8_t *out, size_t out_len);

/* Two-step KDF (SP 800-56C r2) over a key-agreement result. label and context
 * must be non-empty; exactly out_len bytes are written. The secret is not consumed. */
int32_t cm_shared_secret_derive(CmEngine *engine, CmSharedSecret *secret,
                                const uint8_t *label, size_t label_len,
                                const uint8_t *context, size_t context_len,
                                uint8_t *out, size_t out_len);
int32_t cm_shared_secret_free(CmSharedSecret *secret);

/* ======================================================================== */
/* ECDSA P-256 (SHA-256, RFC 6979 deterministic)                            */
/* ======================================================================== */

/* d = 32-byte big-endian private scalar. Writes the signature r || s (64) and
 * the matching public key x || y (64). */
int32_t cm_ecdsa_p256_sign(CmEngine *engine,
                           const uint8_t *d, size_t d_len,
                           const uint8_t *msg, size_t msg_len,
                           uint8_t *sig, size_t sig_cap, size_t *sig_len,
                           uint8_t *pub, size_t pub_cap, size_t *pub_len);

/* CM_OK with *out_valid = 1 (valid) or 0 (invalid signature). A malformed public
 * key or signature encoding returns CM_ERR_SERVICE (and *out_valid = 0). */
int32_t cm_ecdsa_p256_verify(CmEngine *engine,
                             const uint8_t *pub, size_t pub_len,
                             const uint8_t *msg, size_t msg_len,
                             const uint8_t *sig, size_t sig_len,
                             int32_t *out_valid);

/* ======================================================================== */
/* ECDH P-256 / P-224                                                       */
/* ======================================================================== */

/* New key pair: private key as a handle, public key x || y as bytes. */
int32_t cm_ecdh_p256_keygen(CmEngine *engine, CmEcdhP256Key **out_key,
                            uint8_t *pub, size_t pub_cap, size_t *pub_len);
/* Re-imports a stored private scalar (32 bytes, big-endian, 1 <= d < n). */
int32_t cm_ecdh_p256_key_import(CmEngine *engine, const uint8_t *d, size_t d_len,
                                CmEcdhP256Key **out_key);
/* Full public-key validation (SP 800-56A r3 5.6.2.3.3) of x || y. */
int32_t cm_ecdh_p256_validate_public_key(CmEngine *engine,
                                         const uint8_t *pub, size_t pub_len);
/* Validates peer_pub and computes Z as an opaque handle. */
int32_t cm_ecdh_p256_agree(CmEngine *engine, CmEcdhP256Key *key,
                           const uint8_t *peer_pub, size_t peer_pub_len,
                           CmSharedSecret **out_secret);
int32_t cm_ecdh_p256_key_free(CmEcdhP256Key *key);

int32_t cm_ecdh_p224_keygen(CmEngine *engine, CmEcdhP224Key **out_key,
                            uint8_t *pub, size_t pub_cap, size_t *pub_len);
int32_t cm_ecdh_p224_key_import(CmEngine *engine, const uint8_t *d, size_t d_len,
                                CmEcdhP224Key **out_key);
int32_t cm_ecdh_p224_validate_public_key(CmEngine *engine,
                                         const uint8_t *pub, size_t pub_len);
int32_t cm_ecdh_p224_agree(CmEngine *engine, CmEcdhP224Key *key,
                           const uint8_t *peer_pub, size_t peer_pub_len,
                           CmSharedSecret **out_secret);
int32_t cm_ecdh_p224_key_free(CmEcdhP224Key *key);

/* ======================================================================== */
/* FFDH (P2048-Q224, P2048-Q256, P3072-Q256)                                */
/* ======================================================================== */

/* Builds and validates a domain-parameter set from big-endian p, q, g
 * (primality of p and q, order of g). Takes hundreds of milliseconds. */
int32_t cm_dh_params_new(CmEngine *engine,
                         const uint8_t *p, size_t p_len,
                         const uint8_t *q, size_t q_len,
                         const uint8_t *g, size_t g_len,
                         CmDhParams **out_params);
int32_t cm_dh_params_free(CmDhParams *params);

/* Public key y is p_len bytes, big-endian. */
int32_t cm_dh_keygen(CmEngine *engine, CmDhParams *params, CmDhKey **out_key,
                     uint8_t *pub, size_t pub_cap, size_t *pub_len);
/* x is q_len bytes, big-endian, 1 <= x < q. */
int32_t cm_dh_key_import(CmEngine *engine, CmDhParams *params,
                         const uint8_t *x, size_t x_len, CmDhKey **out_key);
/* Full public-key validation (SP 800-56A r3 5.6.2.3.1). */
int32_t cm_dh_validate_public_key(CmEngine *engine, CmDhParams *params,
                                  const uint8_t *pub, size_t pub_len);
/* Validates peer_pub and computes Z as an opaque handle. */
int32_t cm_dh_agree(CmEngine *engine, CmDhParams *params, CmDhKey *key,
                    const uint8_t *peer_pub, size_t peer_pub_len,
                    CmSharedSecret **out_secret);
int32_t cm_dh_key_free(CmDhKey *key);

/* ======================================================================== */
/* Hybrid key establishment: ECDH P-256 || ML-KEM-768 -> KBKDF-HMAC-SHA-256 */
/* ======================================================================== */

/* Responder long-term key pair (handle) and its public key (1248 bytes). */
int32_t cm_hybrid_kex_responder_keygen(CmEngine *engine, CmHybridKeyPair **out_keypair,
                                       uint8_t *pub, size_t pub_cap, size_t *pub_len);
/* Initiator: writes the transport blob (1152 bytes) for the responder and the
 * 32-byte session key. context must be non-empty and equal on both sides. */
int32_t cm_hybrid_kex_initiator_encapsulate(CmEngine *engine,
                                            const uint8_t *peer_pub, size_t peer_pub_len,
                                            const uint8_t *context, size_t context_len,
                                            uint8_t *transport, size_t transport_cap,
                                            size_t *transport_len,
                                            uint8_t *session_key, size_t session_key_cap,
                                            size_t *session_key_len);
/* Responder: recovers the 32-byte session key. A modified ML-KEM ciphertext
 * yields a different key, not an error (implicit rejection). */
int32_t cm_hybrid_kex_responder_decapsulate(CmEngine *engine, CmHybridKeyPair *keypair,
                                            const uint8_t *transport, size_t transport_len,
                                            const uint8_t *context, size_t context_len,
                                            uint8_t *session_key, size_t session_key_cap,
                                            size_t *session_key_len);
int32_t cm_hybrid_keypair_free(CmHybridKeyPair *keypair);

/* ======================================================================== */
/* Private-key wrapping: encrypted export / import of long-term private keys */
/* ======================================================================== */

/* A private key leaves the module only as a blob encrypted with AES-256-GCM
 * under a key-encryption key (KEK, a CmAesKey), and comes back only under the
 * same KEK. The plaintext key never crosses the boundary.
 *
 *   blob = version(1) || key-type(1) || nonce(12, module DRBG) || ciphertext || tag(16)
 *
 * The blob is not secret. It is bound to the key type, to the PUBLIC key of the
 * wrapped private key and (FFDH) to the domain parameters. Both wrap and unwrap
 * take the public key bytes that keygen returned (and, for FFDH, the CmDhParams
 * the key was generated under); store them next to the blob.
 * Wrap re-derives the public key from the private key and refuses to produce a
 * blob (CM_ERR_SERVICE, "KEY_WRAP_PUBLIC_KEY_MISMATCH", module state unchanged,
 * no DRBG output consumed) unless it equals the public key passed in. This is
 * what catches an FFDH key wrapped under the wrong group: such a blob could
 * never be opened again. A blob does not open under another KEK, key type,
 * public key or group, or after any modification (CM_ERR_SERVICE, no key handle).
 * cm_aes256_gcm_decrypt cannot open a blob. Each wrap draws a fresh nonce: keep
 * the number of GCM encryptions under one KEK below 2^32, and prefer a KEK used
 * for wrapping only.
 * Blob capacity: CM_KEY_WRAP_OVERHEAD + secret length (see the *_WRAPPED_* sizes;
 * FFDH: CM_KEY_WRAP_OVERHEAD + q_len). */
#define CM_KEY_WRAP_OVERHEAD            30
#define CM_P256_WRAPPED_KEY_LEN         62
#define CM_P224_WRAPPED_KEY_LEN         58
#define CM_HYBRID_WRAPPED_KEYPAIR_LEN  126

int32_t cm_ecdh_p256_key_wrap(CmEngine *engine, CmAesKey *kek, CmEcdhP256Key *key,
                              const uint8_t *pub, size_t pub_len,
                              uint8_t *blob, size_t blob_cap, size_t *blob_len);
int32_t cm_ecdh_p256_key_unwrap(CmEngine *engine, CmAesKey *kek,
                                const uint8_t *blob, size_t blob_len,
                                const uint8_t *pub, size_t pub_len,
                                CmEcdhP256Key **out_key);

int32_t cm_ecdh_p224_key_wrap(CmEngine *engine, CmAesKey *kek, CmEcdhP224Key *key,
                              const uint8_t *pub, size_t pub_len,
                              uint8_t *blob, size_t blob_cap, size_t *blob_len);
int32_t cm_ecdh_p224_key_unwrap(CmEngine *engine, CmAesKey *kek,
                                const uint8_t *blob, size_t blob_len,
                                const uint8_t *pub, size_t pub_len,
                                CmEcdhP224Key **out_key);

/* params: the group the key was generated under (the same for wrap and unwrap). */
int32_t cm_dh_key_wrap(CmEngine *engine, CmAesKey *kek, CmDhParams *params, CmDhKey *key,
                       const uint8_t *pub, size_t pub_len,
                       uint8_t *blob, size_t blob_cap, size_t *blob_len);
int32_t cm_dh_key_unwrap(CmEngine *engine, CmAesKey *kek, CmDhParams *params,
                         const uint8_t *blob, size_t blob_len,
                         const uint8_t *pub, size_t pub_len,
                         CmDhKey **out_key);

/* pub: the 1248-byte hybrid public key returned by cm_hybrid_kex_responder_keygen. */
int32_t cm_hybrid_keypair_wrap(CmEngine *engine, CmAesKey *kek, CmHybridKeyPair *keypair,
                               const uint8_t *pub, size_t pub_len,
                               uint8_t *blob, size_t blob_cap, size_t *blob_len);
int32_t cm_hybrid_keypair_unwrap(CmEngine *engine, CmAesKey *kek,
                                 const uint8_t *blob, size_t blob_len,
                                 const uint8_t *pub, size_t pub_len,
                                 CmHybridKeyPair **out_keypair);

#ifdef __cplusplus
}
#endif

#endif /* CRYPTO_MODULE_H */
