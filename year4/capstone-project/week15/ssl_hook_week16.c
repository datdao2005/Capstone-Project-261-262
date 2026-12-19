/*
 * Week 16 — AES-GCM key/IV/tag extraction, extending week15's ssl_hook.c
 *
 * Adds three hooks on top of the Week 15 SSL_read/write/cert_verify hooks:
 *   - EVP_EncryptInit_ex / EVP_DecryptInit_ex  -> key + IV (explicit args)
 *   - EVP_CIPHER_CTX_ctrl (EVP_CTRL_AEAD_GET_TAG) -> GCM authentication tag
 *   - a correlation table keyed by EVP_CIPHER_CTX* so key/iv/tag/ciphertext
 *     captured from different hook points can be joined into one record
 *     per TLS operation, per the Week 16 plan.
 *
 * Same caveats as week15: install_hook() is still a placeholder — wire in
 * your Month 3 shadow-paging engine before using this against a
 * RASP-protected target. Offsets still need to come from Week 14's solver,
 * confirmed against a real binary — nothing here is hardcoded.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <android/log.h>

#define LOG_TAG "AetherScope"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)

/* EVP_CTRL_AEAD_GET_TAG value is consistent across OpenSSL/BoringSSL (0x10),
 * but ALWAYS confirm against the actual headers in the BoringSSL source you
 * pulled for Week 14 before trusting this on a new version. */
#define EVP_CTRL_AEAD_GET_TAG 0x10

#define MAX_SESSIONS 256
#define MAX_KEY_LEN 32   /* AES-256 max */
#define MAX_IV_LEN 16
#define MAX_TAG_LEN 16

/* ------------------------------------------------------------------ */
/* Correlation record: one per EVP_CIPHER_CTX* seen, since a single app
 * process can have many concurrent TLS sessions in flight */
typedef struct {
    void *ctx_ptr;              /* correlation key */
    unsigned char key[MAX_KEY_LEN];
    int key_len;
    unsigned char iv[MAX_IV_LEN];
    int iv_len;
    unsigned char tag[MAX_TAG_LEN];
    int tag_len;
    int have_key, have_tag;
} session_record_t;

static session_record_t g_sessions[MAX_SESSIONS];
static int g_session_count = 0;

static session_record_t *find_or_create_session(void *ctx_ptr) {
    for (int i = 0; i < g_session_count; i++) {
        if (g_sessions[i].ctx_ptr == ctx_ptr) return &g_sessions[i];
    }
    if (g_session_count >= MAX_SESSIONS) {
        LOGE("session table full — increase MAX_SESSIONS or add eviction");
        return NULL;
    }
    session_record_t *rec = &g_sessions[g_session_count++];
    memset(rec, 0, sizeof(*rec));
    rec->ctx_ptr = ctx_ptr;
    return rec;
}

static void log_session_if_complete(session_record_t *rec) {
    /* Fires once we have both key+iv and the tag — i.e. once we can claim
     * a fully-decodable record for this session, per the Week 16 plan's
     * "usable key+plaintext" success criterion. */
    if (rec->have_key && rec->have_tag) {
        LOGI("[SESSION COMPLETE] ctx=%p key_len=%d iv_len=%d tag_len=%d "
             "-- correlate with SSL_read/write plaintext log for this ctx",
             rec->ctx_ptr, rec->key_len, rec->iv_len, rec->tag_len);
    }
}

/* ------------------------------------------------------------------ */
/* Original function pointers */
typedef int (*evp_encryptinit_fn)(void *ctx, void *type, void *impl,
                                   const unsigned char *key, const unsigned char *iv);
typedef int (*evp_ctrl_fn)(void *ctx, int type, int arg, void *ptr);

static evp_encryptinit_fn g_orig_evp_encryptinit = NULL;
static evp_encryptinit_fn g_orig_evp_decryptinit = NULL;
static evp_ctrl_fn g_orig_evp_ctrl = NULL;

/* ------------------------------------------------------------------ */
/* Trampolines */

static int hooked_evp_encryptinit(void *ctx, void *type, void *impl,
                                   const unsigned char *key, const unsigned char *iv) {
    int ret = g_orig_evp_encryptinit(ctx, type, impl, key, iv);

    session_record_t *rec = find_or_create_session(ctx);
    if (rec && key != NULL) {
        /* TODO: read actual key length from `type`/EVP_CIPHER_key_length()
         * instead of assuming max — for now this over-reads a fixed window,
         * trim to the real length once you've resolved that accessor. */
        memcpy(rec->key, key, MAX_KEY_LEN);
        rec->key_len = MAX_KEY_LEN; /* placeholder; replace with real length */
        if (iv != NULL) {
            memcpy(rec->iv, iv, MAX_IV_LEN);
            rec->iv_len = MAX_IV_LEN; /* GCM is typically 12 bytes; confirm */
        }
        rec->have_key = 1;
        LOGI("[EVP_EncryptInit] ctx=%p captured key+iv", ctx);
        log_session_if_complete(rec);
    }
    return ret;
}

static int hooked_evp_decryptinit(void *ctx, void *type, void *impl,
                                   const unsigned char *key, const unsigned char *iv) {
    /* Same logic as encrypt — decryption also receives key+iv explicitly */
    return hooked_evp_encryptinit(ctx, type, impl, key, iv);
}

static int hooked_evp_ctrl(void *ctx, int type, int arg, void *ptr) {
    int ret = g_orig_evp_ctrl(ctx, type, arg, ptr);

    if (type == EVP_CTRL_AEAD_GET_TAG && ptr != NULL) {
        session_record_t *rec = find_or_create_session(ctx);
        if (rec) {
            int tag_len = arg < MAX_TAG_LEN ? arg : MAX_TAG_LEN;
            memcpy(rec->tag, ptr, tag_len);
            rec->tag_len = tag_len;
            rec->have_tag = 1;
            LOGI("[EVP_CTRL_AEAD_GET_TAG] ctx=%p captured %d-byte tag", ctx, tag_len);
            log_session_if_complete(rec);
        }
    }
    return ret;
}

/* ------------------------------------------------------------------ */
/* install_hook — same placeholder as week15; shared implementation
 * should live in one file once you merge these into your actual project
 * structure. Declared here again only so this file is self-contained. */
extern int install_hook(unsigned long target_addr, void *hook_fn, void **orig_fn_out);

/* ------------------------------------------------------------------ */
/* Call this from your week15 aetherscope_init(), after resolving these
 * three additional offsets via Week 14's solver output. */
void week16_install_key_extraction_hooks(unsigned long base,
                                          unsigned long encryptinit_offset,
                                          unsigned long decryptinit_offset,
                                          unsigned long ctrl_offset) {
    if (encryptinit_offset) {
        install_hook(base + encryptinit_offset,
                     (void *)hooked_evp_encryptinit, (void **)&g_orig_evp_encryptinit);
    }
    if (decryptinit_offset) {
        install_hook(base + decryptinit_offset,
                     (void *)hooked_evp_decryptinit, (void **)&g_orig_evp_decryptinit);
    }
    if (ctrl_offset) {
        install_hook(base + ctrl_offset,
                     (void *)hooked_evp_ctrl, (void **)&g_orig_evp_ctrl);
    }
    LOGI("Week16 key-extraction hooks requested (pending install_hook impl)");
}