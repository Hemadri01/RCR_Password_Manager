#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <openssl/hmac.h>
#include <openssl/evp.h>
#include <openssl/sha.h>
#include <openssl/kdf.h>
#include <sodium.h>




// -------------------------------------------------------------------------------
//                               Algorithm for RCR
// -------------------------------------------------------------------------------


#define KEY_BYTES 32     /* 256-bit key */
#define IV_BYTES  48     /* 384-bit IV  */

#define Y_LOGICAL 260
#define Y_PHYSICAL (Y_LOGICAL * 2)

#define P_LOGICAL 256
#define P_PHYSICAL (2 * P_LOGICAL)

uint32_t rcr_mask;

uint32_t mask_rcr()
{
    uint32_t r1 = randombytes_random();  // 32-bit random
    uint32_t r2 = randombytes_random() & 1; // 1-bit random

    uint32_t mask = (r2 << 31) | (1U << 30);    // fixed 1 at bit 30

    return r1 + mask;
}



#define ROTL32(x,n) (((x) << (n)) | ((x) >> (32 - (n))))

static const uint8_t IP[256] = {
    0x4e, 0x43, 0x68, 0xc1, 0xb8, 0xb5, 0xc5, 0xdf,
    0xda, 0xa8, 0x63, 0xee, 0x08, 0x59, 0x46, 0x24,
    0x7c, 0xba, 0xd3, 0x8f, 0xa2, 0x66, 0x53, 0x7d,
    0xaf, 0x4a, 0x35, 0xa1, 0xcc, 0x0f, 0x87, 0x61,
    0x07, 0xcf, 0x50, 0x1d, 0x9a, 0x12, 0x7e, 0x1c,
    0xe3, 0x98, 0x9d, 0x0a, 0xac, 0xe5, 0x25, 0x03,
    0x2b, 0xd8, 0x14, 0x6f, 0xca, 0x8a, 0xd2, 0xf7,
    0x58, 0x26, 0xa0, 0x10, 0x44, 0x82, 0xc8, 0x49,
    0x23, 0x3b, 0x6e, 0xcd, 0xc7, 0x99, 0xa7, 0x47,
    0xc0, 0x77, 0xf1, 0xb6, 0xc2, 0xbd, 0x1a, 0xd9,
    0x13, 0xbe, 0xbf, 0xb7, 0x36, 0x3d, 0x40, 0x96,
    0xd0, 0xc4, 0x5a, 0x84, 0xe9, 0x5e, 0xde, 0x21,
    0x7a, 0x0d, 0x5f, 0x30, 0xb1, 0x85, 0xd1, 0xeb,
    0xea, 0x31, 0x2d, 0x8e, 0x95, 0xe4, 0x4c, 0xb2,
    0xef, 0x18, 0x55, 0xfc, 0x52, 0x17, 0x0b, 0x86,
    0x0c, 0x1f, 0x3c, 0xb4, 0x0e, 0x41, 0x2e, 0xdb,
    0x79, 0xf8, 0x06, 0x89, 0x4d, 0xae, 0xbc, 0xd5,
    0xce, 0x20, 0x27, 0x22, 0xfd, 0x83, 0x45, 0x15,
    0x51, 0xd7, 0x38, 0x9f, 0x02, 0x6a, 0xcb, 0x94,
    0xab, 0x6b, 0x1e, 0xfa, 0x62, 0x19, 0x80, 0x70,
    0xfb, 0x78, 0xb0, 0x74, 0xe6, 0x2f, 0x33, 0x48,
    0x91, 0x67, 0x3a, 0x9b, 0xe2, 0x93, 0x5b, 0x92,
    0xc6, 0x69, 0x8b, 0x5d, 0xec, 0xed, 0x2c, 0x81,
    0xa6, 0x73, 0xe7, 0xf6, 0xbb, 0x09, 0xf3, 0x34,
    0xdc, 0xff, 0x5c, 0x7f, 0xa9, 0xfe, 0xdd, 0x39,
    0x04, 0xd4, 0x57, 0xa4, 0xaa, 0xe0, 0x64, 0x6d,
    0xf4, 0x71, 0x97, 0x4f, 0x11, 0xb3, 0x05, 0x01,
    0x3e, 0xf9, 0x1b, 0x60, 0x8c, 0x8d, 0x6c, 0x65,
    0x42, 0x9c, 0xe8, 0xf0, 0xb9, 0x90, 0x7b, 0x4b,
    0xa5, 0x56, 0x75, 0xf5, 0xa3, 0x88, 0x16, 0xd6,
    0x76, 0x9e, 0xc9, 0x28, 0xe1, 0x29, 0xc3, 0x00,
    0x54, 0xad, 0x37, 0x32, 0x3f, 0xf2, 0x2a, 0x72
};

typedef struct {
    uint32_t Ybuf[Y_PHYSICAL];
    uint32_t *Y;          /* Y[-3] == Y[0] */
    uint8_t Pbuf[P_PHYSICAL];
    uint8_t *Pp;  // pointer to logical P[0]
    uint8_t  EIV[IV_BYTES];
    uint32_t s;
} RCR_CTX;

#define YIDX(ctx,i) ((ctx)->Y[(i) + 3])

static void Y_rotate(RCR_CTX *ctx, uint32_t new_tail)
{
    ctx->Y[Y_LOGICAL] = new_tail;
    ctx->Y++;

    if (ctx->Y >= ctx->Ybuf + Y_LOGICAL) {
        memmove(ctx->Ybuf, ctx->Y, Y_LOGICAL * sizeof(uint32_t));
        ctx->Y = ctx->Ybuf;
    }
}

void P_rotate(RCR_CTX *ctx)
{
    /* write new tail element */
    ctx->Pp[P_LOGICAL] = ctx->Pp[0];

    /* advance pointer */
    ctx->Pp++;

    /* reset if pointer reaches half-way to reuse array */
    if (ctx->Pp >= ctx->Pbuf + P_LOGICAL){
        memmove(ctx->Pbuf, ctx->Pp, P_LOGICAL * sizeof(uint8_t));
        ctx->Pp = ctx->Pbuf;
    }
}

void rcr_key_setup(RCR_CTX *ctx, const uint8_t key[KEY_BYTES])
{
    ctx->Y = ctx->Ybuf;
    ctx->Pp = ctx->Pbuf;
    uint32_t s;
    uint32_t s0;

    s = IP[KEY_BYTES - 1];
    s = (s << 8) | IP[(s ^ (IV_BYTES - 1)) & 0xFF];
    s = (s << 8) | IP[(s ^ key[0]) & 0xFF];
    s = (s << 8) | IP[(s ^ key[KEY_BYTES - 1]) & 0xFF];

    for (int j = 0; j < KEY_BYTES; j++) {
        s = (s + key[j]);
        rcr_mask = mask_rcr();
        s0 = IP[s & 0xFF];
        s = ROTL32(s, 8) ^ s0;
    }

    for (int j = 0; j < KEY_BYTES; j++) {
        s = (s + key[j]);
        rcr_mask = mask_rcr();
        s0 = IP[s & 0xFF];
        s ^= ROTL32(s, 8) + s0;
    }

    for (int i = -3, j = 0; i <= 256; i++) {
        s = (s + key[j]);
        rcr_mask = mask_rcr();
        s0 = IP[s & 0xFF];
        s = ROTL32(s, 8) ^ s0;
        YIDX(ctx,i) = s;
        j = (j+1) % KEY_BYTES;
    }

    ctx->s = s;

    rcr_mask = mask_rcr();

}

void rcr_iv_setup(RCR_CTX *ctx, const uint8_t iv[IV_BYTES])
{
    uint32_t v = ((YIDX(ctx,0) >> 16) & 0xFF) ^ iv[0];
    uint32_t d = ((iv[1 % IV_BYTES] ^ (YIDX(ctx,1) >> 16)) & 0xFF) | 1;
    uint32_t s0;

    for (int i = 0; i < 256; i++) {
        ctx->Pp[i] = v;
        v = (v + d);
        rcr_mask = mask_rcr();
    }

    ctx->s = (v << 24) ^ (d << 16) ^ (ctx->Pp[254] << 8) ^ ctx->Pp[255];

    ctx->s ^= (YIDX(ctx,-3) + YIDX(ctx,256));
    rcr_mask = mask_rcr();

    /* Loop A */
    for (int i = 0; i < IV_BYTES; i++) {
        ctx->s += (iv[i] + YIDX(ctx,-3+ i));
        rcr_mask = mask_rcr();
        s0 = ctx->Pp[ctx->s & 0xFF];
        ctx->EIV[i] = s0;
        ctx->s = ROTL32(ctx->s, 8) ^ s0;
    }

    /* Loop B */
    for (int i = 0; i < IV_BYTES; i++) {
        ctx->s += (ctx->EIV[(i + IV_BYTES - 1) % IV_BYTES] + YIDX(ctx,256 - i));
        rcr_mask = mask_rcr();
        s0 = ctx->Pp[ctx->s & 0xFF];
        ctx->EIV[i] = (ctx->EIV[i] + s0) & 0xFF;
        ctx->s = ROTL32(ctx->s, 8) ^ s0;
    }

    /* Loop C */
    for (int i = 0; i < 260; i++) {
        ctx->EIV[0] = ctx->EIV[0] ^ (ctx->s & 0xFF);
        uint8_t x0 = ctx->EIV[0];

        memmove(&ctx->EIV[0], &ctx->EIV[1], IV_BYTES - 1);
        ctx->EIV[IV_BYTES - 1] = x0;

        uint8_t t = ctx->Pp[0];
        ctx->Pp[0] = ctx->Pp[x0];
        ctx->Pp[x0] = t;
        P_rotate(ctx);
        ctx->s = (ROTL32(ctx->s, 8) + YIDX(ctx,256));
        rcr_mask = mask_rcr();
        YIDX(ctx,-3) = (YIDX(ctx,-3) + (ctx->s ^ YIDX(ctx, x0)));
        rcr_mask = mask_rcr();
        Y_rotate(ctx, YIDX(ctx,-3));
    }

    ctx->s = (ctx->s + YIDX(ctx,26) + YIDX(ctx,153) + YIDX(ctx,208));
    rcr_mask = mask_rcr();

    if (ctx->s == 0) {
        ctx->s = ((KEY_BYTES * 8) + ((IV_BYTES * 8) << 16) + 0x87654321);
        rcr_mask = mask_rcr();
    }

    rcr_mask = mask_rcr();


}

uint32_t rcr_R2(RCR_CTX *ctx)
{
    uint8_t t = ctx->Pp[0];
    ctx->Pp[0] = ctx->Pp[YIDX(ctx,185) & 0xFF];
    ctx->Pp[YIDX(ctx,185) & 0xFF] = t;
    P_rotate(ctx);

    ctx->s = (ctx->s + YIDX(ctx, ctx->Pp[72]) - YIDX(ctx, ctx->Pp[239]));
    rcr_mask = mask_rcr();
    ctx->s = ROTL32(ctx->s, 19);

    uint32_t Z = ((ctx->s ^ YIDX(ctx,-1)) + YIDX(ctx, ctx->Pp[208]));
    rcr_mask = mask_rcr();

    rcr_mask = mask_rcr();

    uint32_t ynew = ((ROTL32(ctx->s,14) ^ YIDX(ctx,-3)) + YIDX(ctx, ctx->Pp[153]));
    YIDX(ctx,-3) = ynew;
    rcr_mask = mask_rcr();

    Y_rotate(ctx, ynew);
    
    return Z;
}

uint64_t rcr_R1(RCR_CTX *ctx)
{
    uint32_t Z1, Z2;

    uint8_t t = ctx->Pp[0];
    ctx->Pp[0] = ctx->Pp[YIDX(ctx,185) & 0xFF];
    ctx->Pp[YIDX(ctx,185) & 0xFF] = t;
    P_rotate(ctx);

    ctx->s = (ctx->s + YIDX(ctx, ctx->Pp[72]) - YIDX(ctx, ctx->Pp[239]));
    rcr_mask = mask_rcr();
    ctx->s = ROTL32(ctx->s, 19);

    Z1 = ((ROTL32(ctx->s,25) ^ YIDX(ctx,256)) + YIDX(ctx, ctx->Pp[26]));
    rcr_mask = mask_rcr();

    Z2 = ((ctx->s ^ YIDX(ctx,-1)) + YIDX(ctx, ctx->Pp[208]));
    rcr_mask = mask_rcr();

    uint32_t ynew = ((ROTL32(ctx->s,14) ^ YIDX(ctx,-3)) + YIDX(ctx, ctx->Pp[153]));
    rcr_mask = mask_rcr();

    YIDX(ctx,-3) = ynew;

    Y_rotate(ctx, ynew);
    return ((uint64_t)Z1 << 32) | Z2;
}


// --------------------------------
// Needs to be modified for MAC
// --------------------------------

void rcr_crypt(FILE *in, FILE *out, RCR_CTX *ctx, int variant)
{
    uint8_t buf[4096];
    size_t n;

    while ((n = fread(buf, 1, sizeof(buf), in)) > 0) {
        size_t i = 0;
        while (i < n) {
            uint64_t ks = (variant == 32) ? rcr_R2(ctx) : rcr_R1(ctx);
            for (int b = 0; b < (variant == 32 ? 4 : 8) && i < n; b++)
                buf[i++] ^= (ks >> (8 * b)) & 0xFF;
        }
        fwrite(buf, 1, n, out);
    }
}


EVP_MAC_CTX *init_hmac(const uint8_t *key, size_t key_len);
int update_hmac(EVP_MAC_CTX *ctx, const uint8_t *cipher_chunk, size_t len);
int finalize_hmac(EVP_MAC_CTX *ctx, uint8_t *tag, size_t tag_len);



int rcr_crypt_hmac(FILE *in, FILE *out, RCR_CTX *ctx, int variant, EVP_MAC_CTX *hmac_ctx)
{
    uint8_t buf[4096];
    size_t n;

    while ((n = fread(buf, 1, sizeof(buf), in)) > 0) {
        size_t i = 0;
        while (i < n) {
            uint64_t ks = (variant == 32) ? rcr_R2(ctx) : rcr_R1(ctx);
            for (int b = 0; b < (variant == 32 ? 4 : 8) && i < n; b++)
                buf[i++] ^= (ks >> (8 * b)) & 0xFF;
        }

        // Write ciphertext chunk
        if (fwrite(buf, 1, n, out) != n) return 0;

        // Update HMAC with ciphertext chunk
        if (update_hmac(hmac_ctx, buf, n) != 1) return 0;
    }

    return 1;
}

// xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx
//                               Algorithm for RCR
// xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx






// -------------------------------------------------------------------------------
//                               Algorithm for KDF
// -------------------------------------------------------------------------------



#define PBKDF2_KEY_LEN 32
#define PBKDF2_ITERATIONS 600000

#define ARGON2_KEY_LEN 32
#define ARGON2_MEM_COST (64*1024) // 64 MiB
#define ARGON2_OPS 3
#define ARGON2_PARALLELISM 2

#define ENC_KEY_LEN 32
#define IV_LEN 48         // <- 48 bytes as requested
#define AUTH_KEY_LEN 32

// Convert email to a SHA-256 hash to use as salt
void email_to_salt(const char *email, uint8_t *salt, size_t salt_len) {
    uint8_t hash[SHA256_DIGEST_LENGTH];
    SHA256((const uint8_t*)email, strlen(email), hash);
    memset(salt, 0, salt_len);
    size_t copy_len = salt_len < SHA256_DIGEST_LENGTH ? salt_len : SHA256_DIGEST_LENGTH;
    memcpy(salt, hash, copy_len);
}

// PBKDF2-HMAC-SHA256
int derive_master_key_pbkdf2(const char *email, const char *password, uint8_t *out_key) {
    uint8_t salt[32];
    email_to_salt(email, salt, sizeof(salt));

    return PKCS5_PBKDF2_HMAC(
        password,
        strlen(password),
        salt,
        sizeof(salt),
        PBKDF2_ITERATIONS,
        EVP_sha256(),
        PBKDF2_KEY_LEN,
        out_key
    );
}

// Argon2id using libsodium
int derive_master_key_argon2id(const char *email, const char *password, uint8_t *out_key) {
    if (sodium_init() < 0) return -1;

    uint8_t hash_salt[SHA256_DIGEST_LENGTH];
    email_to_salt(email, hash_salt, sizeof(hash_salt));

    uint8_t fixed_salt[crypto_pwhash_SALTBYTES] = {0};
    size_t copy_len = crypto_pwhash_SALTBYTES < SHA256_DIGEST_LENGTH ? crypto_pwhash_SALTBYTES : SHA256_DIGEST_LENGTH;
    memcpy(fixed_salt, hash_salt, copy_len);

    return crypto_pwhash(
        out_key,
        ARGON2_KEY_LEN,
        password,
        strlen(password),
        fixed_salt,
        ARGON2_OPS,
        ARGON2_MEM_COST,
        crypto_pwhash_ALG_ARGON2ID13
    );
}

// Simple HKDF-SHA256
int hkdf_sha256(const uint8_t *master_key, size_t master_key_len,
                const uint8_t *info, size_t info_len,
                uint8_t *out, size_t out_len) {
    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, NULL);
    if (!pctx) return 0;

    if (EVP_PKEY_derive_init(pctx) <= 0) { EVP_PKEY_CTX_free(pctx); return 0; }
    if (EVP_PKEY_CTX_set_hkdf_md(pctx, EVP_sha256()) <= 0) { EVP_PKEY_CTX_free(pctx); return 0; }
    if (EVP_PKEY_CTX_set1_hkdf_salt(pctx, NULL, 0) <= 0) { EVP_PKEY_CTX_free(pctx); return 0; } // no salt
    if (EVP_PKEY_CTX_set1_hkdf_key(pctx, master_key, master_key_len) <= 0) { EVP_PKEY_CTX_free(pctx); return 0; }
    if (EVP_PKEY_CTX_add1_hkdf_info(pctx, info, info_len) <= 0) { EVP_PKEY_CTX_free(pctx); return 0; }
    if (EVP_PKEY_derive(pctx, out, &out_len) <= 0) { EVP_PKEY_CTX_free(pctx); return 0; }

    EVP_PKEY_CTX_free(pctx);
    return 1;
}

// Derive encryption key, IV, and auth key
void derive_keys(const uint8_t *master_key,
                 uint8_t *enc_key, size_t enc_key_len,
                 uint8_t *iv, size_t iv_len,
                 uint8_t *auth_key, size_t auth_key_len) {
    hkdf_sha256(master_key, 32, (const uint8_t *)"encryption", 10, enc_key, enc_key_len);
    hkdf_sha256(master_key, 32, (const uint8_t *)"iv", 2, iv, iv_len);
    hkdf_sha256(master_key, 32, (const uint8_t *)"authentication", 14, auth_key, auth_key_len);
}



// xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx
//                               Algorithm for KDF
// xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx








// -------------------------------------------------------------------------------
//                               Algorithm for HMAC
// -------------------------------------------------------------------------------



#define HMAC_TAG_SIZE 32  // Full HMAC-SHA256 tag

// Initialize HMAC context and key
EVP_MAC_CTX *init_hmac(const uint8_t *key, size_t key_len) {
    EVP_MAC *mac = EVP_MAC_fetch(NULL, "HMAC", NULL);
    if (!mac) return NULL;

    EVP_MAC_CTX *ctx = EVP_MAC_CTX_new(mac);
    EVP_MAC_free(mac); // free the MAC object; context keeps reference
    if (!ctx) return NULL;

    OSSL_PARAM params[2];
    params[0] = OSSL_PARAM_construct_utf8_string("digest", "SHA256", 0);
    params[1] = OSSL_PARAM_construct_end();

    if (EVP_MAC_init(ctx, key, key_len, params) <= 0) {
        EVP_MAC_CTX_free(ctx);
        return NULL;
    }

    return ctx;
}

// Feed a ciphertext chunk and update HMAC
int update_hmac(EVP_MAC_CTX *ctx, const uint8_t *cipher_chunk, size_t len) {
    return EVP_MAC_update(ctx, cipher_chunk, len);
}

// Finalize HMAC and get the auth tag
int finalize_hmac(EVP_MAC_CTX *ctx, uint8_t *tag, size_t tag_len) {
    size_t out_len = tag_len;
    int ret = EVP_MAC_final(ctx, tag, &out_len, tag_len);
    EVP_MAC_CTX_free(ctx); // free context
    return ret;
}


// xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx
//                               Algorithm for HMAC
// xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx


// -------------------------------------------------------------------------------
//                      Functions for protected RCR Implementation
// -------------------------------------------------------------------------------


int rcr_encrypt_normalized(FILE *in, FILE *out, RCR_CTX *ctx, int variant, EVP_MAC_CTX *hmac_ctx)
{
    RCR_CTX tmp;

    memcpy(&tmp, ctx, sizeof(RCR_CTX));

    // Fix internal pointers
    tmp.Y  = tmp.Ybuf + (ctx->Y - ctx->Ybuf);
    tmp.Pp = tmp.Pbuf + (ctx->Pp - ctx->Pbuf);

    int ret = rcr_crypt_hmac(in, out, &tmp, variant, hmac_ctx);

    memcpy(ctx, &tmp, sizeof(RCR_CTX));

    ctx->Y  = ctx->Ybuf + (tmp.Y - tmp.Ybuf);
    ctx->Pp = ctx->Pbuf + (tmp.Pp - tmp.Pbuf);

    return ret;
}




int rcr_decrypt_normalized(FILE *in, FILE *out,
                           RCR_CTX *ctx, int variant,
                           EVP_MAC_CTX *hmac_ctx,
                           long cipher_len)
{
    /* Temporary state for cache normalization */
    RCR_CTX tmp;
    memcpy(&tmp, ctx, sizeof(RCR_CTX));

    tmp.Y  = tmp.Ybuf + (ctx->Y - ctx->Ybuf);
    tmp.Pp = tmp.Pbuf + (ctx->Pp - ctx->Pbuf);

    uint8_t buf[4096];
    long remaining = cipher_len;

    while (remaining > 0) {
        size_t to_read = remaining > sizeof(buf) ? sizeof(buf) : remaining;
        size_t n = fread(buf, 1, to_read, in);
        if (n == 0) break;

        /* HMAC over ciphertext */
        if (!update_hmac(hmac_ctx, buf, n))
            return 0;

        /* Decrypt in-place */
        size_t i = 0;
        while (i < n) {
            uint64_t ks = (variant == 32)
                            ? rcr_R2(&tmp)
                            : rcr_R1(&tmp);

            for (int b = 0; b < (variant == 32 ? 4 : 8) && i < n; b++)
                buf[i++] ^= (ks >> (8 * b)) & 0xFF;
        }

        fwrite(buf, 1, n, out);
        remaining -= n;
    }

    /* Copy normalized state back */
    memcpy(ctx, &tmp, sizeof(RCR_CTX));
    ctx->Y  = ctx->Ybuf + (tmp.Y - tmp.Ybuf);
    ctx->Pp = ctx->Pbuf + (tmp.Pp - tmp.Pbuf);

    return 1;
}




// xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx
//                     Functions for protected RCR Implementation
// xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx







int main() {
    char operation[4];
    char password[128];
    char username[128];
    char kdf[9];
    char filename[256];
    char outputname[256];
    int variant;

    printf("\n\n\n");
    printf(" \
                 ██▀███      ▄████▄      ██▀███        \n\
                ▓██ ▒ ██▒   ▒██▀ ▀█     ▓██ ▒ ██▒      \n\
                ▓██ ░▄█ ▒   ▒▓█    ▄    ▓██ ░▄█ ▒      \n\
                ▒██▀▀█▄     ▒▓▓▄ ▄██▒   ▒██▀▀█▄        \n\
                ░██▓ ▒██▒   ▒ ▓███▀ ░   ░██▓ ▒██▒      \n\
                ░ ▒▓ ░▒▓░   ░ ░▒ ▒  ░   ░ ▒▓ ░▒▓░      \n\
                  ░▒ ░ ▒░     ░  ▒        ░▒ ░ ▒░      \n\
                  ░░   ░    ░             ░░   ░       \n\
                   ░        ░ ░            ░           \n\
                            ░                          \n\n\n\n");

    // Ask the user for input parameters
    printf("Enter operation (enc/dec): ");
    scanf("%s", operation);
    
    while (strcmp(operation, "enc") != 0 && strcmp(operation, "dec") != 0) {
        printf("Invalid operation. Please enter 'enc' or 'dec'.\n");
        return 1;
    }

    // Get key input (256-bit = 32 bytes)
    printf("Enter username/email-id (to b used as salt): ");
    scanf("%s", username);

    // Get IV input (384-bit = 48 bytes)
    printf("Enter master password: ");
    scanf("%s", password);

    // Ask user for KDF choice
    printf("Enter KDF choice(PBKDF2/Argon2id): ");
    scanf("%s", kdf);

    while (strcmp(kdf, "PBKDF2") != 0 && strcmp(kdf, "Argon2id") != 0) {
        printf("Invalid operation. Please enter 'PBKDF2' or 'Argon2id'.\n");
        return 1;
    }

    if(strcmp(operation, "enc") == 0)
    {

        // Choose RCR variant
        printf("Choose RCR variant (32/64): ");
        scanf("%d", &variant);

        while(variant != 32 && variant != 64){
            printf("Invalid operation. Please enter 32 or 64.\n");
            scanf("%d", &variant);
        }
    }

    // Get filenames for input and output files
    printf("Enter input filename: ");
    scanf("%s", filename);
    printf("Enter output filename: ");
    scanf("%s", outputname);


    // Derive keys
    uint8_t master_key[32];

    // Buffers for derived keys
    uint8_t enc_key_kdf[ENC_KEY_LEN], iv_kdf[IV_LEN], auth_key_kdf[AUTH_KEY_LEN];
    // Using PBKDF2
    if(strcmp(kdf, "PBKDF2") == 0)
    {
        // Derive master key
        if (derive_master_key_pbkdf2(username, password, master_key) != 1) { 
            // Clear sensitive memory
            OPENSSL_cleanse(password, sizeof(password));
            OPENSSL_cleanse(master_key, sizeof(master_key));
            OPENSSL_cleanse(enc_key_kdf, sizeof(enc_key_kdf));
            OPENSSL_cleanse(iv_kdf, sizeof(iv_kdf));
            OPENSSL_cleanse(auth_key_kdf, sizeof(auth_key_kdf));
            //OPENSSL_cleanse(buf, sizeof(buf));
            //OPENSSL_cleanse(&ctx, sizeof(RCR_CTX));

            // Close and remove partial output
            //if (out) {
            //    fclose(out);
            //    remove(outputname);
            //}
            //if (in) fclose(in);

            printf("PBKDF2 failed\n"); 
            return 1; 
        }
        // PBKDF2 derived keys
        derive_keys(master_key, enc_key_kdf, ENC_KEY_LEN, iv_kdf, IV_LEN, auth_key_kdf, AUTH_KEY_LEN);
    }
    // Using Argon2id
    else if(strcmp(kdf, "Argon2id") == 0)
    {
        // Derive master key
        if (derive_master_key_argon2id(username, password, master_key) != 0) { 
            // Clear sensitive memory
            OPENSSL_cleanse(password, sizeof(password));
            OPENSSL_cleanse(master_key, sizeof(master_key));
            OPENSSL_cleanse(enc_key_kdf, sizeof(enc_key_kdf));
            OPENSSL_cleanse(iv_kdf, sizeof(iv_kdf));
            OPENSSL_cleanse(auth_key_kdf, sizeof(auth_key_kdf));
            //OPENSSL_cleanse(buf, sizeof(buf));
            //OPENSSL_cleanse(&ctx, sizeof(RCR_CTX));

            // Close and remove partial output
            //if (out) {
            //    fclose(out);
            //    remove(outputname);
            //}
            //if (in) fclose(in);

            printf("Argon2id failed\n"); 
            return 1; 
        }
        //Argon2id derived keys
        derive_keys(master_key, enc_key_kdf, ENC_KEY_LEN, iv_kdf, IV_LEN, auth_key_kdf, AUTH_KEY_LEN);
    }

    // Encrypting

    if(strcmp(operation, "enc") == 0)
    {
        // Initialize the RCR context
        RCR_CTX ctx;
        rcr_key_setup(&ctx, enc_key_kdf);
        rcr_iv_setup(&ctx, iv_kdf);

        // Open input and output files
        FILE *in = fopen(filename, "rb");
        if (!in) {
            perror("Error opening input file");
            return 1;
        }
        FILE *out = fopen(outputname, "wb");
        if (!out) {
            perror("Error opening output file");
            fclose(in);
            return 1;
        }

        // Adding RCR version
        uint8_t variant_byte = (uint8_t)variant;
        fwrite(&variant_byte, 1, 1, out);        
        

        // Writing output with MAC

        // Initialize HMAC
        EVP_MAC_CTX *hmac_ctx = init_hmac(auth_key_kdf, AUTH_KEY_LEN);
        if (!hmac_ctx) {
            // Clear sensitive memory
            OPENSSL_cleanse(password, sizeof(password));
            OPENSSL_cleanse(master_key, sizeof(master_key));
            OPENSSL_cleanse(enc_key_kdf, sizeof(enc_key_kdf));
            OPENSSL_cleanse(iv_kdf, sizeof(iv_kdf));
            OPENSSL_cleanse(auth_key_kdf, sizeof(auth_key_kdf));
            //OPENSSL_cleanse(buf, sizeof(buf));
            OPENSSL_cleanse(&ctx, sizeof(RCR_CTX));

            // Close and remove partial output
            if (out) {
                fclose(out);
                remove(outputname);
            }
            if (in) fclose(in);

            printf("HMAC init failed\n");
            return 1;
        }

        update_hmac(hmac_ctx, &variant_byte, 1);


        // Encrypt + MAC streaming
        if (!rcr_encrypt_normalized(in, out, &ctx, variant, hmac_ctx)) {
            // Clear sensitive memory
            OPENSSL_cleanse(password, sizeof(password));
            OPENSSL_cleanse(master_key, sizeof(master_key));
            OPENSSL_cleanse(enc_key_kdf, sizeof(enc_key_kdf));
            OPENSSL_cleanse(iv_kdf, sizeof(iv_kdf));
            OPENSSL_cleanse(auth_key_kdf, sizeof(auth_key_kdf));
            //OPENSSL_cleanse(buf, sizeof(buf));
            OPENSSL_cleanse(&ctx, sizeof(RCR_CTX));

            // Close and remove partial output
            if (out) {
                fclose(out);
                remove(outputname);
            }
            if (in) fclose(in);

            printf("Encryption/HMAC failed\n");
            return 1;
        }

        // Finalize HMAC
        uint8_t tag[HMAC_TAG_SIZE];
        if (!finalize_hmac(hmac_ctx, tag, HMAC_TAG_SIZE)) {
            // Clear sensitive memory
            OPENSSL_cleanse(password, sizeof(password));
            OPENSSL_cleanse(master_key, sizeof(master_key));
            OPENSSL_cleanse(enc_key_kdf, sizeof(enc_key_kdf));
            OPENSSL_cleanse(iv_kdf, sizeof(iv_kdf));
            OPENSSL_cleanse(auth_key_kdf, sizeof(auth_key_kdf));
            //OPENSSL_cleanse(buf, sizeof(buf));
            OPENSSL_cleanse(&ctx, sizeof(RCR_CTX));

            // Close and remove partial output
            if (out) {
                fclose(out);
                remove(outputname);
            }
            if (in) fclose(in);

            printf("HMAC finalize failed\n");
            return 1;
        }

        // Append tag to file
        fwrite(tag, 1, HMAC_TAG_SIZE, out);

        // Close files
        fclose(in);
        fclose(out);

        printf("Operation completed successfully. Output saved to '%s'.\n", outputname);
        return 0;

    }

    // Decrypting

    else if(strcmp(operation, "dec") == 0)
    {
        // Open input and output files
        FILE *in = fopen(filename, "rb");
        if (!in) { perror("Error opening input file"); return 1; }
        FILE *out = fopen(outputname, "wb");
        if (!out) { perror("Error opening output file"); fclose(in); return 1; }
    
        // Get file size
        fseek(in, 0, SEEK_END);
        long filesize = ftell(in);
        rewind(in);
    
        // Read variant byte
        uint8_t variant_byte;
        fread(&variant_byte, 1, 1, in);
        if (variant_byte != 32 && variant_byte != 64) { 
            // Clear sensitive memory
            OPENSSL_cleanse(password, sizeof(password));
            OPENSSL_cleanse(master_key, sizeof(master_key));
            OPENSSL_cleanse(enc_key_kdf, sizeof(enc_key_kdf));
            OPENSSL_cleanse(iv_kdf, sizeof(iv_kdf));
            OPENSSL_cleanse(auth_key_kdf, sizeof(auth_key_kdf));
            //OPENSSL_cleanse(buf, sizeof(buf));
            //OPENSSL_cleanse(&ctx, sizeof(RCR_CTX));

            // Close and remove partial output
            if (out) {
                fclose(out);
                remove(outputname);
            }
            if (in) fclose(in);

            printf("Invalid RCR variant\n"); 
            return 1; 
        }
        variant = variant_byte;
    
        // Ciphertext length (exclude variant byte + HMAC tag)
        long cipher_len = filesize - 1 - HMAC_TAG_SIZE;
    
        // Initialize RCR context
        RCR_CTX ctx;
        rcr_key_setup(&ctx, enc_key_kdf);
        rcr_iv_setup(&ctx, iv_kdf);
    
        // Initialize HMAC
        EVP_MAC_CTX *hmac_ctx = init_hmac(auth_key_kdf, AUTH_KEY_LEN);
        if (!hmac_ctx) { 
            // Clear sensitive memory
            OPENSSL_cleanse(password, sizeof(password));
            OPENSSL_cleanse(master_key, sizeof(master_key));
            OPENSSL_cleanse(enc_key_kdf, sizeof(enc_key_kdf));
            OPENSSL_cleanse(iv_kdf, sizeof(iv_kdf));
            OPENSSL_cleanse(auth_key_kdf, sizeof(auth_key_kdf));
            //OPENSSL_cleanse(buf, sizeof(buf));
            OPENSSL_cleanse(&ctx, sizeof(RCR_CTX));

            // Close and remove partial output
            if (out) {
                fclose(out);
                remove(outputname);
            }
            if (in) fclose(in);

            printf("HMAC init failed\n"); 
            return 1; 
        }
    
        // Include variant byte in HMAC
        update_hmac(hmac_ctx, &variant_byte, 1);
    
        // Read stored HMAC tag
        uint8_t stored_tag[HMAC_TAG_SIZE];
        fseek(in, filesize - HMAC_TAG_SIZE, SEEK_SET);
        fread(stored_tag, 1, HMAC_TAG_SIZE, in);
    
        // Rewind to start of ciphertext
        rewind(in);
        fseek(in, 1, SEEK_SET); // skip variant byte
    
        uint8_t buf[4096];
        long remaining = cipher_len;
    
        if (!rcr_decrypt_normalized(in, out, &ctx, variant,
                                    hmac_ctx, remaining)) {
                                        // Clear sensitive memory
            OPENSSL_cleanse(password, sizeof(password));
            OPENSSL_cleanse(master_key, sizeof(master_key));
            OPENSSL_cleanse(enc_key_kdf, sizeof(enc_key_kdf));
            OPENSSL_cleanse(iv_kdf, sizeof(iv_kdf));
            OPENSSL_cleanse(auth_key_kdf, sizeof(auth_key_kdf));
            OPENSSL_cleanse(buf, sizeof(buf));
            OPENSSL_cleanse(&ctx, sizeof(RCR_CTX));

            // Close and remove partial output
            if (out) {
                fclose(out);
                remove(outputname);
            }
            if (in) fclose(in);

            printf("Decryption/HMAC failed\n");
            return 1;
        }
        
    
        // Finalize HMAC
        uint8_t computed_tag[HMAC_TAG_SIZE];
        if (!finalize_hmac(hmac_ctx, computed_tag, HMAC_TAG_SIZE)) {
            // Clear sensitive memory
            OPENSSL_cleanse(password, sizeof(password));
            OPENSSL_cleanse(master_key, sizeof(master_key));
            OPENSSL_cleanse(enc_key_kdf, sizeof(enc_key_kdf));
            OPENSSL_cleanse(iv_kdf, sizeof(iv_kdf));
            OPENSSL_cleanse(auth_key_kdf, sizeof(auth_key_kdf));
            OPENSSL_cleanse(buf, sizeof(buf));
            OPENSSL_cleanse(&ctx, sizeof(RCR_CTX));

            // Close and remove partial output
            if (out) {
                fclose(out);
                remove(outputname);
            }
            if (in) fclose(in);

            printf("HMAC finalize failed\n");
            return 1;
        }
    
        // Verify HMAC
        if (CRYPTO_memcmp(stored_tag, computed_tag, HMAC_TAG_SIZE) != 0) {
            // Clear sensitive memory
            OPENSSL_cleanse(password, sizeof(password));
            OPENSSL_cleanse(master_key, sizeof(master_key));
            OPENSSL_cleanse(enc_key_kdf, sizeof(enc_key_kdf));
            OPENSSL_cleanse(iv_kdf, sizeof(iv_kdf));
            OPENSSL_cleanse(auth_key_kdf, sizeof(auth_key_kdf));
            OPENSSL_cleanse(buf, sizeof(buf));
            OPENSSL_cleanse(&ctx, sizeof(RCR_CTX));

            // Close and remove partial output
            if (out) {
                fclose(out);
                remove(outputname);
            }
            if (in) fclose(in);

            printf("AUTH FAILED\n");
            return 1;
        }
    
        fclose(in);
        fclose(out);
        printf("Decryption successful. Output saved to '%s'.\n", outputname);
    }
 
}