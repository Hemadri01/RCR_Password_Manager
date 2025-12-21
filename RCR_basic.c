#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define KEY_BYTES 32     /* 256-bit key */
#define IV_BYTES  48     /* 384-bit IV  */

#define Y_LOGICAL 260
#define Y_PHYSICAL (Y_LOGICAL * 2)

#define P_LOGICAL 256
#define P_PHYSICAL (2 * P_LOGICAL)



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
        s = (s + key[j]) & 0xFFFFFFFF;
        s0 = IP[s & 0xFF];
        s = ROTL32(s, 8) ^ s0;
    }

    for (int j = 0; j < KEY_BYTES; j++) {
        s = (s + key[j]) & 0xFFFFFFFF;
        s0 = IP[s & 0xFF];
        s ^= ROTL32(s, 8) + s0;
    }

    for (int i = -3, j = 0; i <= 256; i++) {
        s = (s + key[j]) & 0xFFFFFFFF;
        s0 = IP[s & 0xFF];
        s = ROTL32(s, 8) ^ s0;
        YIDX(ctx,i) = s;
        j = (j+1) % KEY_BYTES;
    }

    ctx->s = s;

}














void rcr_iv_setup(RCR_CTX *ctx, const uint8_t iv[IV_BYTES])
{
    uint32_t v = ((YIDX(ctx,0) >> 16) & 0xFF) ^ iv[0];
    uint32_t d = ((iv[1 % IV_BYTES] ^ (YIDX(ctx,1) >> 16)) & 0xFF) | 1;
    uint32_t s0;

    for (int i = 0; i < 256; i++) {
        ctx->Pp[i] = v;
        v = (v + d) & 0xFFFFFFFF;
    }

    ctx->s = (v << 24) ^ (d << 16) ^ (ctx->Pp[254] << 8) ^ ctx->Pp[255];

    ctx->s ^= (YIDX(ctx,-3) + YIDX(ctx,256)) & 0xFFFFFFFF;

    /* Loop A */
    for (int i = 0; i < IV_BYTES; i++) {
        ctx->s += (iv[i] + YIDX(ctx,-3+ i)) & 0xFFFFFFFF;
        s0 = ctx->Pp[ctx->s & 0xFF];
        ctx->EIV[i] = s0;
        ctx->s = ROTL32(ctx->s, 8) ^ s0;
    }

    /* Loop B */
    for (int i = 0; i < IV_BYTES; i++) {
        ctx->s += (ctx->EIV[(i + IV_BYTES - 1) % IV_BYTES] + YIDX(ctx,256 - i)) & 0xFFFFFFFF;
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
        ctx->s = (ROTL32(ctx->s, 8) + YIDX(ctx,256)) & 0xFFFFFFFF;
        YIDX(ctx,-3) = (YIDX(ctx,-3) + ctx->s ^ YIDX(ctx, x0)) & 0xFFFFFFFF;
        Y_rotate(ctx, YIDX(ctx,256));
    }

    ctx->s = (ctx->s + YIDX(ctx,26) + YIDX(ctx,153) + YIDX(ctx,208)) & 0xFFFFFFFF;

    if (ctx->s == 0) {
        ctx->s = ((KEY_BYTES * 8) + ((IV_BYTES * 8) << 16) + 0x87654321) & 0xFFFFFFFF;
    }
}















uint32_t rcr_R2(RCR_CTX *ctx)
{
    uint8_t t = ctx->Pp[0];
    ctx->Pp[0] = ctx->Pp[YIDX(ctx,185) & 0xFF];
    ctx->Pp[YIDX(ctx,185) & 0xFF] = t;
    P_rotate(ctx);

    ctx->s = (ctx->s + YIDX(ctx, ctx->Pp[72]) - YIDX(ctx, ctx->Pp[239])) & 0xFFFFFFFF;
    ctx->s = ROTL32(ctx->s, 19);

    uint32_t Z = ((ctx->s ^ YIDX(ctx,-1)) + YIDX(ctx, ctx->Pp[208])) & 0xFFFFFFFF;

    uint32_t ynew = ((ROTL32(ctx->s,14) ^ YIDX(ctx,-3)) + YIDX(ctx, ctx->Pp[153])) & 0xFFFFFFFF;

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

    ctx->s = (ctx->s + YIDX(ctx, ctx->Pp[72]) - YIDX(ctx, ctx->Pp[239])) & 0xFFFFFFFF;
    ctx->s = ROTL32(ctx->s, 19);

    Z1 = ((ROTL32(ctx->s,25) ^ YIDX(ctx,256)) + YIDX(ctx, ctx->Pp[26])) & 0xFFFFFFFF;

    Z2 = ((ctx->s ^ YIDX(ctx,-1)) + YIDX(ctx, ctx->Pp[208])) & 0xFFFFFFFF;

    uint32_t ynew = ((ROTL32(ctx->s,14) ^ YIDX(ctx,-3)) + YIDX(ctx, ctx->Pp[153])) & 0xFFFFFFFF;

    Y_rotate(ctx, ynew);
    return ((uint64_t)Z1 << 32) | Z2;
}
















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










int main() {
    char operation[4];
    uint8_t key[KEY_BYTES];
    uint8_t iv[IV_BYTES];
    char filename[256];
    char outputname[256];

    // Ask the user for input parameters
    printf("Enter operation (enc/dec): ");
    scanf("%s", operation);
    
    if (strcmp(operation, "enc") != 0 && strcmp(operation, "dec") != 0) {
        printf("Invalid operation. Please enter 'enc' or 'dec'.\n");
        return 1;
    }

    // Get key input (256-bit = 32 bytes)
    printf("Enter 256-bit key (32 bytes as a hexadecimal string): ");
    for (int i = 0; i < KEY_BYTES; i++) {
        unsigned int byte;
        scanf("%2x", &byte);
        key[i] = (uint8_t)byte;
    }

    // Get IV input (384-bit = 48 bytes)
    printf("Enter 384-bit IV (48 bytes as a hexadecimal string): ");
    for (int i = 0; i < IV_BYTES; i++) {
        unsigned int byte;
        scanf("%2x", &byte);
        iv[i] = (uint8_t)byte;
    }

    // Get filenames for input and output files
    printf("Enter input filename: ");
    scanf("%s", filename);
    printf("Enter output filename: ");
    scanf("%s", outputname);

    // Initialize the RCR context
    RCR_CTX ctx;
    rcr_key_setup(&ctx, key);
    rcr_iv_setup(&ctx, iv);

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

    // Perform encryption or decryption based on the operation
    int variant = 32;  // You can choose 32-bit variant or 64-bit variant
    rcr_crypt(in, out, &ctx, variant);

    // Close files
    fclose(in);
    fclose(out);

    printf("Operation completed successfully. Output saved to '%s'.\n", outputname);
    return 0;
}