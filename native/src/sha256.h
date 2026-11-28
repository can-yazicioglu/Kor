/* Internal SHA-256 (FIPS 180-4), used only for the model integrity digest. */
#ifndef KOR_SHA256_H
#define KOR_SHA256_H

#include <stddef.h>
#include <stdint.h>

#define KOR_SHA256_SIZE 32
#define KOR_SHA256_HEX_LENGTH ((size_t)2 * KOR_SHA256_SIZE)

typedef struct kor_sha256 {
    uint32_t state[8];
    uint64_t length;
    unsigned char block[64];
    size_t used;
} kor_sha256;

void kor_sha256_init(kor_sha256 *context);
void kor_sha256_update(kor_sha256 *context, const void *data, size_t length);
void kor_sha256_final(kor_sha256 *context, unsigned char digest[KOR_SHA256_SIZE]);

#endif
