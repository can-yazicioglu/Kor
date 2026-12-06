/* Helpers shared by the libFuzzer harnesses. Each harness includes this once. */
#ifndef KOR_FUZZ_COMMON_H
#define KOR_FUZZ_COMMON_H

#include <math.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "json.h"
#include "kor/score.h"
#include "sha256.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

typedef struct fuzz_output {
    char *data;
    size_t length;
    size_t capacity;
} fuzz_output;

/* A kj_sink that appends to a growing buffer. */
static inline int fuzz_append(void *context, const char *bytes, size_t length)
{
    fuzz_output *target = context;
    size_t capacity;
    char *grown;
    if (length == 0) {
        return 0;
    }
    if (length > SIZE_MAX - target->length) {
        return -1;
    }
    capacity = target->capacity == 0 ? 256 : target->capacity;
    while (capacity < target->length + length) {
        if (capacity > SIZE_MAX / 2) {
            return -1;
        }
        capacity *= 2;
    }
    if (capacity != target->capacity) {
        grown = realloc(target->data, capacity);
        if (grown == NULL) {
            return -1;
        }
        target->data = grown;
        target->capacity = capacity;
    }
    memcpy(target->data + target->length, bytes, length);
    target->length += length;
    return 0;
}

static inline uint64_t fuzz_bits(double value)
{
    uint64_t bits;
    memcpy(&bits, &value, sizeof bits);
    return bits;
}

/* repr() of a finite double must read back as exactly the same double. */
static inline void fuzz_check_repr(double value)
{
    char text[KJ_REPR_SIZE];
    char *end = NULL;
    size_t length = kj_repr_double(value, text);
    if (!isfinite(value)) {
        if (length != 0) {
            abort();
        }
        return;
    }
    if (length == 0 || length >= KJ_REPR_SIZE || text[length] != '\0' ||
        fuzz_bits(strtod(text, &end)) != fuzz_bits(value) || end != text + length) {
        abort();
    }
}

/* What every successful kor_score() result must satisfy, and what the CLI writes from it. */
static inline void fuzz_check_result(const kor_result *result)
{
    fuzz_output output = {NULL, 0, 0};
    size_t i;
    if (!(result->probability >= 0.0 && result->probability <= 1.0) || result->risk_score < 0 ||
        result->risk_score > 100 || result->risk_score != (int)floor(result->probability * 100.0 + 0.5) ||
        result->reason_count < 1 || result->reason_count > KOR_MAX_REASONS) {
        abort();
    }
    fuzz_check_repr(result->probability);
    for (i = 0; i < KOR_FEATURE_COUNT; i++) {
        if (!isfinite(result->contributions[i])) {
            abort();
        }
        fuzz_check_repr(result->contributions[i]);
    }
    for (i = 0; i < result->reason_count; i++) {
        const char *end = memchr(result->reasons[i], '\0', KOR_REASON_SIZE);
        if (end == NULL || end == result->reasons[i]) {
            abort();
        }
        if (kj_write_string(result->reasons[i], (size_t)(end - result->reasons[i]), fuzz_append, &output) != KOR_OK) {
            free(output.data);
            return;
        }
    }
    free(output.data);
}

static inline int fuzz_hash_sink(void *context, const char *bytes, size_t length)
{
    kor_sha256_update(context, bytes, length);
    return 0;
}

/* Finds the 64 bytes of the first "digest": "..." value, or returns NULL. */
static inline char *fuzz_find_digest(char *text, size_t size)
{
    static const char key[] = "\"digest\"";
    size_t i;
    for (i = 0; i + sizeof key - 1 <= size; i++) {
        if (memcmp(text + i, key, sizeof key - 1) == 0) {
            size_t at = i + sizeof key - 1;
            while (at < size && (text[at] == ' ' || text[at] == '\n')) {
                at++;
            }
            if (at >= size || text[at] != ':') {
                return NULL;
            }
            at++;
            while (at < size && (text[at] == ' ' || text[at] == '\n')) {
                at++;
            }
            if (at >= size || text[at] != '"' || size - at - 1 < KOR_SHA256_HEX_LENGTH + 1 ||
                text[at + 1 + KOR_SHA256_HEX_LENGTH] != '"') {
                return NULL;
            }
            return text + at + 1;
        }
    }
    return NULL;
}

/*
 * Writes the digest of a model or policy text's own content into its digest
 * field, as native/tools/make_golden.py re-signs its edits, so that mutated
 * input gets past the integrity check. Returns 0 if it could.
 */
static inline int fuzz_resign(char *text, size_t size)
{
    static const char hex[] = "0123456789abcdef";
    unsigned char digest[KOR_SHA256_SIZE];
    kj_document document;
    kor_sha256 context;
    kor_status status;
    char *field = fuzz_find_digest(text, size);
    size_t skip = size >= 3 && memcmp(text, "\xEF\xBB\xBF", 3) == 0 ? 3 : 0;
    size_t i;
    /* The loaders ignore a leading byte order mark, so the digest must too. */
    if (field == NULL || kj_parse(text + skip, size - skip, &document) != KOR_OK) {
        return -1;
    }
    kor_sha256_init(&context);
    status = kj_write_canonical(&document, kj_root(&document), "artifact_integrity", fuzz_hash_sink, &context);
    kj_free(&document);
    if (status != KOR_OK) {
        return -1;
    }
    kor_sha256_final(&context, digest);
    for (i = 0; i < KOR_SHA256_SIZE; i++) {
        field[2 * i] = hex[digest[i] >> 4];
        field[2 * i + 1] = hex[digest[i] & 0x0F];
    }
    return 0;
}

#endif
