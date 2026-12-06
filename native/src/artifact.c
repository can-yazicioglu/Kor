#include "artifact.h"

#include <math.h>
#include <string.h>

/* Python's str.strip() whitespace, decoded from UTF-8. Returns the sequence length, or 0. */
static size_t python_space_length(const unsigned char *at, size_t available)
{
    if (available >= 1 && ((at[0] >= 0x09 && at[0] <= 0x0D) || (at[0] >= 0x1C && at[0] <= 0x20))) {
        return 1;
    }
    if (available >= 2 && at[0] == 0xC2 && (at[1] == 0x85 || at[1] == 0xA0)) {
        return 2;
    }
    if (available >= 3) {
        unsigned code = (unsigned)(at[0] & 0x0F) << 12 | (unsigned)(at[1] & 0x3F) << 6 | (unsigned)(at[2] & 0x3F);
        if ((at[0] & 0xF0) == 0xE0 &&
            (code == 0x1680 || (code >= 0x2000 && code <= 0x200A) || code == 0x2028 || code == 0x2029 ||
             code == 0x202F || code == 0x205F || code == 0x3000)) {
            return 3;
        }
    }
    return 0;
}

int kor_has_visible_text(const char *text, size_t length)
{
    const unsigned char *at = (const unsigned char *)text;
    size_t i = 0;
    while (i < length) {
        size_t space = python_space_length(at + i, length - i);
        if (space == 0) {
            return 1;
        }
        i += space;
    }
    return 0;
}

size_t kor_code_point_count(const char *text, size_t length)
{
    const unsigned char *at = (const unsigned char *)text;
    size_t count = 0;
    size_t i;
    for (i = 0; i < length; i++) {
        /* Every code point has exactly one byte that is not a continuation byte. */
        if ((at[i] & 0xC0) != 0x80) {
            count++;
        }
    }
    return count;
}

int kor_is_finite_number(const kj_value *value)
{
    return value != NULL && value->type == KJ_NUMBER && isfinite(value->number);
}

int kor_is_number_equal(const kj_value *value, double expected)
{
    return value != NULL && value->type == KJ_NUMBER && value->number == expected;
}

int kor_is_lower_hex_digest(const kj_value *value)
{
    size_t i;
    if (value == NULL || value->type != KJ_STRING || value->length != KOR_SHA256_HEX_LENGTH) {
        return 0;
    }
    for (i = 0; i < value->length; i++) {
        char c = value->text[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
            return 0;
        }
    }
    return 1;
}

void kor_skip_byte_order_mark(const char **json, size_t *length)
{
    if (*length >= 3 && memcmp(*json, "\xEF\xBB\xBF", 3) == 0) {
        *json += 3;
        *length -= 3;
    }
}

static void to_hex(const unsigned char digest[KOR_SHA256_SIZE], char hex[KOR_SHA256_HEX_LENGTH])
{
    static const char digits[] = "0123456789abcdef";
    size_t i;
    for (i = 0; i < KOR_SHA256_SIZE; i++) {
        hex[2 * i] = digits[digest[i] >> 4];
        hex[2 * i + 1] = digits[digest[i] & 0x0F];
    }
}

void kor_sha256_hex(const void *data, size_t length, char hex[KOR_SHA256_HEX_LENGTH])
{
    unsigned char digest[KOR_SHA256_SIZE];
    kor_sha256 context;
    kor_sha256_init(&context);
    kor_sha256_update(&context, data, length);
    kor_sha256_final(&context, digest);
    to_hex(digest, hex);
}

static int hash_sink(void *context, const char *bytes, size_t length)
{
    kor_sha256_update(context, bytes, length);
    return 0;
}

kor_status kor_check_artifact_digest(const kj_document *document)
{
    const kj_value *root = kj_root(document);
    const kj_value *expected = kj_member(document, kj_member(document, root, "artifact_integrity"), "digest");
    unsigned char digest[KOR_SHA256_SIZE];
    char text[KOR_SHA256_HEX_LENGTH];
    kor_sha256 context;
    kor_status status;
    if (!kor_is_lower_hex_digest(expected)) {
        return KOR_ERR_CONTRACT;
    }
    kor_sha256_init(&context);
    status = kj_write_canonical(document, root, "artifact_integrity", hash_sink, &context);
    if (status != KOR_OK) {
        return status;
    }
    kor_sha256_final(&context, digest);
    to_hex(digest, text);
    return memcmp(text, expected->text, sizeof text) == 0 ? KOR_OK : KOR_ERR_INTEGRITY;
}
