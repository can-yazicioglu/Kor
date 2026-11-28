/*
 * Internal strict JSON reader and canonical writer.
 *
 * Accepts RFC 8259 JSON in UTF-8 only: no comments, no trailing commas, no
 * NaN or Infinity, no byte order mark, no lone surrogates and no repeated
 * object keys. Object members are kept sorted by key, which is the order the
 * canonical writer needs.
 */
#ifndef KOR_JSON_H
#define KOR_JSON_H

#include <stddef.h>

#include "kor/score.h"

#define KJ_NONE ((size_t)-1)
#define KJ_MAX_DEPTH 32
#define KJ_MAX_VALUES ((size_t)32768)
#define KJ_MAX_NUMBER_LENGTH ((size_t)128)
/* Enough for any repr() of a double, including sign and terminating NUL. */
#define KJ_REPR_SIZE 32

typedef enum kj_type {
    KJ_NULL,
    KJ_FALSE,
    KJ_TRUE,
    KJ_NUMBER,
    KJ_STRING,
    KJ_ARRAY,
    KJ_OBJECT
} kj_type;

typedef struct kj_value {
    kj_type type;
    int is_integer;   /* KJ_NUMBER: the token had no fraction and no exponent */
    double number;    /* KJ_NUMBER: nearest double, which may be infinite */
    const char *text; /* KJ_STRING: decoded UTF-8 with a NUL after it. KJ_NUMBER: the source token */
    size_t length;    /* bytes in text, or the member count of KJ_ARRAY and KJ_OBJECT */
    const char *key;  /* object members: decoded key, NUL-terminated */
    size_t key_length;
    size_t first; /* first member, or KJ_NONE */
    size_t next;  /* next sibling, or KJ_NONE */
} kj_value;

typedef struct kj_document {
    kj_value *values; /* values[0] is the root */
    size_t count;
    size_t capacity;
    char *strings;
    size_t strings_used;
} kj_document;

/* Returns 0 on success, any other value to stop writing. */
typedef int (*kj_sink)(void *context, const char *bytes, size_t length);

kor_status kj_parse(const char *input, size_t length, kj_document *document);
void kj_free(kj_document *document);

const kj_value *kj_root(const kj_document *document);
const kj_value *kj_child(const kj_document *document, size_t index);
const kj_value *kj_member(const kj_document *document, const kj_value *object, const char *key);
int kj_is_string(const kj_value *value, const char *text);

/*
 * Writes value the way Python's json.dumps(value, sort_keys=True,
 * separators=(",", ":"), ensure_ascii=False, allow_nan=False) does. When
 * skip_key is not NULL, that member of the top-level object is left out.
 * Returns KOR_ERR_CONTRACT for a number Python would refuse (infinite).
 */
kor_status kj_write_canonical(const kj_document *document, const kj_value *value, const char *skip_key,
                              kj_sink sink, void *context);

/* Writes a JSON string literal with the same escaping as Python's json module. */
kor_status kj_write_string(const char *text, size_t length, kj_sink sink, void *context);

/*
 * Formats a finite double exactly as Python's repr(float) does and returns
 * the length, or 0 for NaN and infinity. buffer must hold KJ_REPR_SIZE bytes.
 */
size_t kj_repr_double(double value, char *buffer);

#endif
