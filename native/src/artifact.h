/*
 * Internal helpers shared by the model loader (score.c) and the reliability
 * policy loader (policy.c): the text and digest checks that both
 * validate_artifact() and validate_policy() apply, and the model fields that
 * bind a policy to one model file.
 */
#ifndef KOR_ARTIFACT_H
#define KOR_ARTIFACT_H

#include <stddef.h>

#include "json.h"
#include "kor/score.h"
#include "sha256.h"

/* True when the UTF-8 text has a character other than the whitespace that Python's str.strip() removes. */
int kor_has_visible_text(const char *text, size_t length);

/* The number of code points in valid UTF-8 text, which is what Python's len() counts. */
size_t kor_code_point_count(const char *text, size_t length);

/* A JSON number with a finite value. */
int kor_is_finite_number(const kj_value *value);

/* A JSON number equal to `expected`, as Python's == compares an int or float with a float. */
int kor_is_number_equal(const kj_value *value, double expected);

/* A string of exactly 64 lowercase hexadecimal characters. */
int kor_is_lower_hex_digest(const kj_value *value);

/* json.loads() on bytes, which the Python runtime uses, ignores a leading UTF-8 byte order mark. */
void kor_skip_byte_order_mark(const char **json, size_t *length);

/* The lowercase hexadecimal SHA-256 of the bytes, without a terminating NUL. */
void kor_sha256_hex(const void *data, size_t length, char hex[KOR_SHA256_HEX_LENGTH]);

/*
 * Compares the root object's artifact_integrity digest, which the caller has
 * checked is a lowercase hexadecimal string, with the SHA-256 of the root's
 * canonical JSON without artifact_integrity. Returns KOR_OK when they match,
 * KOR_ERR_INTEGRITY when they differ, and KOR_ERR_CONTRACT when the content
 * holds a number that Python's json.dumps() refuses to write.
 */
kor_status kor_check_artifact_digest(const kj_document *document);

/* The SHA-256 of the exact bytes the model was loaded from, as 64 hexadecimal characters without a NUL. */
const char *kor_model_file_digest(const kor_model *model);

/* The model's training_data_sha256 when it is a 64-character string, as 64 characters without a NUL, or NULL. */
const char *kor_model_training_digest(const kor_model *model);

#endif
