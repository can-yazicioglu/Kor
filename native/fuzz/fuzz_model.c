/*
 * libFuzzer harness for the model loader and the scorer behind it.
 *
 * Mutated bytes almost never carry a matching SHA-256 digest, which would
 * keep the fuzzer in front of the integrity check. So each input is loaded
 * twice: as it is, and as a copy whose "digest" value is replaced by the
 * digest of the copy's own content, the way native/tools/make_golden.py
 * re-signs its model edits. The second load reaches the contract checks and,
 * when they pass, scores a few fixed attempts with the fuzzed model.
 */
#include "fuzz_common.h"
#include "sha256.h"

static int hash_sink(void *context, const char *bytes, size_t length)
{
    kor_sha256_update(context, bytes, length);
    return 0;
}

/* Finds the 64 bytes of the first "digest": "..." value, or returns NULL. */
static char *find_digest(char *text, size_t size)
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

/* Writes the digest of the content into the digest field. Returns 0 if it could. */
static int resign(char *text, size_t size)
{
    static const char hex[] = "0123456789abcdef";
    unsigned char digest[KOR_SHA256_SIZE];
    kj_document document;
    kor_sha256 context;
    kor_status status;
    char *field = find_digest(text, size);
    size_t skip = size >= 3 && memcmp(text, "\xEF\xBB\xBF", 3) == 0 ? 3 : 0;
    size_t i;
    /* kor_model_load() ignores a leading byte order mark, so the digest must too. */
    if (field == NULL || kj_parse(text + skip, size - skip, &document) != KOR_OK) {
        return -1;
    }
    kor_sha256_init(&context);
    status = kj_write_canonical(&document, kj_root(&document), "artifact_integrity", hash_sink, &context);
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

static void score_with(const kor_model *model)
{
    static const double numeric[3][9] = {
        {1, 1, 1, 0.0, 0.0, 1, 0.0, 1, 0},
        {9, 40, 6, 1.0, 12.0, 0, 9007199254740991.0, 0, 1},
        {3, 4, 1, 0.25, 1.5, 1, 20.0, 1, 0},
    };
    size_t i;
    for (i = 0; i < 3; i++) {
        kor_features features;
        kor_result result;
        kor_status status;
        features.attempts_2m = numeric[i][0];
        features.attempts_1h = numeric[i][1];
        features.distinct_accounts_2m = numeric[i][2];
        features.failed_ratio_24h = numeric[i][3];
        features.hour_deviation = numeric[i][4];
        features.typical_weekday = numeric[i][5];
        features.geo_velocity_kmh = numeric[i][6];
        features.device_managed = numeric[i][7];
        features.device_new = numeric[i][8];
        features.network_familiarity = (int)(i % 2);
        features.asn_category = (int)(i * 2 % 5);
        status = kor_score(model, &features, &result);
        if (status == KOR_OK) {
            fuzz_check_result(&result);
        } else if (status != KOR_ABSTAIN) {
            abort();
        }
    }
}

static void load(const char *text, size_t size)
{
    kor_model *model = NULL;
    kor_status status = kor_model_load(text, size, &model);
    if ((status == KOR_OK) != (model != NULL)) {
        abort();
    }
    if (model != NULL) {
        const char *version = kor_model_version(model);
        if (version == NULL || version[0] == '\0') {
            abort();
        }
        score_with(model);
        kor_model_free(model);
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char *copy;
    load((const char *)data, size);
    if (size == 0 || size > KOR_MAX_MODEL_BYTES) {
        return 0;
    }
    copy = malloc(size);
    if (copy == NULL) {
        return 0;
    }
    memcpy(copy, data, size);
    if (resign(copy, size) == 0) {
        load(copy, size);
    }
    free(copy);
    return 0;
}
