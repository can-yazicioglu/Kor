#include "kor/score.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "json.h"
#include "sha256.h"

/*
 * Results match Python bit for bit only when a * b + c is not fused into one
 * rounding. GCC and Clang builds also pass -ffp-contract=off (CMakeLists.txt).
 */
#if defined(__clang__)
#pragma STDC FP_CONTRACT OFF
#elif defined(_MSC_VER)
#pragma fp_contract(off)
#endif

#define NUMERIC_COUNT 9
#define TRANSFORMED_COUNT 16
#define MAX_SAFE_INTEGER 9007199254740991.0

struct kor_model {
    char *version;
    double intercept;
    double mean[NUMERIC_COUNT];
    double scale[NUMERIC_COUNT];
    double coefficients[TRANSFORMED_COUNT];
};

static const char *const feature_names[KOR_FEATURE_COUNT] = {
    "attempts_2m",      "attempts_1h",         "distinct_accounts_2m", "failed_ratio_24h",
    "hour_deviation",   "typical_weekday",     "geo_velocity_kmh",     "network_familiarity",
    "asn_category",     "device_managed",      "device_new",
};

/* The same labels as LABELS in src/models/core.py. */
static const char *const feature_labels[KOR_FEATURE_COUNT] = {
    "Login attempts in 2 minutes",
    "Login attempts in 1 hour",
    "Distinct accounts in 2 minutes",
    "Failure ratio over 24 hours",
    "Deviation from usual login hour",
    "Usual weekday context",
    "Location change speed",
    "Network familiarity",
    "Network category",
    "Managed device status",
    "New device context",
};

/* Numeric features in model order, as indexes into feature_names. */
static const kor_feature numeric_features[NUMERIC_COUNT] = {
    KOR_ATTEMPTS_2M,    KOR_ATTEMPTS_1H,     KOR_DISTINCT_ACCOUNTS_2M, KOR_FAILED_RATIO_24H, KOR_HOUR_DEVIATION,
    KOR_TYPICAL_WEEKDAY, KOR_GEO_VELOCITY_KMH, KOR_DEVICE_MANAGED,      KOR_DEVICE_NEW,
};

static const char *const network_categories[] = {"familiar", "unfamiliar"};
static const char *const asn_categories[] = {"residential", "business", "cloud", "vpn", "unknown"};
#define NETWORK_CATEGORY_COUNT (sizeof network_categories / sizeof network_categories[0])
#define ASN_CATEGORY_COUNT (sizeof asn_categories / sizeof asn_categories[0])

static const char *const transformed_names[TRANSFORMED_COUNT] = {
    "attempts_2m",
    "attempts_1h",
    "distinct_accounts_2m",
    "failed_ratio_24h",
    "hour_deviation",
    "typical_weekday",
    "geo_velocity_kmh",
    "device_managed",
    "device_new",
    "network_familiarity=familiar",
    "network_familiarity=unfamiliar",
    "asn_category=residential",
    "asn_category=business",
    "asn_category=cloud",
    "asn_category=vpn",
    "asn_category=unknown",
};

const char *kor_feature_name(kor_feature feature)
{
    return (unsigned)feature < KOR_FEATURE_COUNT ? feature_names[feature] : NULL;
}

const char *kor_status_string(kor_status status)
{
    switch (status) {
    case KOR_OK:
        return "ok";
    case KOR_ABSTAIN:
        return "features are incomplete or outside the contract, so no score was produced";
    case KOR_ERR_ARGUMENT:
        return "a required argument was missing";
    case KOR_ERR_MEMORY:
        return "memory allocation failed";
    case KOR_ERR_TOO_LARGE:
        return "input exceeds a size, nesting or count limit";
    case KOR_ERR_JSON:
        return "input is not strict UTF-8 JSON or repeats an object key";
    case KOR_ERR_CONTRACT:
        return "model does not match the els-logistic-v1 contract";
    case KOR_ERR_INTEGRITY:
        return "model content does not match its artifact_integrity digest";
    default:
        return "unknown status";
    }
}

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

/* True when the UTF-8 text has a character other than Python whitespace. */
static int has_visible_text(const char *text, size_t length)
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

static int is_finite_number(const kj_value *value)
{
    return value != NULL && value->type == KJ_NUMBER && isfinite(value->number);
}

static int is_number_equal(const kj_value *value, double expected)
{
    return value != NULL && value->type == KJ_NUMBER && value->number == expected;
}

/* An array of exactly `count` strings equal to `names`. */
static int is_name_list(const kj_document *document, const kj_value *array, const char *const *names, size_t count)
{
    size_t member;
    size_t i = 0;
    if (array == NULL || array->type != KJ_ARRAY || array->length != count) {
        return 0;
    }
    for (member = array->first; member != KJ_NONE; member = kj_child(document, member)->next) {
        if (i >= count || !kj_is_string(kj_child(document, member), names[i])) {
            return 0;
        }
        i++;
    }
    return i == count;
}

static int is_lower_hex_digest(const kj_value *value)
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

static kor_status read_preprocessing(const kj_document *document, const kj_value *root, kor_model *model)
{
    const kj_value *preprocessing = kj_member(document, root, "preprocessing");
    const kj_value *numeric = kj_member(document, preprocessing, "numeric");
    const kj_value *categorical = kj_member(document, preprocessing, "categorical");
    const kj_value *field;
    const kj_value *categories;
    size_t member;
    size_t i = 0;
    if (numeric == NULL || numeric->type != KJ_ARRAY || numeric->length != NUMERIC_COUNT || categorical == NULL ||
        categorical->type != KJ_ARRAY || categorical->length != 2) {
        return KOR_ERR_CONTRACT;
    }
    for (member = numeric->first; member != KJ_NONE; member = field->next) {
        const kj_value *median;
        const kj_value *mean;
        const kj_value *scale;
        field = kj_child(document, member);
        median = kj_member(document, field, "median");
        mean = kj_member(document, field, "mean");
        scale = kj_member(document, field, "scale");
        if (i >= NUMERIC_COUNT || !kj_is_string(kj_member(document, field, "name"), feature_names[numeric_features[i]]) ||
            !is_finite_number(median) || !is_finite_number(mean) || !is_finite_number(scale) || !(scale->number > 0.0)) {
            return KOR_ERR_CONTRACT;
        }
        model->mean[i] = mean->number;
        model->scale[i] = scale->number;
        i++;
    }
    field = kj_child(document, categorical->first);
    categories = kj_member(document, field, "categories");
    if (!kj_is_string(kj_member(document, field, "name"), "network_familiarity") ||
        !is_name_list(document, categories, network_categories, NETWORK_CATEGORY_COUNT)) {
        return KOR_ERR_CONTRACT;
    }
    field = kj_child(document, field->next);
    categories = kj_member(document, field, "categories");
    if (!kj_is_string(kj_member(document, field, "name"), "asn_category") ||
        !is_name_list(document, categories, asn_categories, ASN_CATEGORY_COUNT)) {
        return KOR_ERR_CONTRACT;
    }
    return KOR_OK;
}

/*
 * The checks of validate_artifact() in src/models/core.py, plus the declared
 * semantics that app/model-adapter.js also requires. Those fields describe
 * how this code interprets the coefficients, so a model that declares
 * anything else is refused rather than silently misread.
 */
static kor_status read_model(const kj_document *document, kor_model *model)
{
    const kj_value *root = kj_root(document);
    const kj_value *version;
    const kj_value *thresholds;
    const kj_value *coefficients;
    const kj_value *intercept;
    const kj_value *integrity;
    const kj_value *item;
    size_t member;
    size_t i = 0;
    kor_status status;
    if (root == NULL || root->type != KJ_OBJECT) {
        return KOR_ERR_CONTRACT;
    }
    version = kj_member(document, root, "model_version");
    thresholds = kj_member(document, root, "threshold_policy");
    coefficients = kj_member(document, root, "coefficients");
    intercept = kj_member(document, root, "intercept");
    integrity = kj_member(document, root, "artifact_integrity");
    if (!kj_is_string(kj_member(document, root, "schema_version"), "els-logistic-v1") ||
        !is_name_list(document, kj_member(document, root, "feature_columns"), feature_names, KOR_FEATURE_COUNT) ||
        version == NULL || version->type != KJ_STRING || !has_visible_text(version->text, version->length) ||
        memchr(version->text, '\0', version->length) != NULL ||
        kj_member(document, root, "synthetic_only") == NULL ||
        kj_member(document, root, "synthetic_only")->type != KJ_TRUE || thresholds == NULL ||
        thresholds->type != KJ_OBJECT || thresholds->length != 2 ||
        !is_number_equal(kj_member(document, thresholds, "mfa_score"), 30.0) ||
        !is_number_equal(kj_member(document, thresholds, "review_score"), 70.0) ||
        !is_name_list(document, kj_member(document, root, "transformed_feature_order"), transformed_names,
                      TRANSFORMED_COUNT) ||
        coefficients == NULL || coefficients->type != KJ_ARRAY || coefficients->length != TRANSFORMED_COUNT ||
        !is_finite_number(intercept) ||
        !kj_is_string(kj_member(document, root, "missing_policy"), "abstain") ||
        !kj_is_string(kj_member(document, root, "unknown_category_policy"), "abstain") ||
        !kj_is_string(kj_member(document, root, "score_semantics"), "uncalibrated_synthetic_probability") ||
        !kj_is_string(kj_member(document, root, "score_rounding"), "floor(probability * 100 + 0.5)") ||
        !kj_is_string(kj_member(document, root, "explanation_semantics"),
                      "additive_log_odds_contribution_not_causality") ||
        integrity == NULL || integrity->type != KJ_OBJECT ||
        !kj_is_string(kj_member(document, integrity, "algorithm"), "sha256") ||
        !kj_is_string(kj_member(document, integrity, "canonicalization"),
                      "python_json_sort_keys_utf8_excluding_artifact_integrity") ||
        !kj_is_string(kj_member(document, integrity, "purpose"), "accidental_corruption_not_authenticity") ||
        !is_lower_hex_digest(kj_member(document, integrity, "digest"))) {
        return KOR_ERR_CONTRACT;
    }
    for (member = coefficients->first; member != KJ_NONE; member = item->next) {
        item = kj_child(document, member);
        if (i >= TRANSFORMED_COUNT || !is_finite_number(item)) {
            return KOR_ERR_CONTRACT;
        }
        model->coefficients[i++] = item->number;
    }
    status = read_preprocessing(document, root, model);
    if (status != KOR_OK) {
        return status;
    }
    model->intercept = intercept->number;
    model->version = malloc(version->length + 1);
    if (model->version == NULL) {
        return KOR_ERR_MEMORY;
    }
    memcpy(model->version, version->text, version->length + 1);
    return KOR_OK;
}

/* json.loads() on bytes, which the Python runtime uses, ignores a leading UTF-8 byte order mark. */
static void skip_byte_order_mark(const char **json, size_t *length)
{
    if (*length >= 3 && memcmp(*json, "\xEF\xBB\xBF", 3) == 0) {
        *json += 3;
        *length -= 3;
    }
}

static int hash_sink(void *context, const char *bytes, size_t length)
{
    kor_sha256_update(context, bytes, length);
    return 0;
}

static kor_status verify_digest(const kj_document *document)
{
    static const char hex[] = "0123456789abcdef";
    const kj_value *root = kj_root(document);
    const kj_value *expected = kj_member(document, kj_member(document, root, "artifact_integrity"), "digest");
    unsigned char digest[KOR_SHA256_SIZE];
    char text[2 * KOR_SHA256_SIZE];
    kor_sha256 context;
    kor_status status;
    size_t i;
    kor_sha256_init(&context);
    status = kj_write_canonical(document, root, "artifact_integrity", hash_sink, &context);
    if (status != KOR_OK) {
        return status;
    }
    kor_sha256_final(&context, digest);
    for (i = 0; i < KOR_SHA256_SIZE; i++) {
        text[2 * i] = hex[digest[i] >> 4];
        text[2 * i + 1] = hex[digest[i] & 0x0F];
    }
    return memcmp(text, expected->text, sizeof text) == 0 ? KOR_OK : KOR_ERR_INTEGRITY;
}

kor_status kor_model_load(const char *json, size_t length, kor_model **model)
{
    kj_document document;
    kor_model *loaded;
    kor_status status;
    if (model == NULL) {
        return KOR_ERR_ARGUMENT;
    }
    *model = NULL;
    if (json == NULL) {
        return KOR_ERR_ARGUMENT;
    }
    if (length > KOR_MAX_MODEL_BYTES) {
        return KOR_ERR_TOO_LARGE;
    }
    skip_byte_order_mark(&json, &length);
    status = kj_parse(json, length, &document);
    if (status != KOR_OK) {
        return status;
    }
    loaded = calloc(1, sizeof *loaded);
    if (loaded == NULL) {
        kj_free(&document);
        return KOR_ERR_MEMORY;
    }
    status = read_model(&document, loaded);
    if (status == KOR_OK) {
        status = verify_digest(&document);
    }
    kj_free(&document);
    if (status != KOR_OK) {
        kor_model_free(loaded);
        return status;
    }
    *model = loaded;
    return KOR_OK;
}

void kor_model_free(kor_model *model)
{
    if (model != NULL) {
        free(model->version);
        free(model);
    }
}

const char *kor_model_version(const kor_model *model)
{
    return model == NULL ? NULL : model->version;
}

void kor_features_init(kor_features *features)
{
    if (features == NULL) {
        return;
    }
    features->attempts_2m = NAN;
    features->attempts_1h = NAN;
    features->distinct_accounts_2m = NAN;
    features->failed_ratio_24h = NAN;
    features->hour_deviation = NAN;
    features->typical_weekday = NAN;
    features->geo_velocity_kmh = NAN;
    features->network_familiarity = KOR_MISSING;
    features->asn_category = KOR_MISSING;
    features->device_managed = NAN;
    features->device_new = NAN;
}

static double *numeric_slot(kor_features *features, kor_feature feature)
{
    switch (feature) {
    case KOR_ATTEMPTS_2M:
        return &features->attempts_2m;
    case KOR_ATTEMPTS_1H:
        return &features->attempts_1h;
    case KOR_DISTINCT_ACCOUNTS_2M:
        return &features->distinct_accounts_2m;
    case KOR_FAILED_RATIO_24H:
        return &features->failed_ratio_24h;
    case KOR_HOUR_DEVIATION:
        return &features->hour_deviation;
    case KOR_TYPICAL_WEEKDAY:
        return &features->typical_weekday;
    case KOR_GEO_VELOCITY_KMH:
        return &features->geo_velocity_kmh;
    case KOR_DEVICE_MANAGED:
        return &features->device_managed;
    case KOR_DEVICE_NEW:
        return &features->device_new;
    case KOR_NETWORK_FAMILIARITY:
    case KOR_ASN_CATEGORY:
    default:
        return NULL;
    }
}

static int category_index(const kj_value *value, const char *const *names, size_t count)
{
    size_t i;
    for (i = 0; i < count; i++) {
        if (kj_is_string(value, names[i])) {
            return (int)i;
        }
    }
    return KOR_MISSING;
}

kor_status kor_features_parse(const char *json, size_t length, kor_features *features)
{
    kj_document document;
    const kj_value *root;
    kor_status status;
    if (features == NULL) {
        return KOR_ERR_ARGUMENT;
    }
    kor_features_init(features);
    if (json == NULL) {
        return KOR_ERR_ARGUMENT;
    }
    skip_byte_order_mark(&json, &length);
    status = kj_parse(json, length, &document);
    if (status != KOR_OK) {
        return status;
    }
    root = kj_root(&document);
    /* Exactly the eleven names, as `set(row) != set(FEATURES)` requires in Python. */
    if (root->type == KJ_OBJECT && root->length == KOR_FEATURE_COUNT) {
        int complete = 1;
        size_t i;
        for (i = 0; i < KOR_FEATURE_COUNT && complete; i++) {
            complete = kj_member(&document, root, feature_names[i]) != NULL;
        }
        for (i = 0; i < KOR_FEATURE_COUNT && complete; i++) {
            const kj_value *value = kj_member(&document, root, feature_names[i]);
            double *slot = numeric_slot(features, (kor_feature)i);
            if (slot != NULL) {
                if (value->type == KJ_NUMBER) {
                    *slot = value->number;
                }
            } else if (i == KOR_NETWORK_FAMILIARITY) {
                features->network_familiarity = category_index(value, network_categories, NETWORK_CATEGORY_COUNT);
            } else {
                features->asn_category = category_index(value, asn_categories, ASN_CATEGORY_COUNT);
            }
        }
    }
    kj_free(&document);
    return KOR_OK;
}

static int is_count(double value)
{
    return value >= 1.0 && floor(value) == value;
}

static int is_flag(double value)
{
    return value == 0.0 || value == 1.0;
}

/* invalid_features() in src/models/core.py: any failure means abstain. */
static int features_in_contract(const kor_features *features)
{
    const double numeric[NUMERIC_COUNT] = {
        features->attempts_2m,     features->attempts_1h,      features->distinct_accounts_2m,
        features->failed_ratio_24h, features->hour_deviation,  features->typical_weekday,
        features->geo_velocity_kmh, features->device_managed,  features->device_new,
    };
    size_t i;
    for (i = 0; i < NUMERIC_COUNT; i++) {
        if (!isfinite(numeric[i]) || numeric[i] < 0.0 || numeric[i] > MAX_SAFE_INTEGER) {
            return 0;
        }
    }
    return is_count(features->attempts_2m) && is_count(features->attempts_1h) &&
           is_count(features->distinct_accounts_2m) && is_flag(features->typical_weekday) &&
           is_flag(features->device_managed) && is_flag(features->device_new) &&
           features->failed_ratio_24h <= 1.0 && features->hour_deviation <= 12.0 &&
           features->attempts_2m <= features->attempts_1h && features->network_familiarity >= 0 &&
           (size_t)features->network_familiarity < NETWORK_CATEGORY_COUNT && features->asn_category >= 0 &&
           (size_t)features->asn_category < ASN_CATEGORY_COUNT;
}

static int is_digit(char c)
{
    return c >= '0' && c <= '9';
}

/*
 * "%.2f" with a '.' decimal point whatever LC_NUMERIC says. printf writes
 * ASCII digits in every locale and groups nothing without the ' flag, so a
 * positive value prints as digits, the locale's decimal point (one or more
 * bytes) and two digits. Rebuilding the text from those digits avoids
 * localeconv(), whose result other threads may overwrite.
 */
static int format_reason(char *out, size_t size, const char *label, double contribution)
{
    char number[KOR_REASON_SIZE];
    size_t digits = 0;
    size_t length;
    int written = snprintf(number, sizeof number, "%.2f", contribution);
    if (written < 0 || (size_t)written >= sizeof number) {
        return -1;
    }
    length = (size_t)written;
    while (digits < length && is_digit(number[digits])) {
        digits++;
    }
    if (digits == 0 || length < digits + 3 || !is_digit(number[length - 2]) || !is_digit(number[length - 1])) {
        return -1;
    }
    written = snprintf(out, size, "%s: positive model contribution (+%.*s.%s)", label, (int)digits, number,
                       number + length - 2);
    return written < 0 || (size_t)written >= size ? -1 : 0;
}

kor_status kor_score(const kor_model *model, const kor_features *features, kor_result *result)
{
    double values[TRANSFORMED_COUNT];
    kor_feature owners[TRANSFORMED_COUNT];
    double contributions[KOR_FEATURE_COUNT] = {0.0};
    double linear;
    double probability;
    int chosen[KOR_FEATURE_COUNT] = {0};
    size_t i;
    size_t n = 0;
    if (model == NULL || features == NULL || result == NULL) {
        return KOR_ERR_ARGUMENT;
    }
    memset(result, 0, sizeof *result);
    if (!features_in_contract(features)) {
        return KOR_ABSTAIN;
    }
    {
        const double raw[NUMERIC_COUNT] = {
            features->attempts_2m,     features->attempts_1h,     features->distinct_accounts_2m,
            features->failed_ratio_24h, features->hour_deviation, features->typical_weekday,
            features->geo_velocity_kmh, features->device_managed, features->device_new,
        };
        for (i = 0; i < NUMERIC_COUNT; i++) {
            values[n] = (raw[i] - model->mean[i]) / model->scale[i];
            owners[n++] = numeric_features[i];
        }
    }
    for (i = 0; i < NETWORK_CATEGORY_COUNT; i++) {
        values[n] = (size_t)features->network_familiarity == i ? 1.0 : 0.0;
        owners[n++] = KOR_NETWORK_FAMILIARITY;
    }
    for (i = 0; i < ASN_CATEGORY_COUNT; i++) {
        values[n] = (size_t)features->asn_category == i ? 1.0 : 0.0;
        owners[n++] = KOR_ASN_CATEGORY;
    }
    /* Same order of operations as predict_portable(), so the sums round identically. */
    linear = model->intercept;
    for (i = 0; i < TRANSFORMED_COUNT; i++) {
        double contribution = values[i] * model->coefficients[i];
        if (!isfinite(contribution)) {
            return KOR_ABSTAIN;
        }
        contributions[owners[i]] += contribution;
        linear += contribution;
    }
    if (!isfinite(linear)) {
        return KOR_ABSTAIN;
    }
    probability = linear >= 0.0 ? 1.0 / (1.0 + exp(-linear)) : exp(linear) / (1.0 + exp(linear));
    result->risk_score = (int)floor(probability * 100.0 + 0.5);
    result->probability = probability;
    memcpy(result->contributions, contributions, sizeof contributions);
    /* Up to three positive contributions, largest first, ties in feature order. */
    while (result->reason_count < KOR_MAX_REASONS) {
        size_t best = KOR_FEATURE_COUNT;
        for (i = 0; i < KOR_FEATURE_COUNT; i++) {
            if (!chosen[i] && contributions[i] > 0.0 && (best == KOR_FEATURE_COUNT || contributions[i] > contributions[best])) {
                best = i;
            }
        }
        if (best == KOR_FEATURE_COUNT) {
            break;
        }
        chosen[best] = 1;
        if (format_reason(result->reasons[result->reason_count], KOR_REASON_SIZE, feature_labels[best],
                          contributions[best]) != 0) {
            memset(result, 0, sizeof *result);
            return KOR_ABSTAIN;
        }
        result->reason_count++;
    }
    if (result->reason_count == 0) {
        memcpy(result->reasons[0], "Combined feature assessment", sizeof "Combined feature assessment");
        result->reason_count = 1;
    }
    return KOR_OK;
}
