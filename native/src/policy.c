/*
 * The reliability policy (els-reliability-policy-v1): validate_policy(),
 * apply_calibration() and policy_action() of
 * src/models/calibrate_reliability.py, and the runtime's binding of a policy
 * to the model file it was made for.
 */
#include "kor/score.h"

#include <math.h>
#include <stdlib.h>
#include <string.h>

#include "artifact.h"
#include "json.h"

/*
 * Results match Python bit for bit only when a * b + c is not fused into one
 * rounding. GCC and Clang builds also pass -ffp-contract=off (CMakeLists.txt).
 */
#if defined(__clang__)
#pragma STDC FP_CONTRACT OFF
#elif defined(_MSC_VER)
#pragma fp_contract(off)
#endif

/* validate_policy() allows at most this many characters in policy_version and model_version. */
#define MAX_VERSION_LENGTH 120
/* EPSILON in src/models/calibrate_reliability.py. A policy must state exactly this value. */
#define CALIBRATION_EPSILON 1e-12

struct kor_policy {
    char *version;
    double slope;
    double intercept;
    int has_mfa; /* thresholds.mfa is not null */
    int mfa;
    int has_review; /* thresholds.review is not null */
    int review;
};

/* policy_version and model_version: a string with visible text and at most 120 characters. */
static int is_version_text(const kj_value *value)
{
    return value != NULL && value->type == KJ_STRING && kor_has_visible_text(value->text, value->length) &&
           kor_code_point_count(value->text, value->length) <= MAX_VERSION_LENGTH;
}

/*
 * A threshold is null or a JSON integer from 0 to 100. Python's
 * `type(threshold) is int` refuses 20.0 and true, and reads -0 as 0.
 */
static int read_threshold(const kj_value *value, int *present, int *threshold)
{
    if (value == NULL) {
        return 0;
    }
    if (value->type == KJ_NULL) {
        *present = 0;
        *threshold = 0;
        return 1;
    }
    if (value->type == KJ_NUMBER && value->is_integer && value->number >= 0.0 && value->number <= 100.0) {
        *present = 1;
        *threshold = (int)value->number;
        return 1;
    }
    return 0;
}

/* `value == threshold` as Python compares a JSON value with an int: numbers by value, true as 1, false as 0. */
static int equals_integer(const kj_value *value, int threshold)
{
    if (value == NULL) {
        return 0;
    }
    switch (value->type) {
    case KJ_NUMBER:
        return value->number == (double)threshold;
    case KJ_TRUE:
        return threshold == 1;
    case KJ_FALSE:
        return threshold == 0;
    case KJ_NULL:
    case KJ_STRING:
    case KJ_ARRAY:
    case KJ_OBJECT:
    default:
        return 0;
    }
}

/*
 * selection.mfa and selection.review must state the same outcome as the
 * threshold: "feasible" is the JSON boolean (threshold is not None) and
 * "score_threshold" equals the threshold, where a missing score_threshold
 * reads as null, as dict.get() returns None for it.
 */
static int selection_matches(const kj_document *document, const kj_value *entry, int present, int threshold)
{
    const kj_value *feasible = kj_member(document, entry, "feasible");
    const kj_value *score = kj_member(document, entry, "score_threshold");
    if (feasible == NULL || feasible->type != (present ? KJ_TRUE : KJ_FALSE)) {
        return 0;
    }
    return present ? equals_integer(score, threshold) : score == NULL || score->type == KJ_NULL;
}

/* The checks of validate_policy() without its model binding. Every failure is a refusal there. */
static kor_status read_policy(const kj_document *document, kor_policy *policy)
{
    const kj_value *root = kj_root(document);
    const kj_value *version;
    const kj_value *calibration;
    const kj_value *slope;
    const kj_value *intercept;
    const kj_value *thresholds;
    const kj_value *selection;
    const kj_value *integrity;
    if (root == NULL || root->type != KJ_OBJECT) {
        return KOR_ERR_POLICY_CONTRACT;
    }
    version = kj_member(document, root, "policy_version");
    calibration = kj_member(document, root, "calibration");
    slope = kj_member(document, calibration, "slope");
    intercept = kj_member(document, calibration, "intercept");
    thresholds = kj_member(document, root, "thresholds");
    selection = kj_member(document, root, "selection");
    integrity = kj_member(document, root, "artifact_integrity");
    if (!kj_is_string(kj_member(document, root, "schema_version"), "els-reliability-policy-v1") ||
        !is_version_text(version) || memchr(version->text, '\0', version->length) != NULL ||
        !is_version_text(kj_member(document, root, "model_version")) ||
        !kor_is_lower_hex_digest(kj_member(document, root, "base_model_sha256")) ||
        !kor_is_lower_hex_digest(kj_member(document, root, "training_data_sha256")) ||
        !kor_is_lower_hex_digest(kj_member(document, root, "base_manifest_sha256")) ||
        !kj_is_string(kj_member(document, calibration, "method"), "sigmoid_logit") ||
        !kor_is_number_equal(kj_member(document, calibration, "epsilon"), CALIBRATION_EPSILON) ||
        !kor_is_finite_number(slope) || !(slope->number > 0.0) || !kor_is_finite_number(intercept) ||
        thresholds == NULL || thresholds->type != KJ_OBJECT || thresholds->length != 2 ||
        !read_threshold(kj_member(document, thresholds, "mfa"), &policy->has_mfa, &policy->mfa) ||
        !read_threshold(kj_member(document, thresholds, "review"), &policy->has_review, &policy->review) ||
        !selection_matches(document, kj_member(document, selection, "mfa"), policy->has_mfa, policy->mfa) ||
        !selection_matches(document, kj_member(document, selection, "review"), policy->has_review, policy->review) ||
        (policy->has_mfa && policy->has_review && policy->review < policy->mfa) ||
        !kj_is_string(kj_member(document, root, "missing_policy"), "abstain") ||
        !kj_is_string(kj_member(document, root, "unavailable_threshold_policy"), "missing_mfa_requires_review") ||
        !kj_is_string(kj_member(document, root, "score_semantics"), "calibrated_on_synthetic_validation_only") ||
        !kj_is_string(kj_member(document, selection, "unit"), "session_max_integer") || integrity == NULL ||
        integrity->type != KJ_OBJECT || !kj_is_string(kj_member(document, integrity, "algorithm"), "sha256") ||
        !kj_is_string(kj_member(document, integrity, "canonicalization"),
                      "python_json_sort_keys_utf8_excluding_artifact_integrity") ||
        !kj_is_string(kj_member(document, integrity, "purpose"), "accidental_corruption_not_authenticity") ||
        !kor_is_lower_hex_digest(kj_member(document, integrity, "digest"))) {
        return KOR_ERR_POLICY_CONTRACT;
    }
    policy->slope = slope->number;
    policy->intercept = intercept->number;
    policy->version = malloc(version->length + 1);
    if (policy->version == NULL) {
        return KOR_ERR_MEMORY;
    }
    memcpy(policy->version, version->text, version->length + 1);
    return KOR_OK;
}

/*
 * validate_policy(policy, model) compares model_version and
 * training_data_sha256 with the model, and RuntimeService compares
 * base_model_sha256 with the SHA-256 of the model file's bytes.
 */
static int is_bound_to(const kj_document *document, const kor_model *model)
{
    const kj_value *root = kj_root(document);
    const kj_value *version = kj_member(document, root, "model_version");
    const char *model_version = kor_model_version(model);
    const char *training = kor_model_training_digest(model);
    return version->length == strlen(model_version) && memcmp(version->text, model_version, version->length) == 0 &&
           training != NULL &&
           memcmp(kj_member(document, root, "training_data_sha256")->text, training, KOR_SHA256_HEX_LENGTH) == 0 &&
           memcmp(kj_member(document, root, "base_model_sha256")->text, kor_model_file_digest(model),
                  KOR_SHA256_HEX_LENGTH) == 0;
}

kor_status kor_policy_load(const char *json, size_t length, const kor_model *model, kor_policy **policy)
{
    kj_document document;
    kor_policy *loaded;
    kor_status status;
    if (policy == NULL) {
        return KOR_ERR_ARGUMENT;
    }
    *policy = NULL;
    if (json == NULL || model == NULL) {
        return KOR_ERR_ARGUMENT;
    }
    if (length > KOR_MAX_POLICY_BYTES) {
        return KOR_ERR_TOO_LARGE;
    }
    kor_skip_byte_order_mark(&json, &length);
    status = kj_parse(json, length, &document);
    if (status != KOR_OK) {
        return status;
    }
    loaded = calloc(1, sizeof *loaded);
    if (loaded == NULL) {
        kj_free(&document);
        return KOR_ERR_MEMORY;
    }
    status = read_policy(&document, loaded);
    if (status == KOR_OK) {
        status = kor_check_artifact_digest(&document);
        if (status == KOR_ERR_INTEGRITY) {
            status = KOR_ERR_POLICY_INTEGRITY;
        } else if (status == KOR_ERR_CONTRACT) {
            /* The content holds a number that Python's json.dumps() refuses, such as 1e400. */
            status = KOR_ERR_POLICY_CONTRACT;
        }
    }
    if (status == KOR_OK && !is_bound_to(&document, model)) {
        status = KOR_ERR_POLICY_MODEL;
    }
    kj_free(&document);
    if (status != KOR_OK) {
        kor_policy_free(loaded);
        return status;
    }
    *policy = loaded;
    return KOR_OK;
}

void kor_policy_free(kor_policy *policy)
{
    if (policy != NULL) {
        free(policy->version);
        free(policy);
    }
}

const char *kor_policy_version(const kor_policy *policy)
{
    return policy == NULL ? NULL : policy->version;
}

kor_action kor_policy_action(const kor_policy *policy, int risk_score)
{
    if (policy == NULL || risk_score < 0 || risk_score > 100) {
        return KOR_ACTION_REVIEW_UNSCORED;
    }
    if (policy->has_review && risk_score >= policy->review) {
        return KOR_ACTION_REVIEW;
    }
    /* Without a feasible MFA threshold no score is low enough to monitor only. */
    if (!policy->has_mfa) {
        return KOR_ACTION_REVIEW;
    }
    return risk_score >= policy->mfa ? KOR_ACTION_MFA : KOR_ACTION_MONITOR;
}

kor_status kor_calibrate(const kor_policy *policy, double probability, kor_calibrated *calibrated)
{
    double clamped;
    double linear;
    double value;
    if (policy == NULL || calibrated == NULL) {
        return KOR_ERR_ARGUMENT;
    }
    memset(calibrated, 0, sizeof *calibrated);
    calibrated->action = KOR_ACTION_REVIEW_UNSCORED;
    /* Not finite or outside [0, 1]: apply_calibration() returns None. NaN fails both comparisons. */
    if (!(probability >= 0.0 && probability <= 1.0)) {
        return KOR_ABSTAIN;
    }
    /* min(1 - epsilon, max(epsilon, probability)), in the same order of operations as Python. */
    clamped = probability > CALIBRATION_EPSILON ? probability : CALIBRATION_EPSILON;
    clamped = clamped < 1.0 - CALIBRATION_EPSILON ? clamped : 1.0 - CALIBRATION_EPSILON;
    linear = policy->slope * log(clamped / (1.0 - clamped)) + policy->intercept;
    if (!isfinite(linear)) {
        return KOR_ABSTAIN;
    }
    value = linear >= 0.0 ? 1.0 / (1.0 + exp(-linear)) : exp(linear) / (1.0 + exp(linear));
    calibrated->probability = value;
    calibrated->risk_score = (int)floor(100.0 * value + 0.5);
    calibrated->action = kor_policy_action(policy, calibrated->risk_score);
    return KOR_OK;
}

const char *kor_action_name(kor_action action)
{
    switch (action) {
    case KOR_ACTION_REVIEW_UNSCORED:
        return "review_unscored";
    case KOR_ACTION_MONITOR:
        return "monitor";
    case KOR_ACTION_MFA:
        return "mfa";
    case KOR_ACTION_REVIEW:
        return "review";
    default:
        return NULL;
    }
}
