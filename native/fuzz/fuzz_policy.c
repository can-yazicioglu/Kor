/*
 * libFuzzer harness for the reliability policy loader and the calibration
 * behind it, using the committed model. KOR_FUZZ_MODEL is the model path, set
 * by CMakeLists.txt.
 *
 * As in fuzz_model.c, each input is loaded twice: as it is, and as a copy
 * re-signed with the digest of its own content, so that mutations reach the
 * contract checks and the model binding. A policy that loads must give every
 * score from 0 to 100 a decision that never falls as the score rises, and
 * every calibration must be a probability whose score and action follow
 * from it.
 */
#include <stdio.h>

#include "fuzz_common.h"

#ifndef KOR_FUZZ_MODEL
#error "KOR_FUZZ_MODEL must name the model file"
#endif

int LLVMFuzzerInitialize(int *argc, char ***argv);

static kor_model *model;

/* NOLINTNEXTLINE(readability-non-const-parameter): libFuzzer fixes this signature. */
int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    FILE *file = fopen(KOR_FUZZ_MODEL, "rb");
    char *text = malloc(KOR_MAX_MODEL_BYTES + 1);
    size_t length;
    (void)argc;
    (void)argv;
    if (file == NULL || text == NULL) {
        abort();
    }
    length = fread(text, 1, KOR_MAX_MODEL_BYTES + 1, file);
    if (ferror(file) || fclose(file) != 0 || length > KOR_MAX_MODEL_BYTES ||
        kor_model_load(text, length, &model) != KOR_OK) {
        abort();
    }
    free(text);
    return 0;
}

static void check_policy(const kor_policy *policy)
{
    static const double probabilities[] = {0.0, -0.0, 5e-324, 1e-12, 0.05, 0.5, 0.95, 0.999999999999, 1.0};
    const char *version = kor_policy_version(policy);
    kor_action previous = KOR_ACTION_REVIEW_UNSCORED;
    int score;
    size_t i;
    if (version == NULL || version[0] == '\0' || kor_policy_action(policy, -1) != KOR_ACTION_REVIEW_UNSCORED ||
        kor_policy_action(policy, 101) != KOR_ACTION_REVIEW_UNSCORED) {
        abort();
    }
    for (score = 0; score <= 100; score++) {
        kor_action action = kor_policy_action(policy, score);
        if (action == KOR_ACTION_REVIEW_UNSCORED || action < previous || kor_action_name(action) == NULL) {
            abort();
        }
        previous = action;
    }
    for (i = 0; i < sizeof probabilities / sizeof probabilities[0]; i++) {
        kor_calibrated calibrated;
        kor_status status = kor_calibrate(policy, probabilities[i], &calibrated);
        if (status == KOR_OK) {
            if (!(calibrated.probability >= 0.0 && calibrated.probability <= 1.0) ||
                calibrated.risk_score != (int)floor(calibrated.probability * 100.0 + 0.5) ||
                calibrated.action != kor_policy_action(policy, calibrated.risk_score)) {
                abort();
            }
            fuzz_check_repr(calibrated.probability);
        } else if (status != KOR_ABSTAIN || calibrated.risk_score != 0 || calibrated.probability != 0.0 ||
                   calibrated.action != KOR_ACTION_REVIEW_UNSCORED) {
            abort();
        }
    }
}

static void load(const char *text, size_t size)
{
    kor_policy *policy = NULL;
    kor_status status = kor_policy_load(text, size, model, &policy);
    if ((status == KOR_OK) != (policy != NULL)) {
        abort();
    }
    /* A policy never fails with the model's own contract or integrity status. */
    if (status != KOR_OK && status != KOR_ERR_MEMORY && status != KOR_ERR_TOO_LARGE && status != KOR_ERR_JSON &&
        status != KOR_ERR_POLICY_CONTRACT && status != KOR_ERR_POLICY_INTEGRITY && status != KOR_ERR_POLICY_MODEL) {
        abort();
    }
    if (policy != NULL) {
        check_policy(policy);
        kor_policy_free(policy);
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char *copy;
    if (data == NULL) {
        return 0;
    }
    load((const char *)data, size);
    if (size == 0 || size > KOR_MAX_POLICY_BYTES) {
        return 0;
    }
    copy = malloc(size);
    if (copy == NULL) {
        return 0;
    }
    memcpy(copy, data, size);
    if (fuzz_resign(copy, size) == 0) {
        load(copy, size);
    }
    free(copy);
    return 0;
}
