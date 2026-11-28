/*
 * libFuzzer harness for the feature line parser and the scorer, using the
 * committed model. KOR_FUZZ_MODEL is the model path, set by CMakeLists.txt.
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

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    kor_features features;
    kor_result result;
    kor_status status;
    if (data == NULL) {
        return 0;
    }
    status = kor_features_parse((const char *)data, size, &features);
    if (status != KOR_OK) {
        if (status != KOR_ERR_JSON && status != KOR_ERR_TOO_LARGE && status != KOR_ERR_MEMORY) {
            abort();
        }
        return 0;
    }
    status = kor_score(model, &features, &result);
    if (status == KOR_OK) {
        fuzz_check_result(&result);
    } else if (status != KOR_ABSTAIN) {
        abort();
    }
    return 0;
}
