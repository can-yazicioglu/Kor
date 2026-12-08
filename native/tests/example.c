/*
 * The C API example of native/README.md as a complete program. It scores one
 * feature line with the model and the reliability policy, and it uses only
 * the public header and the kor_score library. ctest builds it in the build
 * tree, and tools/check_install.py builds it against installed copies.
 *
 *   kor_example MODEL.json POLICY.json 'FEATURE LINE'
 *
 * Exits with 0 when the line was scored or abstained, 1 when a file cannot
 * be read or the model, the policy or the line is refused, and 2 for a usage
 * error.
 */
#include <stdio.h>
#include <string.h>

#include <kor/score.h>

/* model_text and policy_text hold the bytes of models/demo_model.json and
   models/reliability_policy.json, and line holds one feature line. Returns 0
   when the line was scored or abstained, and -1 when something was refused. */
int score_one(const char *model_text, size_t model_length, const char *policy_text, size_t policy_length,
              const char *line)
{
    kor_model *model = NULL;
    kor_policy *policy = NULL;
    kor_features features;
    kor_result result;
    kor_calibrated calibrated;
    kor_status status = kor_model_load(model_text, model_length, &model);
    if (status == KOR_OK) {
        /* The policy must have been made for this model file. */
        status = kor_policy_load(policy_text, policy_length, model, &policy);
    }
    if (status != KOR_OK) {
        (void)fprintf(stderr, "model or policy refused: %s\n", kor_status_string(status));
        kor_model_free(model);
        return -1;
    }
    status = kor_features_parse(line, strlen(line), &features);
    if (status == KOR_OK && kor_score(model, &features, &result) == KOR_OK) {
        (void)printf("risk %d: %s\n", result.risk_score, result.reasons[0]);
        /* Only a result that kor_score() returned with KOR_OK has a probability to calibrate. */
        if (kor_calibrate(policy, result.probability, &calibrated) == KOR_OK) {
            (void)printf("calibrated %d: %s\n", calibrated.risk_score, kor_action_name(calibrated.action));
        } else {
            (void)printf("no calibrated score: %s\n", kor_action_name(calibrated.action));
        }
    } else if (status == KOR_OK) {
        /* The model abstained, so there is no score to calibrate. */
        (void)printf("no score: %s\n", kor_action_name(KOR_ACTION_REVIEW_UNSCORED));
    } else {
        (void)fprintf(stderr, "line refused: %s\n", kor_status_string(status));
    }
    kor_policy_free(policy);
    kor_model_free(model);
    return status == KOR_OK ? 0 : -1;
}

/* Room for the largest accepted file and one more byte, which shows that a file is too large. */
static char model_buffer[KOR_MAX_MODEL_BYTES + 1];
static char policy_buffer[KOR_MAX_POLICY_BYTES + 1];

/* Reads a whole file of fewer than size bytes into buffer. Returns 0 on success. */
static int read_file(const char *path, char *buffer, size_t size, size_t *length)
{
    FILE *file = fopen(path, "rb");
    int failed = file == NULL;
    *length = 0;
    if (!failed) {
        *length = fread(buffer, 1, size, file);
        failed = ferror(file) || *length == size;
    }
    if (file != NULL && fclose(file) != 0) {
        failed = 1;
    }
    if (failed) {
        (void)fprintf(stderr, "kor_example: %s: cannot read the file, or it is too large\n", path);
        return -1;
    }
    return 0;
}

int main(int argc, char **argv)
{
    size_t model_length = 0;
    size_t policy_length = 0;
    if (argc != 4) {
        (void)fputs("usage: kor_example MODEL.json POLICY.json 'FEATURE LINE'\n", stderr);
        return 2;
    }
    if (read_file(argv[1], model_buffer, sizeof model_buffer, &model_length) != 0 ||
        read_file(argv[2], policy_buffer, sizeof policy_buffer, &policy_length) != 0 ||
        score_one(model_buffer, model_length, policy_buffer, policy_length, argv[3]) != 0) {
        return 1;
    }
    return fflush(stdout) == 0 ? 0 : 1;
}
