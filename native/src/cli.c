/*
 * kor-score: score JSON Lines feature objects with the Kor default model.
 *
 *   kor-score [--policy POLICY.json] MODEL.json < features.jsonl > results.jsonl
 *   kor-score --verify [--policy POLICY.json] MODEL.json
 *   kor-score --help | --version
 *
 * Every input line produces exactly one output line, in order. With
 * --policy, each scored or abstained line also holds the calibrated score
 * and the policy's action. Exit codes: 0 success, 1 model, policy or I/O
 * failure, 2 usage error, 3 some input lines were not acceptable JSON (each
 * one is reported as an "error" line).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "json.h"
#include "kor/score.h"

#define MAX_LINE_BYTES ((size_t)64 * 1024)

static const char usage[] =
    "usage: kor-score [--policy POLICY.json] MODEL.json < features.jsonl\n"
    "       kor-score --verify [--policy POLICY.json] MODEL.json\n"
    "       kor-score --help | --version\n"
    "\n"
    "Reads one JSON object of the 11 model features per line and writes one\n"
    "JSON result per line. Missing or out-of-contract features abstain.\n"
    "--policy adds the calibrated score and action of a reliability policy.\n";

static int write_sink(void *context, const char *bytes, size_t length)
{
    return fwrite(bytes, 1, length, context) == length ? 0 : -1;
}

static int put(const char *text)
{
    return fputs(text, stdout) == EOF ? -1 : 0;
}

/* Options that kor-score accepts only as its single argument. */
static int is_lone_option(const char *argument)
{
    return strcmp(argument, "--help") == 0 || strcmp(argument, "-h") == 0 || strcmp(argument, "--version") == 0;
}

/*
 * Ends the output of --help or --version. Returns the exit code: 0, or 1
 * with a message when the text could not be written.
 */
static int finish_text(int failed)
{
    if (failed || fflush(stdout) != 0 || ferror(stdout)) {
        (void)fputs("kor-score: cannot write to standard output\n", stderr);
        return 1;
    }
    return 0;
}

static int put_number(double value)
{
    char buffer[KJ_REPR_SIZE];
    size_t length = kj_repr_double(value, buffer);
    return length == 0 ? -1 : write_sink(stdout, buffer, length);
}

static int put_string(const char *text)
{
    return kj_write_string(text, strlen(text), write_sink, stdout) == KOR_OK ? 0 : -1;
}

/*
 * Reads a whole file of at most `limit` bytes into a new buffer that the
 * caller frees. Returns KOR_ERR_ARGUMENT when the file cannot be read.
 */
static kor_status read_file(const char *path, size_t limit, char **buffer, size_t *length)
{
    FILE *file = fopen(path, "rb");
    kor_status status = KOR_OK;
    *buffer = NULL;
    *length = 0;
    if (file == NULL) {
        return KOR_ERR_ARGUMENT;
    }
    *buffer = malloc(limit + 1);
    if (*buffer == NULL) {
        (void)fclose(file);
        return KOR_ERR_MEMORY;
    }
    *length = fread(*buffer, 1, limit + 1, file);
    if (ferror(file)) {
        status = KOR_ERR_ARGUMENT;
    } else if (*length > limit) {
        status = KOR_ERR_TOO_LARGE;
    }
    if (fclose(file) != 0 && status == KOR_OK) {
        status = KOR_ERR_ARGUMENT;
    }
    if (status != KOR_OK) {
        free(*buffer);
        *buffer = NULL;
    }
    return status;
}

static kor_status load_model(const char *path, kor_model **model)
{
    char *buffer;
    size_t length;
    kor_status status = read_file(path, KOR_MAX_MODEL_BYTES, &buffer, &length);
    if (status == KOR_OK) {
        status = kor_model_load(buffer, length, model);
        free(buffer);
    }
    return status;
}

static kor_status load_policy(const char *path, const kor_model *model, kor_policy **policy)
{
    char *buffer;
    size_t length;
    kor_status status = read_file(path, KOR_MAX_POLICY_BYTES, &buffer, &length);
    if (status == KOR_OK) {
        status = kor_policy_load(buffer, length, model, policy);
        free(buffer);
    }
    return status;
}

/* Prints why a model or policy file was refused. */
static void report_refusal(const char *path, const char *what, kor_status status)
{
    if (status == KOR_ERR_ARGUMENT) {
        (void)fprintf(stderr, "kor-score: %s: cannot read the %s file\n", path, what);
    } else {
        (void)fprintf(stderr, "kor-score: %s: %s\n", path, kor_status_string(status));
    }
}

/*
 * Reads one line without its "\n" or "\r\n" ending. Returns 1 for a line, 0
 * at the end of input, -1 on a read error. buffer holds limit + 1 bytes. A
 * line longer than limit is consumed and reported through *too_long.
 */
static int read_line(FILE *input, char *buffer, size_t limit, size_t *length, int *too_long)
{
    int c;
    size_t used = 0;
    int any = 0;
    *too_long = 0;
    while ((c = getc(input)) != EOF) {
        any = 1;
        if (c == '\n') {
            break;
        }
        if (used <= limit) {
            buffer[used++] = (char)c;
        } else {
            *too_long = 1;
        }
    }
    if (ferror(input)) {
        return -1;
    }
    if (used > 0 && buffer[used - 1] == '\r') {
        used--;
    }
    if (used > limit) {
        *too_long = 1;
    }
    *length = used;
    return any ? 1 : 0;
}

static int put_integer(int value)
{
    char text[16];
    int written = snprintf(text, sizeof text, "%d", value);
    if (written < 0 || (size_t)written >= sizeof text) {
        return -1;
    }
    return put(text);
}

/*
 * The members that --policy adds after the model's own, ending the line.
 * An uncalibrated line, which abstained or whose calibration has no finite
 * result, gets null scores and the action review_unscored.
 */
static int write_policy_tail(const kor_policy *policy, const kor_calibrated *calibrated)
{
    if (calibrated == NULL) {
        if (put(",\"calibrated_score\":null,\"calibrated_probability\":null")) {
            return -1;
        }
    } else if (put(",\"calibrated_score\":") || put_integer(calibrated->risk_score) ||
               put(",\"calibrated_probability\":") || put_number(calibrated->probability)) {
        return -1;
    }
    if (put(",\"policy_action\":") ||
        put_string(kor_action_name(calibrated == NULL ? KOR_ACTION_REVIEW_UNSCORED : calibrated->action)) ||
        put(",\"policy_version\":") || put_string(kor_policy_version(policy))) {
        return -1;
    }
    return put("}\n");
}

static int write_scored(const kor_result *result, const char *version, const kor_policy *policy)
{
    size_t i;
    if (put("{\"status\":\"scored\",\"risk_score\":") || put_integer(result->risk_score) ||
        put(",\"probability\":") || put_number(result->probability) || put(",\"reasons\":[")) {
        return -1;
    }
    for (i = 0; i < result->reason_count; i++) {
        if ((i > 0 && put(",")) || put_string(result->reasons[i])) {
            return -1;
        }
    }
    if (put("],\"model_version\":") || put_string(version) || put(",\"contributions\":{")) {
        return -1;
    }
    for (i = 0; i < KOR_FEATURE_COUNT; i++) {
        if ((i > 0 && put(",")) || put_string(kor_feature_name((kor_feature)i)) || put(":") ||
            put_number(result->contributions[i])) {
            return -1;
        }
    }
    if (policy != NULL) {
        kor_calibrated calibrated;
        int calibrated_ok = kor_calibrate(policy, result->probability, &calibrated) == KOR_OK;
        return put("}") || write_policy_tail(policy, calibrated_ok ? &calibrated : NULL);
    }
    return put("}}\n");
}

static int write_abstained(const kor_policy *policy)
{
    if (policy == NULL) {
        return put("{\"status\":\"abstained\",\"risk_score\":null}\n");
    }
    return put("{\"status\":\"abstained\",\"risk_score\":null") || write_policy_tail(policy, NULL);
}

/* Returns 0, or prints why it stopped and returns -1. policy may be NULL. */
static int score_lines(const kor_model *model, const kor_policy *policy, int *rejected)
{
    char *line = malloc(MAX_LINE_BYTES + 1);
    int status = 0;
    if (line == NULL) {
        (void)fputs("kor-score: memory allocation failed\n", stderr);
        return -1;
    }
    for (;;) {
        size_t length = 0;
        int too_long = 0;
        int got = read_line(stdin, line, MAX_LINE_BYTES, &length, &too_long);
        kor_features features;
        kor_result result;
        kor_status parsed;
        int written;
        if (got <= 0) {
            if (got < 0) {
                (void)fputs("kor-score: cannot read standard input\n", stderr);
                status = -1;
            }
            break;
        }
        parsed = too_long ? KOR_ERR_TOO_LARGE : kor_features_parse(line, length, &features);
        if (parsed != KOR_OK) {
            *rejected = 1;
            written = put("{\"status\":\"error\",\"error\":") || put_string(kor_status_string(parsed)) ||
                      put("}\n");
        } else if (kor_score(model, &features, &result) == KOR_OK) {
            written = write_scored(&result, kor_model_version(model), policy);
        } else {
            written = write_abstained(policy);
        }
        if (written != 0) {
            (void)fputs("kor-score: cannot write the results\n", stderr);
            status = -1;
            break;
        }
    }
    free(line);
    return status;
}

int main(int argc, char **argv)
{
    const char *path;
    const char *policy_path = NULL;
    int verify = 0;
    int rejected = 0;
    int failed;
    int i;
    kor_model *model = NULL;
    kor_policy *policy = NULL;
    kor_status status;
    if (argc == 2 && strcmp(argv[1], "--version") == 0) {
        return finish_text(put("kor-score ") || put(kor_version()) || put("\n"));
    }
    if (argc == 2 && is_lone_option(argv[1])) {
        return finish_text(put(usage));
    }
    /* The last argument is the model file. A lone argument may not look like an option. */
    if (argc < 2 || (argc == 2 && argv[1][0] == '-')) {
        (void)fputs(usage, stderr);
        return 2;
    }
    /* With other arguments, --help, -h and --version are a usage error, never a file name. */
    for (i = 1; i < argc; i++) {
        if (is_lone_option(argv[i])) {
            (void)fputs(usage, stderr);
            return 2;
        }
    }
    for (i = 1; i < argc - 1; i++) {
        if (strcmp(argv[i], "--verify") == 0 && !verify) {
            verify = 1;
        } else if (strcmp(argv[i], "--policy") == 0 && policy_path == NULL && i + 1 < argc - 1) {
            policy_path = argv[++i];
        } else {
            (void)fputs(usage, stderr);
            return 2;
        }
    }
    path = argv[argc - 1];
    status = load_model(path, &model);
    if (status != KOR_OK) {
        report_refusal(path, "model", status);
        return 1;
    }
    if (policy_path != NULL) {
        status = load_policy(policy_path, model, &policy);
        if (status != KOR_OK) {
            report_refusal(policy_path, "policy", status);
            kor_model_free(model);
            return 1;
        }
    }
    if (verify) {
        failed = put("{\"status\":\"valid\",\"model_version\":") || put_string(kor_model_version(model)) ||
                 (policy != NULL && (put(",\"policy_version\":") || put_string(kor_policy_version(policy)))) ||
                 put("}\n");
    } else if (score_lines(model, policy, &rejected) != 0) {
        kor_policy_free(policy);
        kor_model_free(model);
        return 1;
    } else {
        failed = 0;
    }
    kor_policy_free(policy);
    kor_model_free(model);
    if (failed || fflush(stdout) != 0 || ferror(stdout)) {
        (void)fputs("kor-score: cannot write the results\n", stderr);
        return 1;
    }
    return rejected ? 3 : 0;
}
