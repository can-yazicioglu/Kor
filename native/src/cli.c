/*
 * kor-score: score JSON Lines feature objects with the Kor default model.
 *
 *   kor-score MODEL.json < features.jsonl > results.jsonl
 *   kor-score --verify MODEL.json
 *
 * Every input line produces exactly one output line, in order. Exit codes:
 * 0 success, 1 model or I/O failure, 2 usage error, 3 some input lines were
 * not acceptable JSON (each one is reported as an "error" line).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "json.h"
#include "kor/score.h"

#define MAX_LINE_BYTES ((size_t)64 * 1024)

static const char usage[] =
    "usage: kor-score MODEL.json < features.jsonl\n"
    "       kor-score --verify MODEL.json\n"
    "\n"
    "Reads one JSON object of the 11 model features per line and writes one\n"
    "JSON result per line. Missing or out-of-contract features abstain.\n";

static int write_sink(void *context, const char *bytes, size_t length)
{
    return fwrite(bytes, 1, length, context) == length ? 0 : -1;
}

static int put(const char *text)
{
    return fputs(text, stdout) == EOF ? -1 : 0;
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

/* Reads the whole file, refusing anything over the model size limit. */
static kor_status load_model(const char *path, kor_model **model)
{
    FILE *file = fopen(path, "rb");
    char *buffer;
    size_t length;
    kor_status status;
    if (file == NULL) {
        return KOR_ERR_ARGUMENT;
    }
    buffer = malloc(KOR_MAX_MODEL_BYTES + 1);
    if (buffer == NULL) {
        (void)fclose(file);
        return KOR_ERR_MEMORY;
    }
    length = fread(buffer, 1, KOR_MAX_MODEL_BYTES + 1, file);
    if (ferror(file)) {
        status = KOR_ERR_ARGUMENT;
    } else if (length > KOR_MAX_MODEL_BYTES) {
        status = KOR_ERR_TOO_LARGE;
    } else {
        status = kor_model_load(buffer, length, model);
    }
    free(buffer);
    if (fclose(file) != 0 && status == KOR_OK) {
        kor_model_free(*model);
        *model = NULL;
        status = KOR_ERR_ARGUMENT;
    }
    return status;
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

static int write_scored(const kor_result *result, const char *version)
{
    char score[8];
    size_t i;
    int written = snprintf(score, sizeof score, "%d", result->risk_score);
    if (written < 0 || (size_t)written >= sizeof score) {
        return -1;
    }
    if (put("{\"status\":\"scored\",\"risk_score\":") || put(score) || put(",\"probability\":") ||
        put_number(result->probability) || put(",\"reasons\":[")) {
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
    return put("}}\n");
}

/* Returns 0, or prints why it stopped and returns -1. */
static int score_lines(const kor_model *model, int *rejected)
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
            written = write_scored(&result, kor_model_version(model));
        } else {
            written = put("{\"status\":\"abstained\",\"risk_score\":null}\n");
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
    int verify = 0;
    int rejected = 0;
    int failed;
    kor_model *model = NULL;
    kor_status status;
    if (argc == 2 && (strcmp(argv[1], "--help") == 0 || strcmp(argv[1], "-h") == 0)) {
        return fputs(usage, stdout) == EOF ? 1 : 0;
    }
    if (argc == 3 && strcmp(argv[1], "--verify") == 0) {
        verify = 1;
        path = argv[2];
    } else if (argc == 2 && argv[1][0] != '-') {
        path = argv[1];
    } else {
        (void)fputs(usage, stderr);
        return 2;
    }
    status = load_model(path, &model);
    if (status != KOR_OK) {
        (void)fprintf(stderr, "kor-score: %s: %s\n", path,
                      status == KOR_ERR_ARGUMENT ? "cannot read the model file" : kor_status_string(status));
        return 1;
    }
    if (verify) {
        failed = put("{\"status\":\"valid\",\"model_version\":") || put_string(kor_model_version(model)) ||
                 put("}\n");
    } else if (score_lines(model, &rejected) != 0) {
        kor_model_free(model);
        return 1;
    } else {
        failed = 0;
    }
    kor_model_free(model);
    if (failed || fflush(stdout) != 0 || ferror(stdout)) {
        (void)fputs("kor-score: cannot write the results\n", stderr);
        return 1;
    }
    return rejected ? 3 : 0;
}
