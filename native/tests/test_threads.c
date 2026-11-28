/*
 * Shares one loaded model between several threads that parse and score the
 * same attempts, and checks every result against a single-threaded run made
 * first. Built where POSIX threads exist. Run it under ThreadSanitizer to
 * look for data races:
 *
 *   kor_thread_tests MODEL.json
 */
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "kor/score.h"

#define THREAD_COUNT 4
#define ATTEMPT_COUNT 256
#define ROUND_COUNT 8
#define LINE_SIZE 512

static kor_model *model;
static char lines[ATTEMPT_COUNT][LINE_SIZE];
static kor_status expected_status[ATTEMPT_COUNT];
static kor_result expected[ATTEMPT_COUNT];

static const char *const networks[] = {"familiar", "unfamiliar", "office"};
static const char *const asns[] = {"residential", "business", "cloud", "vpn", "unknown"};

static uint64_t to_bits(double value)
{
    uint64_t bits;
    memcpy(&bits, &value, sizeof bits);
    return bits;
}

static int same_result(const kor_result *a, const kor_result *b)
{
    size_t i;
    if (a->risk_score != b->risk_score || to_bits(a->probability) != to_bits(b->probability) ||
        a->reason_count != b->reason_count) {
        return 0;
    }
    for (i = 0; i < KOR_FEATURE_COUNT; i++) {
        if (to_bits(a->contributions[i]) != to_bits(b->contributions[i])) {
            return 0;
        }
    }
    for (i = 0; i < a->reason_count; i++) {
        if (strcmp(a->reasons[i], b->reasons[i]) != 0) {
            return 0;
        }
    }
    return 1;
}

/* Parses and scores one line, as kor-score does. */
static kor_status score_line(const char *line, kor_result *result)
{
    kor_features features;
    kor_status status = kor_features_parse(line, strlen(line), &features);
    if (status != KOR_OK) {
        memset(result, 0, sizeof *result);
        return status;
    }
    return kor_score(model, &features, result);
}

static int make_lines(void)
{
    int i;
    for (i = 0; i < ATTEMPT_COUNT; i++) {
        int written = snprintf(lines[i], LINE_SIZE,
                               "{\"attempts_2m\": %d, \"attempts_1h\": %d, \"distinct_accounts_2m\": %d, "
                               "\"failed_ratio_24h\": %.3f, \"hour_deviation\": %.2f, \"typical_weekday\": %d, "
                               "\"geo_velocity_kmh\": %.1f, \"network_familiarity\": \"%s\", "
                               "\"asn_category\": \"%s\", \"device_managed\": %d, \"device_new\": %d}",
                               1 + i % 9, 4 + i % 13, 1 + i % 4, (i % 21) / 20.0, (i % 25) * 0.5, i % 2,
                               (i % 17) * 311.5, networks[i % 3], asns[i % 5], (i / 2) % 2, (i / 3) % 2);
        if (written < 0 || written >= LINE_SIZE) {
            return -1;
        }
    }
    return 0;
}

static void *worker(void *argument)
{
    int *mismatches = argument;
    int round;
    int i;
    for (round = 0; round < ROUND_COUNT; round++) {
        for (i = 0; i < ATTEMPT_COUNT; i++) {
            int index = (i + round * 37) % ATTEMPT_COUNT;
            kor_result result;
            kor_status status = score_line(lines[index], &result);
            if (status != expected_status[index] || (status == KOR_OK && !same_result(&result, &expected[index]))) {
                (*mismatches)++;
            }
        }
    }
    return NULL;
}

static int load_model(const char *path)
{
    FILE *file = fopen(path, "rb");
    char *text = malloc(KOR_MAX_MODEL_BYTES + 1);
    size_t length = 0;
    int failed = file == NULL || text == NULL;
    if (!failed) {
        length = fread(text, 1, KOR_MAX_MODEL_BYTES + 1, file);
        failed = ferror(file) || length > KOR_MAX_MODEL_BYTES;
    }
    if (file != NULL && fclose(file) != 0) {
        failed = 1;
    }
    if (!failed && kor_model_load(text, length, &model) != KOR_OK) {
        failed = 1;
    }
    free(text);
    return failed ? -1 : 0;
}

int main(int argc, char **argv)
{
    pthread_t threads[THREAD_COUNT];
    int mismatches[THREAD_COUNT] = {0};
    int started = 0;
    int total = 0;
    int scored = 0;
    int i;
    if (argc != 2) {
        (void)fputs("usage: kor_thread_tests MODEL.json\n", stderr);
        return 2;
    }
    if (load_model(argv[1]) != 0 || make_lines() != 0) {
        (void)fputs("cannot load the model\n", stderr);
        kor_model_free(model);
        return 2;
    }
    for (i = 0; i < ATTEMPT_COUNT; i++) {
        expected_status[i] = score_line(lines[i], &expected[i]);
        scored += expected_status[i] == KOR_OK;
    }
    for (i = 0; i < THREAD_COUNT; i++) {
        if (pthread_create(&threads[i], NULL, worker, &mismatches[i]) != 0) {
            break;
        }
        started++;
    }
    for (i = 0; i < started; i++) {
        if (pthread_join(threads[i], NULL) != 0) {
            total++;
        }
        total += mismatches[i];
    }
    kor_model_free(model);
    if (printf("%d threads scored %d lines each (%d of %d attempts in contract): %d mismatches\n", started,
               ROUND_COUNT * ATTEMPT_COUNT, scored, ATTEMPT_COUNT, total) < 0 ||
        fflush(stdout) != 0) {
        return 1;
    }
    return started == THREAD_COUNT && total == 0 && scored > 0 && scored < ATTEMPT_COUNT ? 0 : 1;
}
