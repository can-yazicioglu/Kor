/*
 * Unit and parity tests for the Kor C scoring library.
 *
 *   kor_tests [--exact] MODEL.json GOLDEN.json [POLICY.json]   run every test
 *   kor_tests --repr-dump COUNT SEED                           print "bits repr" lines for a Python cross-check
 *
 * GOLDEN.json is written by native/tools/make_golden.py from the Python
 * reference implementation. POLICY.json is the reliability policy made for
 * MODEL.json. The build sets KOR_TEST_POLICY to the committed policy, which
 * is then used when POLICY.json is left out. Results must be within the
 * stated tolerance. With --exact, every probability, contribution and
 * calibrated probability must also be bit-identical to Python's, which holds
 * where the C library's exp() and log() match the ones that wrote GOLDEN.json.
 */
#include <float.h>
#include <inttypes.h>
#include <limits.h>
#include <locale.h>
#include <math.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "json.h"
#include "kor/score.h"
#include "sha256.h"

static unsigned long check_count;
static unsigned long failure_count;
static int output_failed;
static double max_probability_difference;
static double max_contribution_difference;
static double max_calibrated_difference;
static int require_identical; /* --exact */

#if defined(__GNUC__) || defined(__clang__)
#define PRINTF_LIKE(string_index, first_index) __attribute__((__format__(__printf__, string_index, first_index)))
#else
#define PRINTF_LIKE(string_index, first_index)
#endif

/* Prints a message. A failed write makes the whole run fail. */
static void PRINTF_LIKE(2, 3) report(FILE *stream, const char *format, ...)
{
    va_list arguments;
    va_start(arguments, format);
    if (vfprintf(stream, format, arguments) < 0) {
        output_failed = 1;
    }
    va_end(arguments);
}

static void PRINTF_LIKE(4, 5) check(int passed, const char *file, int line, const char *format, ...)
{
    va_list arguments;
    check_count++;
    if (passed) {
        return;
    }
    failure_count++;
    va_start(arguments, format);
    if (fprintf(stderr, "%s:%d: ", file, line) < 0 || vfprintf(stderr, format, arguments) < 0 ||
        fputc('\n', stderr) == EOF) {
        output_failed = 1;
    }
    va_end(arguments);
}

#define CHECK(condition, ...) check((condition) ? 1 : 0, __FILE__, __LINE__, __VA_ARGS__)

typedef struct buffer {
    char *data;
    size_t length;
    size_t capacity;
} buffer;

static int buffer_sink(void *context, const char *bytes, size_t length)
{
    buffer *target = context;
    size_t needed;
    if (length > SIZE_MAX - target->length - 1) {
        return -1;
    }
    needed = target->length + length + 1;
    if (needed > target->capacity) {
        size_t capacity = target->capacity == 0 ? 256 : target->capacity;
        char *grown;
        while (capacity < needed) {
            if (capacity > SIZE_MAX / 2) {
                return -1;
            }
            capacity *= 2;
        }
        grown = realloc(target->data, capacity);
        if (grown == NULL) {
            return -1;
        }
        target->data = grown;
        target->capacity = capacity;
    }
    memcpy(target->data + target->length, bytes, length);
    target->length += length;
    target->data[target->length] = '\0';
    return 0;
}

static void buffer_reset(buffer *target)
{
    target->length = 0;
    if (target->data != NULL) {
        target->data[0] = '\0';
    }
}

static int read_file(const char *path, char **data, size_t *length)
{
    buffer content = {NULL, 0, 0};
    char chunk[8192];
    size_t got;
    FILE *file = fopen(path, "rb");
    if (file == NULL) {
        report(stderr, "cannot open %s\n", path);
        return -1;
    }
    while ((got = fread(chunk, 1, sizeof chunk, file)) > 0) {
        if (buffer_sink(&content, chunk, got) != 0) {
            break;
        }
    }
    if (ferror(file) || !feof(file)) {
        report(stderr, "cannot read %s\n", path);
        (void)fclose(file);
        free(content.data);
        return -1;
    }
    if (fclose(file) != 0 || buffer_sink(&content, "", 0) != 0 || content.data == NULL) {
        /* The empty append gives even an empty file a terminated buffer. */
        report(stderr, "cannot read %s\n", path);
        free(content.data);
        return -1;
    }
    *data = content.data;
    *length = content.length;
    return 0;
}

static const kj_value *member(const kj_document *document, const kj_value *object, const char *key)
{
    const kj_value *value = kj_member(document, object, key);
    if (value == NULL) {
        report(stderr, "golden vectors: missing member %s\n", key);
        exit(2);
    }
    return value;
}

static const kj_value *item(const kj_document *document, const kj_value *array, size_t position)
{
    size_t index = array->first;
    while (position > 0 && index != KJ_NONE) {
        index = kj_child(document, index)->next;
        position--;
    }
    if (index == KJ_NONE) {
        report(stderr, "golden vectors: list too short\n");
        exit(2);
    }
    return kj_child(document, index);
}

static void to_hex(const unsigned char *bytes, size_t length, char *out)
{
    static const char hex[] = "0123456789abcdef";
    size_t i;
    for (i = 0; i < length; i++) {
        out[2 * i] = hex[bytes[i] >> 4];
        out[2 * i + 1] = hex[bytes[i] & 0x0F];
    }
    out[2 * length] = '\0';
}

static void sha256_hex(const char *data, size_t length, size_t chunk, char *out)
{
    unsigned char digest[KOR_SHA256_SIZE];
    kor_sha256 context;
    size_t done = 0;
    kor_sha256_init(&context);
    while (done < length) {
        size_t take = length - done < chunk ? length - done : chunk;
        kor_sha256_update(&context, data + done, take);
        done += take;
    }
    kor_sha256_final(&context, digest);
    to_hex(digest, sizeof digest, out);
}

static void test_sha256(const kj_document *golden)
{
    static const struct {
        const char *input;
        const char *digest;
    } vectors[] = {
        {"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
        {"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"},
        {"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
         "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"},
        {"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrst"
         "nopqrstu",
         "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1"},
    };
    static const size_t chunks[] = {1, 7, 63, 64, 65, 1000000};
    const kj_value *cases = member(golden, kj_root(golden), "sha256_cases");
    char hex[2 * KOR_SHA256_SIZE + 1];
    char *million = malloc(1000000);
    char *pattern = malloc(65537);
    size_t i;
    size_t j;
    if (million == NULL || pattern == NULL) {
        CHECK(0, "out of memory");
        free(million);
        free(pattern);
        return;
    }
    for (i = 0; i < sizeof vectors / sizeof vectors[0]; i++) {
        sha256_hex(vectors[i].input, strlen(vectors[i].input), 64, hex);
        CHECK(strcmp(hex, vectors[i].digest) == 0, "SHA-256 vector %zu gave %s", i, hex);
    }
    memset(million, 'a', 1000000);
    for (j = 0; j < sizeof chunks / sizeof chunks[0]; j++) {
        sha256_hex(million, 1000000, chunks[j], hex);
        CHECK(strcmp(hex, "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0") == 0,
              "SHA-256 of a million 'a' in chunks of %zu gave %s", chunks[j], hex);
    }
    for (i = 0; i < 65537; i++) {
        pattern[i] = (char)('a' + i % 26);
    }
    for (i = 0; i < cases->length; i++) {
        const kj_value *entry = item(golden, cases, i);
        size_t length = (size_t)item(golden, entry, 0)->number;
        const kj_value *expected = item(golden, entry, 1);
        for (j = 0; j < sizeof chunks / sizeof chunks[0]; j++) {
            sha256_hex(pattern, length, chunks[j], hex);
            CHECK(kj_is_string(expected, hex), "SHA-256 of %zu pattern bytes in chunks of %zu", length, chunks[j]);
        }
    }
    free(million);
    free(pattern);
}

static uint64_t parse_bits(const char *text)
{
    uint64_t bits = 0;
    size_t i;
    for (i = 0; i < 16 && text[i] != '\0'; i++) {
        char c = text[i];
        unsigned digit = (unsigned)(c >= 'a' ? c - 'a' + 10 : c - '0');
        bits = bits << 4 | digit;
    }
    return bits;
}

static double from_bits(uint64_t bits)
{
    double value;
    memcpy(&value, &bits, sizeof value);
    return value;
}

static void test_repr(const kj_document *golden)
{
    static const struct {
        double value;
        const char *text;
    } fixed[] = {
        {0.0, "0.0"},
        {1.0, "1.0"},
        {-2.5, "-2.5"},
        {1e16, "1e+16"},
        {1e15, "1000000000000000.0"},
        {0.0001, "0.0001"},
        {0.00001, "1e-05"},
        {DBL_MAX, "1.7976931348623157e+308"},
        {DBL_MIN, "2.2250738585072014e-308"},
        {DBL_TRUE_MIN, "5e-324"},
        {0.1 + 0.2, "0.30000000000000004"},
        {123456789.0, "123456789.0"},
        /* The 16-digit roundings 9.949999999999999 and 9.999999999999999e+22 read back too, but are longer. */
        {9.95, "9.95"},
        {1e23, "1e+23"},
        /* The 15-digit rounding is 1.00000000000000, which reads back as 1.0. */
        {0.9999999999999999, "0.9999999999999999"},
        {1.0 / 3.0, "0.3333333333333333"},
        /* The 16-digit rounding 7.120236347223044e-307 does not read back, its neighbour above does. */
        {0x1p-1017, "7.120236347223045e-307"},
        /* Subnormal: the 15-digit rounding 9.88131291682493e-324 reads back too, but is longer. */
        {0x1p-1073, "1e-323"},
        {0x0.fffffffffffffp-1022, "2.225073858507201e-308"},
    };
    const kj_value *cases = member(golden, kj_root(golden), "repr_cases");
    char text[KJ_REPR_SIZE];
    size_t i;
    for (i = 0; i < sizeof fixed / sizeof fixed[0]; i++) {
        size_t length = kj_repr_double(fixed[i].value, text);
        CHECK(length == strlen(fixed[i].text) && strcmp(text, fixed[i].text) == 0, "repr gave %s, expected %s", text,
              fixed[i].text);
    }
    CHECK(kj_repr_double(-0.0, text) == 4 && strcmp(text, "-0.0") == 0, "repr of -0.0 gave %s", text);
    CHECK(kj_repr_double(NAN, text) == 0, "repr of NaN must fail");
    CHECK(kj_repr_double(INFINITY, text) == 0, "repr of infinity must fail");
    CHECK(kj_repr_double(-INFINITY, text) == 0, "repr of -infinity must fail");
    for (i = 0; i < cases->length; i++) {
        const kj_value *entry = item(golden, cases, i);
        const kj_value *bits = item(golden, entry, 0);
        const kj_value *expected = item(golden, entry, 1);
        size_t length = kj_repr_double(from_bits(parse_bits(bits->text)), text);
        CHECK(length == expected->length && kj_is_string(expected, text), "repr of bits %s gave %s, Python gives %s",
              bits->text, text, expected->text);
    }
}

#define JSON_CASE(text, status) {(text), sizeof(text) - 1, (status)}

static void test_json_reader(void)
{
    static const struct {
        const char *text;
        size_t length;
        kor_status expected;
    } cases[] = {
        JSON_CASE("{}", KOR_OK),
        JSON_CASE("[]", KOR_OK),
        JSON_CASE("0", KOR_OK),
        JSON_CASE("-0", KOR_OK),
        JSON_CASE("-12.5e-3", KOR_OK),
        JSON_CASE("1E+400", KOR_OK),
        JSON_CASE(" \t\r\n[1, {\"a\": [true, false, null]}]\r\n ", KOR_OK),
        JSON_CASE("\"\\u00e9\\ud83d\\ude00\\u0000\"", KOR_OK),
        JSON_CASE("\"\xc3\xa9\xe4\xb8\xad\xf0\x9f\x98\x80\xef\xbf\xbf\xf4\x8f\xbf\xbf\"", KOR_OK),
        JSON_CASE("\"\\\"\\\\\\/\\b\\f\\n\\r\\t\"", KOR_OK),
        JSON_CASE("", KOR_ERR_JSON),
        JSON_CASE("   ", KOR_ERR_JSON),
        JSON_CASE("[1,]", KOR_ERR_JSON),
        JSON_CASE("{\"a\":1,}", KOR_ERR_JSON),
        JSON_CASE("[01]", KOR_ERR_JSON),
        JSON_CASE("1.", KOR_ERR_JSON),
        JSON_CASE(".5", KOR_ERR_JSON),
        JSON_CASE("+1", KOR_ERR_JSON),
        JSON_CASE("1e", KOR_ERR_JSON),
        JSON_CASE("1e+", KOR_ERR_JSON),
        JSON_CASE("--1", KOR_ERR_JSON),
        JSON_CASE("-", KOR_ERR_JSON),
        JSON_CASE("NaN", KOR_ERR_JSON),
        JSON_CASE("Infinity", KOR_ERR_JSON),
        JSON_CASE("-Infinity", KOR_ERR_JSON),
        JSON_CASE("nul", KOR_ERR_JSON),
        JSON_CASE("truex", KOR_ERR_JSON),
        JSON_CASE("[1 2]", KOR_ERR_JSON),
        JSON_CASE("{\"a\" 1}", KOR_ERR_JSON),
        JSON_CASE("{1: 2}", KOR_ERR_JSON),
        JSON_CASE("{'a': 1}", KOR_ERR_JSON),
        JSON_CASE("\"abc", KOR_ERR_JSON),
        JSON_CASE("\"a\nb\"", KOR_ERR_JSON),
        JSON_CASE("\"a\x01\"", KOR_ERR_JSON),
        JSON_CASE("\"\\x41\"", KOR_ERR_JSON),
        JSON_CASE("\"\\u12\"", KOR_ERR_JSON),
        JSON_CASE("\"\\u12g4\"", KOR_ERR_JSON),
        JSON_CASE("\"\\ud800\"", KOR_ERR_JSON),
        JSON_CASE("\"\\udc00\"", KOR_ERR_JSON),
        JSON_CASE("\"\\ud800\\u0041\"", KOR_ERR_JSON),
        JSON_CASE("\"\\ud800\\ud800\"", KOR_ERR_JSON),
        JSON_CASE("\"\xc0\x80\"", KOR_ERR_JSON),
        JSON_CASE("\"\xc1\xbf\"", KOR_ERR_JSON),
        JSON_CASE("\"\xe0\x80\x80\"", KOR_ERR_JSON),
        JSON_CASE("\"\xed\xa0\x80\"", KOR_ERR_JSON),
        JSON_CASE("\"\xf0\x80\x80\x80\"", KOR_ERR_JSON),
        JSON_CASE("\"\xf4\x90\x80\x80\"", KOR_ERR_JSON),
        JSON_CASE("\"\xf5\x80\x80\x80\"", KOR_ERR_JSON),
        JSON_CASE("\"\xc3\"", KOR_ERR_JSON),
        JSON_CASE("\"\xe4\xb8\"", KOR_ERR_JSON),
        JSON_CASE("\"\x80\"", KOR_ERR_JSON),
        JSON_CASE("\"\xff\"", KOR_ERR_JSON),
        JSON_CASE("\xef\xbb\xbf{}", KOR_ERR_JSON),
        JSON_CASE("{\"a\": 1, \"a\": 2}", KOR_ERR_JSON),
        JSON_CASE("{\"a\": 1, \"b\": {\"c\": 1, \"c\": 1}}", KOR_ERR_JSON),
        JSON_CASE("{\"\\u0061\": 1, \"a\": 2}", KOR_ERR_JSON),
        JSON_CASE("[1] x", KOR_ERR_JSON),
        JSON_CASE("[1]\0", KOR_ERR_JSON),
        JSON_CASE("// comment\n1", KOR_ERR_JSON),
        JSON_CASE("[1]/* c */", KOR_ERR_JSON),
    };
    static const char decoding_sample[] = "[1.5e3, -0, 12, \"\\u00e9\\n\\u0000x\", true, 2.5]";
    static const char member_sample[] = "{\"b\": 2, \"\\u00e9\": 3, \"a\": 1}";
    kj_document document;
    char *large;
    size_t i;
    for (i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        kor_status status = kj_parse(cases[i].text, cases[i].length, &document);
        CHECK(status == cases[i].expected, "JSON case %zu returned %d, expected %d", i, (int)status,
              (int)cases[i].expected);
        kj_free(&document);
    }
    CHECK(kj_parse(NULL, 0, &document) == KOR_ERR_ARGUMENT, "NULL input must be refused");
    CHECK(kj_parse("1", 1, NULL) == KOR_ERR_ARGUMENT, "NULL document must be refused");

    /* Decoded values. */
    if (kj_parse(decoding_sample, sizeof decoding_sample - 1, &document) == KOR_OK) {
        const kj_value *root = kj_root(&document);
        CHECK(root->type == KJ_ARRAY && root->length == 6, "array of six");
        CHECK(item(&document, root, 0)->number == 1500.0 && !item(&document, root, 0)->is_integer, "1.5e3");
        CHECK(item(&document, root, 1)->number == 0.0 && signbit(item(&document, root, 1)->number) &&
                  item(&document, root, 1)->is_integer,
              "-0 is an integer token with a negative zero value");
        CHECK(item(&document, root, 2)->number == 12.0 && item(&document, root, 2)->is_integer, "12");
        CHECK(item(&document, root, 3)->length == 5 && memcmp(item(&document, root, 3)->text, "\xc3\xa9\n\0x", 5) == 0,
              "escapes decode to UTF-8, including an embedded NUL");
        CHECK(item(&document, root, 4)->type == KJ_TRUE, "true");
        CHECK(item(&document, root, 5)->number == 2.5, "2.5 reads the same in any locale");
    } else {
        CHECK(0, "decoding sample did not parse");
    }
    kj_free(&document);

    /* Members are reachable by key and kept in code point order. */
    if (kj_parse(member_sample, sizeof member_sample - 1, &document) == KOR_OK) {
        const kj_value *root = kj_root(&document);
        CHECK(kj_member(&document, root, "a")->number == 1.0 && kj_member(&document, root, "b")->number == 2.0,
              "lookup by key");
        CHECK(kj_member(&document, root, "c") == NULL, "absent key");
        CHECK(strcmp(item(&document, root, 0)->key, "a") == 0 && strcmp(item(&document, root, 2)->key, "\xc3\xa9") == 0,
              "sorted members");
    } else {
        CHECK(0, "member sample did not parse");
    }
    kj_free(&document);

    /* Limits: nesting depth, number length, value count and input size. */
    large = malloc(KOR_MAX_MODEL_BYTES + 2);
    if (large == NULL) {
        CHECK(0, "out of memory");
        return;
    }
    memset(large, '[', KJ_MAX_DEPTH);
    memset(large + KJ_MAX_DEPTH, ']', KJ_MAX_DEPTH);
    CHECK(kj_parse(large, (size_t)2 * KJ_MAX_DEPTH, &document) == KOR_OK, "nesting at the limit");
    kj_free(&document);
    memset(large, '[', KJ_MAX_DEPTH + 1);
    memset(large + KJ_MAX_DEPTH + 1, ']', KJ_MAX_DEPTH + 1);
    CHECK(kj_parse(large, (size_t)2 * KJ_MAX_DEPTH + 2, &document) == KOR_ERR_TOO_LARGE, "nesting past the limit");
    memset(large, '1', KJ_MAX_NUMBER_LENGTH + 1);
    CHECK(kj_parse(large, KJ_MAX_NUMBER_LENGTH, &document) == KOR_OK, "number at the length limit");
    kj_free(&document);
    CHECK(kj_parse(large, KJ_MAX_NUMBER_LENGTH + 1, &document) == KOR_ERR_TOO_LARGE, "number past the length limit");
    large[0] = '[';
    for (i = 1; i < 2 * (KJ_MAX_VALUES - 1); i += 2) {
        large[i] = '0';
        large[i + 1] = ',';
    }
    large[2 * (KJ_MAX_VALUES - 1)] = ']';
    CHECK(kj_parse(large, 2 * (KJ_MAX_VALUES - 1) + 1, &document) == KOR_OK, "value count at the limit");
    kj_free(&document);
    large[2 * (KJ_MAX_VALUES - 1)] = ',';
    large[2 * KJ_MAX_VALUES - 1] = '0';
    large[2 * KJ_MAX_VALUES] = ']';
    CHECK(kj_parse(large, 2 * KJ_MAX_VALUES + 1, &document) == KOR_ERR_TOO_LARGE, "value count past the limit");
    memset(large, ' ', KOR_MAX_MODEL_BYTES + 1);
    large[0] = '0';
    CHECK(kj_parse(large, KOR_MAX_MODEL_BYTES, &document) == KOR_OK, "input at the size limit");
    kj_free(&document);
    CHECK(kj_parse(large, KOR_MAX_MODEL_BYTES + 1, &document) == KOR_ERR_TOO_LARGE, "input past the size limit");
    free(large);
}

static void test_canonical(const kj_document *golden)
{
    const kj_value *cases = member(golden, kj_root(golden), "canonical_cases");
    buffer output = {NULL, 0, 0};
    size_t i;
    for (i = 0; i < cases->length; i++) {
        const kj_value *entry = item(golden, cases, i);
        const kj_value *input = member(golden, entry, "input");
        const kj_value *expected = member(golden, entry, "canonical");
        kj_document document;
        kor_status status = kj_parse(input->text, input->length, &document);
        CHECK(status == KOR_OK, "canonical case %zu did not parse", i);
        if (status == KOR_OK) {
            buffer_reset(&output);
            status = kj_write_canonical(&document, kj_root(&document), NULL, buffer_sink, &output);
            CHECK(status == KOR_OK && output.length == expected->length &&
                      memcmp(output.data, expected->text, expected->length) == 0,
                  "canonical case %zu gave %s", i, output.data == NULL ? "" : output.data);
            kj_free(&document);
        }
    }
    free(output.data);
}

/* Copies the value of the first "digest": "..." member of an artifact text. Returns 0 when there is one. */
static int stored_digest(const char *text, char digest[KOR_SHA256_HEX_LENGTH + 1])
{
    const char *marker = strstr(text, "\"digest\": \"");
    if (marker == NULL || strlen(marker + 11) < KOR_SHA256_HEX_LENGTH) {
        return -1;
    }
    memcpy(digest, marker + 11, KOR_SHA256_HEX_LENGTH);
    digest[KOR_SHA256_HEX_LENGTH] = '\0';
    return 0;
}

/* Applies one golden model edit: the find/replace text and, when present, the digest Python computed for it. */
static char *edited_model(const char *model, size_t length, const char *find, const char *replace, const char *old_digest,
                          const char *new_digest, size_t *edited_length)
{
    buffer output = {NULL, 0, 0};
    const char *at = strstr(model, find);
    if (at == NULL || length != strlen(model)) {
        return NULL;
    }
    if (buffer_sink(&output, model, (size_t)(at - model)) != 0 || buffer_sink(&output, replace, strlen(replace)) != 0 ||
        buffer_sink(&output, at + strlen(find), strlen(at + strlen(find))) != 0) {
        free(output.data);
        return NULL;
    }
    if (new_digest != NULL) {
        char *digest = strstr(output.data, old_digest);
        size_t i;
        if (digest == NULL || strlen(new_digest) != strlen(old_digest)) {
            free(output.data);
            return NULL;
        }
        for (i = 0; new_digest[i] != '\0'; i++) {
            digest[i] = new_digest[i];
        }
    }
    *edited_length = output.length;
    return output.data;
}

/* The status that a golden "expected" value names. A policy has its own contract and integrity statuses. */
static kor_status status_named(const kj_value *name, int policy)
{
    static const struct {
        const char *name;
        kor_status model_status;
        kor_status policy_status;
    } names[] = {
        {"ok", KOR_OK, KOR_OK},
        {"contract", KOR_ERR_CONTRACT, KOR_ERR_POLICY_CONTRACT},
        {"integrity", KOR_ERR_INTEGRITY, KOR_ERR_POLICY_INTEGRITY},
        {"json", KOR_ERR_JSON, KOR_ERR_JSON},
        {"policy_model", KOR_ERR_POLICY_MODEL, KOR_ERR_POLICY_MODEL},
    };
    size_t i;
    for (i = 0; i < sizeof names / sizeof names[0]; i++) {
        if (kj_is_string(name, names[i].name)) {
            return policy ? names[i].policy_status : names[i].model_status;
        }
    }
    report(stderr, "golden vectors: unknown status\n");
    exit(2);
}

static uint64_t to_bits(double value)
{
    uint64_t bits;
    memcpy(&bits, &value, sizeof bits);
    return bits;
}

static int same_results(const kor_result *first, const kor_result *second)
{
    size_t i;
    if (to_bits(first->probability) != to_bits(second->probability) || first->risk_score != second->risk_score) {
        return 0;
    }
    for (i = 0; i < KOR_FEATURE_COUNT; i++) {
        if (to_bits(first->contributions[i]) != to_bits(second->contributions[i])) {
            return 0;
        }
    }
    return 1;
}

/* Two models give bit-identical results on a spread of complete attempts. */
static int same_scores(const kor_model *a, const kor_model *b)
{
    kor_features features;
    kor_result first;
    kor_result second;
    int i;
    for (i = 0; i < 64; i++) {
        features.attempts_2m = 1 + i % 7;
        features.attempts_1h = 8 + i % 5;
        features.distinct_accounts_2m = 1 + i % 3;
        features.failed_ratio_24h = (i % 11) / 10.0;
        features.hour_deviation = (i % 13) * 0.9;
        features.typical_weekday = i % 2;
        features.geo_velocity_kmh = i * 97.5;
        features.network_familiarity = i % 2;
        features.asn_category = i % 5;
        features.device_managed = (i / 2) % 2;
        features.device_new = (i / 4) % 2;
        if (kor_score(a, &features, &first) != KOR_OK || kor_score(b, &features, &second) != KOR_OK ||
            !same_results(&first, &second)) {
            return 0;
        }
    }
    return strcmp(kor_model_version(a), kor_model_version(b)) == 0;
}

static void test_model_loading(const char *model_text, size_t model_length, const kj_document *golden)
{
    const kj_value *cases = member(golden, kj_root(golden), "model_cases");
    const kj_value *version = member(golden, kj_root(golden), "model_version");
    kor_model *model = NULL;
    kor_model *original = NULL;
    char digest[2 * KOR_SHA256_SIZE + 1];
    char *copy = malloc(model_length + 1);
    size_t accepted_flips = 0;
    size_t i;
    if (copy == NULL) {
        CHECK(0, "out of memory");
        return;
    }
    CHECK(kor_model_load(model_text, model_length, &model) == KOR_OK, "the committed model must load");
    CHECK(model != NULL && kj_is_string(version, kor_model_version(model)), "model version");
    kor_model_free(model);
    sha256_hex(model_text, model_length, 4096, digest);
    CHECK(kj_is_string(member(golden, kj_root(golden), "model_sha256"), digest),
          "models/demo_model.json changed: update the model edits in native/tools/make_golden.py and rerun it");
    {
        /* Pull the stored digest out of the model text for the edits below. */
        char old_digest[KOR_SHA256_HEX_LENGTH + 1];
        int found = stored_digest(model_text, old_digest) == 0;
        CHECK(found, "model digest field");
        if (!found) {
            free(copy);
            return;
        }
        for (i = 0; i < cases->length; i++) {
            const kj_value *entry = item(golden, cases, i);
            const kj_value *new_digest = member(golden, entry, "digest");
            size_t length = 0;
            char *edited = edited_model(model_text, model_length, member(golden, entry, "find")->text,
                                        member(golden, entry, "replace")->text, old_digest,
                                        new_digest->type == KJ_STRING ? new_digest->text : NULL, &length);
            kor_status expected = status_named(member(golden, entry, "expected"), 0);
            kor_status status;
            CHECK(edited != NULL, "model edit %s could not be applied", member(golden, entry, "name")->text);
            if (edited == NULL) {
                continue;
            }
            status = kor_model_load(edited, length, &model);
            CHECK(status == expected, "model edit '%s' returned %s", member(golden, entry, "name")->text,
                  kor_status_string(status));
            CHECK((status == KOR_OK) == (model != NULL), "a model is returned exactly on success");
            kor_model_free(model);
            model = NULL;
            free(edited);
        }
    }
    /* Every proper prefix of the file is incomplete JSON. */
    for (i = 0; i + 1 < model_length; i++) {
        kor_status status = kor_model_load(model_text, i, &model);
        CHECK(status == KOR_ERR_JSON && model == NULL, "prefix of %zu bytes returned %s", i, kor_status_string(status));
        kor_model_free(model);
        model = NULL;
    }
    /*
     * Flipping the lowest bit of any single byte is detected, unless it turns
     * the 17th significant digit of a number into another spelling of the very
     * same double. The digest still matches then, because the canonical text
     * is identical, and the model must score exactly as the original does.
     */
    memcpy(copy, model_text, model_length);
    if (kor_model_load(model_text, model_length, &original) != KOR_OK) {
        CHECK(0, "the committed model must load");
        free(copy);
        return;
    }
    for (i = 0; i < model_length; i++) {
        kor_status status;
        copy[i] = (char)(copy[i] ^ 1);
        status = kor_model_load(copy, model_length, &model);
        if (status == KOR_OK) {
            accepted_flips++;
            CHECK(model_text[i] >= '0' && model_text[i] <= '9' && same_scores(original, model),
                  "flipping byte %zu changed the model without being detected", i);
        } else {
            CHECK(model == NULL, "no model is returned on failure");
        }
        kor_model_free(model);
        model = NULL;
        copy[i] = model_text[i];
    }
    report(stdout, "byte flips: %zu of %zu rejected, the other %zu spell the same doubles\n",
           model_length - accepted_flips, model_length, accepted_flips);
    kor_model_free(original);
    CHECK(kor_model_load(NULL, 0, &model) == KOR_ERR_ARGUMENT && model == NULL, "NULL text");
    CHECK(kor_model_load(model_text, model_length, NULL) == KOR_ERR_ARGUMENT, "NULL output");
    CHECK(kor_model_load(model_text, KOR_MAX_MODEL_BYTES + 1, &model) == KOR_ERR_TOO_LARGE && model == NULL,
          "oversized model");
    CHECK(kor_model_load("[]", 2, &model) == KOR_ERR_CONTRACT && model == NULL, "array model");
    CHECK(kor_model_load("{}", 2, &model) == KOR_ERR_CONTRACT && model == NULL, "empty model");
    free(copy);
}

static int same_reasons(const kor_result *result, const kj_document *golden, const kj_value *reasons)
{
    size_t i;
    if (result->reason_count != reasons->length) {
        return 0;
    }
    for (i = 0; i < reasons->length; i++) {
        if (!kj_is_string(item(golden, reasons, i), result->reasons[i])) {
            return 0;
        }
    }
    return 1;
}

static void test_scoring(const kor_model *model, const kj_document *golden, const char *phase)
{
    const kj_value *root = kj_root(golden);
    const kj_value *cases = member(golden, root, "feature_cases");
    const kj_value *tolerance = member(golden, root, "tolerance");
    double probability_tolerance = member(golden, tolerance, "probability_absolute")->number;
    double contribution_tolerance = member(golden, tolerance, "contribution_scaled")->number;
    size_t i;
    size_t j;
    for (i = 0; i < cases->length; i++) {
        const kj_value *entry = item(golden, cases, i);
        const char *name = member(golden, entry, "name")->text;
        const kj_value *input = member(golden, entry, "input");
        const kj_value *expected = member(golden, entry, "expected");
        kor_features features;
        kor_result result;
        kor_status parsed = kor_features_parse(input->text, input->length, &features);
        kor_status scored;
        if (kj_is_string(expected, "json_error")) {
            CHECK(parsed == KOR_ERR_JSON, "%s %s: expected a JSON error, got %s", phase, name, kor_status_string(parsed));
            continue;
        }
        CHECK(parsed == KOR_OK, "%s %s: parse returned %s", phase, name, kor_status_string(parsed));
        scored = kor_score(model, &features, &result);
        if (expected->type == KJ_NULL) {
            CHECK(scored == KOR_ABSTAIN && result.risk_score == 0 && result.reason_count == 0,
                  "%s %s: expected abstention, got %s", phase, name, kor_status_string(scored));
            continue;
        }
        CHECK(scored == KOR_OK, "%s %s: expected a score, got %s", phase, name, kor_status_string(scored));
        if (scored != KOR_OK) {
            continue;
        }
        {
            double difference = fabs(result.probability - member(golden, expected, "probability")->number);
            const kj_value *contributions = member(golden, expected, "contributions");
            if (difference > max_probability_difference) {
                max_probability_difference = difference;
            }
            CHECK(result.risk_score == (int)member(golden, expected, "risk_score")->number, "%s %s: risk score %d", phase,
                  name, result.risk_score);
            CHECK(difference <= probability_tolerance, "%s %s: probability differs by %g", phase, name, difference);
            if (require_identical) {
                CHECK(to_bits(result.probability) == to_bits(member(golden, expected, "probability")->number),
                      "%s %s: probability is not bit-identical", phase, name);
            }
            CHECK(same_reasons(&result, golden, member(golden, expected, "reasons")), "%s %s: reasons differ (%s)",
                  phase, name, result.reasons[0]);
            for (j = 0; j < KOR_FEATURE_COUNT; j++) {
                double wanted = item(golden, contributions, j)->number;
                double gap = fabs(result.contributions[j] - wanted);
                if (gap > max_contribution_difference) {
                    max_contribution_difference = gap;
                }
                CHECK(gap <= contribution_tolerance * fmax(1.0, fabs(wanted)), "%s %s: contribution %zu differs by %g",
                      phase, name, j, gap);
                if (require_identical) {
                    CHECK(to_bits(result.contributions[j]) == to_bits(wanted),
                          "%s %s: contribution %zu is not bit-identical", phase, name, j);
                }
            }
        }
    }
}

/* The library reports the version of its header, as text and as one number. */
static void test_version(void)
{
    char header[32];
    const char *version = kor_version();
    int written = snprintf(header, sizeof header, "%d.%d.%d", KOR_VERSION_MAJOR, KOR_VERSION_MINOR, KOR_VERSION_PATCH);
    CHECK(written > 0 && (size_t)written < sizeof header, "header version text");
    CHECK(version != NULL && strcmp(version, header) == 0, "kor_version() gives %s, the header %s",
          version != NULL ? version : "NULL", header);
    CHECK(kor_version_number() == KOR_VERSION_NUMBER, "kor_version_number() gives %d, KOR_VERSION_NUMBER %d",
          kor_version_number(), KOR_VERSION_NUMBER);
    CHECK(kor_version_number() == KOR_VERSION_MAJOR * 10000 + KOR_VERSION_MINOR * 100 + KOR_VERSION_PATCH,
          "kor_version_number() gives %d for version %s", kor_version_number(), header);
}

static void test_api(const kor_model *model)
{
    kor_features features;
    kor_result result;
    int status;
    CHECK(strcmp(kor_feature_name(KOR_ATTEMPTS_2M), "attempts_2m") == 0, "first feature name");
    CHECK(strcmp(kor_feature_name(KOR_DEVICE_NEW), "device_new") == 0, "last feature name");
    /* NOLINTNEXTLINE(clang-analyzer-optin.core.EnumCastOutOfRange): out of range on purpose. */
    CHECK(kor_feature_name((kor_feature)KOR_FEATURE_COUNT) == NULL, "feature name out of range");
    for (status = KOR_OK; status <= KOR_ERR_POLICY_MODEL; status++) {
        CHECK(strlen(kor_status_string((kor_status)status)) > 1, "status %d has a description", status);
    }
    CHECK(strcmp(kor_status_string((kor_status)99), "unknown status") == 0, "unknown status text");
    kor_features_init(&features);
    CHECK(isnan(features.attempts_2m) && isnan(features.device_new) && features.network_familiarity == KOR_MISSING &&
              features.asn_category == KOR_MISSING,
          "init marks everything missing");
    CHECK(kor_score(model, &features, &result) == KOR_ABSTAIN, "all missing abstains");
    features.attempts_2m = 3;
    features.attempts_1h = 4;
    features.distinct_accounts_2m = 1;
    features.failed_ratio_24h = 0.25;
    features.hour_deviation = 1.5;
    features.typical_weekday = 1;
    features.geo_velocity_kmh = 20;
    features.network_familiarity = KOR_NETWORK_FAMILIAR;
    features.asn_category = KOR_ASN_RESIDENTIAL;
    features.device_managed = 1;
    features.device_new = 0;
    CHECK(kor_score(model, &features, &result) == KOR_OK && result.risk_score >= 0 && result.risk_score <= 100 &&
              result.reason_count >= 1,
          "a complete attempt scores");
    features.network_familiarity = 2;
    CHECK(kor_score(model, &features, &result) == KOR_ABSTAIN, "category outside the vocabulary");
    features.network_familiarity = KOR_NETWORK_UNFAMILIAR;
    features.asn_category = 5;
    CHECK(kor_score(model, &features, &result) == KOR_ABSTAIN, "ASN category outside the vocabulary");
    features.asn_category = KOR_ASN_UNKNOWN;
    features.hour_deviation = NAN;
    CHECK(kor_score(model, &features, &result) == KOR_ABSTAIN, "NaN is missing");
    features.hour_deviation = INFINITY;
    CHECK(kor_score(model, &features, &result) == KOR_ABSTAIN, "infinity is out of contract");
    CHECK(kor_score(NULL, &features, &result) == KOR_ERR_ARGUMENT, "NULL model");
    CHECK(kor_score(model, NULL, &result) == KOR_ERR_ARGUMENT, "NULL features");
    CHECK(kor_score(model, &features, NULL) == KOR_ERR_ARGUMENT, "NULL result");
    CHECK(kor_features_parse("{}", 2, NULL) == KOR_ERR_ARGUMENT, "NULL feature output");
    CHECK(kor_features_parse(NULL, 0, &features) == KOR_ERR_ARGUMENT, "NULL feature text");
    CHECK(kor_features_parse("\xef\xbb\xbf{}", 5, &features) == KOR_OK, "a leading byte order mark is ignored");
    CHECK(kor_features_parse("\"\\ud800\"", 8, &features) == KOR_ERR_JSON, "lone surrogates are refused");
    CHECK(kor_model_version(NULL) == NULL, "version of NULL");
    kor_features_init(NULL);
    kor_model_free(NULL);
}

/* Checks kor_calibrate() against one golden [raw probability, calibrated probability, calibrated score]. */
static void check_calibration(const kor_policy *policy, const kj_document *golden, const kj_value *entry,
                              double tolerance, const char *phase)
{
    double raw = item(golden, entry, 0)->number;
    const kj_value *expected = item(golden, entry, 1);
    int wanted = expected->type == KJ_NULL ? 0 : (int)item(golden, entry, 2)->number;
    kor_calibrated calibrated;
    kor_status status = kor_calibrate(policy, raw, &calibrated);
    if (expected->type == KJ_NULL) {
        CHECK(status == KOR_ABSTAIN && calibrated.risk_score == 0 && calibrated.probability == 0.0 &&
                  calibrated.action == KOR_ACTION_REVIEW_UNSCORED,
              "%s: calibrating %a should abstain, got %s", phase, raw, kor_status_string(status));
        return;
    }
    CHECK(status == KOR_OK, "%s: calibrating %a returned %s", phase, raw, kor_status_string(status));
    if (status == KOR_OK) {
        double difference = fabs(calibrated.probability - expected->number);
        if (difference > max_calibrated_difference) {
            max_calibrated_difference = difference;
        }
        CHECK(difference <= tolerance, "%s: calibrated probability of %a differs by %g", phase, raw, difference);
        if (require_identical) {
            CHECK(to_bits(calibrated.probability) == to_bits(expected->number),
                  "%s: calibrated probability of %a is not bit-identical", phase, raw);
        }
        /*
         * Many cases sit right at a step of the score. A C library whose
         * log() or exp() differs in the last bit may land one step away
         * there, but only as its own probability rounds. --exact leaves no
         * room for that, since the probability must then be identical.
         */
        CHECK(calibrated.risk_score == wanted ||
                  (difference > 0.0 && abs(calibrated.risk_score - wanted) == 1 &&
                   calibrated.risk_score == (int)floor(100.0 * calibrated.probability + 0.5)),
              "%s: calibrated score of %a is %d, not %d", phase, raw, calibrated.risk_score, wanted);
        CHECK(calibrated.action == kor_policy_action(policy, calibrated.risk_score), "%s: action for %a", phase, raw);
    }
}

static void test_calibration(const kor_policy *policy, const kj_document *golden, const char *phase)
{
    const kj_value *root = kj_root(golden);
    const kj_value *cases = member(golden, root, "calibration_cases");
    double tolerance = member(golden, member(golden, root, "tolerance"), "calibrated_absolute")->number;
    size_t index;
    for (index = cases->first; index != KJ_NONE; index = kj_child(golden, index)->next) {
        check_calibration(policy, golden, kj_child(golden, index), tolerance, phase);
    }
}

/* Replaces the first match of find in a NUL-terminated text. Returns a new text, or NULL. */
static char *replaced(const char *text, const kj_value *find, const kj_value *replace, size_t *length)
{
    buffer output = {NULL, 0, 0};
    const char *at = strstr(text, find->text);
    if (at == NULL || buffer_sink(&output, text, (size_t)(at - text)) != 0 ||
        buffer_sink(&output, replace->text, replace->length) != 0 ||
        buffer_sink(&output, at + find->length, strlen(at + find->length)) != 0) {
        free(output.data);
        return NULL;
    }
    *length = output.length;
    return output.data;
}

/* Applies the [find, replace] pairs of one golden policy edit in order, then its new digest when it has one. */
static char *edited_policy(const char *policy, const kj_document *golden, const kj_value *edits,
                           const char *old_digest, const kj_value *new_digest, size_t *edited_length)
{
    buffer copy = {NULL, 0, 0};
    char *text;
    size_t length;
    size_t index;
    if (buffer_sink(&copy, policy, strlen(policy)) != 0) {
        free(copy.data);
        return NULL;
    }
    text = copy.data;
    length = copy.length;
    for (index = edits->first; index != KJ_NONE && text != NULL; index = kj_child(golden, index)->next) {
        const kj_value *edit = kj_child(golden, index);
        char *next = replaced(text, item(golden, edit, 0), item(golden, edit, 1), &length);
        free(text);
        text = next;
    }
    if (text != NULL && new_digest->type == KJ_STRING) {
        char *digest = strstr(text, old_digest);
        if (digest == NULL || new_digest->length != KOR_SHA256_HEX_LENGTH) {
            free(text);
            return NULL;
        }
        memcpy(digest, new_digest->text, KOR_SHA256_HEX_LENGTH);
    }
    if (text != NULL) {
        *edited_length = length;
    }
    return text;
}

/* The policy gives the actions of the golden runs: [first score, action] wherever the action changes. */
static int same_actions(const kor_policy *policy, const kj_document *golden, const kj_value *runs)
{
    const char *wanted = NULL;
    size_t next = 0;
    int score;
    for (score = 0; score <= 100; score++) {
        const char *name = kor_action_name(kor_policy_action(policy, score));
        if (next < runs->length && (int)item(golden, item(golden, runs, next), 0)->number == score) {
            wanted = item(golden, item(golden, runs, next), 1)->text;
            next++;
        }
        if (name == NULL || wanted == NULL || strcmp(name, wanted) != 0) {
            return 0;
        }
    }
    return next == runs->length;
}

/* Two policies give the same version, the same actions and bit-identical calibrations. */
static int same_policy(const kor_policy *a, const kor_policy *b)
{
    int score;
    int i;
    for (score = -1; score <= 101; score++) {
        if (kor_policy_action(a, score) != kor_policy_action(b, score)) {
            return 0;
        }
    }
    for (i = 0; i <= 64; i++) {
        kor_calibrated first;
        kor_calibrated second;
        kor_status status = kor_calibrate(a, i / 64.0, &first);
        if (status != kor_calibrate(b, i / 64.0, &second) ||
            to_bits(first.probability) != to_bits(second.probability) || first.risk_score != second.risk_score ||
            first.action != second.action) {
            return 0;
        }
    }
    return strcmp(kor_policy_version(a), kor_policy_version(b)) == 0;
}

static void test_policy_loading(const kor_model *model, const char *policy_text, size_t policy_length,
                                const kj_document *golden)
{
    const kj_value *root = kj_root(golden);
    const kj_value *cases = member(golden, root, "policy_cases");
    double tolerance = member(golden, member(golden, root, "tolerance"), "calibrated_absolute")->number;
    kor_policy *policy = NULL;
    kor_policy *original = NULL;
    char digest[KOR_SHA256_HEX_LENGTH + 1];
    char old_digest[KOR_SHA256_HEX_LENGTH + 1];
    char *copy;
    size_t accepted_flips = 0;
    size_t index;
    size_t i;
    CHECK(kor_policy_load(policy_text, policy_length, model, &policy) == KOR_OK, "the committed policy must load");
    CHECK(policy != NULL && kj_is_string(member(golden, root, "policy_version"), kor_policy_version(policy)),
          "policy version");
    kor_policy_free(policy);
    policy = NULL;
    sha256_hex(policy_text, policy_length, 4096, digest);
    CHECK(kj_is_string(member(golden, root, "policy_sha256"), digest),
          "models/reliability_policy.json changed: update the policy edits in native/tools/make_golden.py, rerun it");
    if (strlen(policy_text) != policy_length || stored_digest(policy_text, old_digest) != 0) {
        CHECK(0, "the policy text must have a digest field and no NUL byte");
        return;
    }
    for (index = cases->first; index != KJ_NONE; index = kj_child(golden, index)->next) {
        const kj_value *entry = kj_child(golden, index);
        const char *name = member(golden, entry, "name")->text;
        kor_status expected = status_named(member(golden, entry, "expected"), 1);
        size_t length = 0;
        char *edited = edited_policy(policy_text, golden, member(golden, entry, "edits"), old_digest,
                                     member(golden, entry, "digest"), &length);
        kor_status status;
        CHECK(edited != NULL, "policy edit '%s' could not be applied", name);
        if (edited == NULL) {
            continue;
        }
        status = kor_policy_load(edited, length, model, &policy);
        CHECK(status == expected, "policy edit '%s' returned %s", name, kor_status_string(status));
        CHECK((status == KOR_OK) == (policy != NULL), "a policy is returned exactly on success");
        if (status == KOR_OK && expected == KOR_OK) {
            const kj_value *probes = member(golden, entry, "calibrated");
            size_t probe;
            CHECK(kj_is_string(member(golden, entry, "version"), kor_policy_version(policy)),
                  "policy edit '%s': version", name);
            CHECK(same_actions(policy, golden, member(golden, entry, "actions")), "policy edit '%s': actions", name);
            for (probe = probes->first; probe != KJ_NONE; probe = kj_child(golden, probe)->next) {
                check_calibration(policy, golden, kj_child(golden, probe), tolerance, name);
            }
        }
        kor_policy_free(policy);
        policy = NULL;
        free(edited);
    }
    /* Every proper prefix of the file is incomplete JSON. */
    for (i = 0; i + 1 < policy_length; i++) {
        kor_status status = kor_policy_load(policy_text, i, model, &policy);
        CHECK(status == KOR_ERR_JSON && policy == NULL, "policy prefix of %zu bytes returned %s", i,
              kor_status_string(status));
        kor_policy_free(policy);
        policy = NULL;
    }
    /*
     * As for the model, flipping the lowest bit of any single byte is
     * detected, unless it spells the same double, and then the policy must
     * act and calibrate exactly as the original does.
     */
    copy = malloc(policy_length + 1);
    if (copy == NULL || kor_policy_load(policy_text, policy_length, model, &original) != KOR_OK) {
        CHECK(0, "the committed policy must load");
        free(copy);
        return;
    }
    memcpy(copy, policy_text, policy_length);
    for (i = 0; i < policy_length; i++) {
        kor_status status;
        copy[i] = (char)(copy[i] ^ 1);
        status = kor_policy_load(copy, policy_length, model, &policy);
        if (status == KOR_OK) {
            accepted_flips++;
            CHECK(policy_text[i] >= '0' && policy_text[i] <= '9' && same_policy(original, policy),
                  "flipping policy byte %zu changed the policy without being detected", i);
        } else {
            CHECK(policy == NULL, "no policy is returned on failure");
        }
        kor_policy_free(policy);
        policy = NULL;
        copy[i] = policy_text[i];
    }
    report(stdout, "policy byte flips: %zu of %zu rejected, the other %zu spell the same doubles\n",
           policy_length - accepted_flips, policy_length, accepted_flips);
    kor_policy_free(original);
    free(copy);
}

/* The committed policy applies only to the exact model file it names, so edited models that load must refuse it. */
static void test_policy_binding(const char *model_text, size_t model_length, const char *policy_text,
                                size_t policy_length, const kj_document *golden)
{
    const kj_value *cases = member(golden, kj_root(golden), "binding_cases");
    char old_digest[KOR_SHA256_HEX_LENGTH + 1];
    size_t index;
    if (stored_digest(model_text, old_digest) != 0) {
        CHECK(0, "model digest field");
        return;
    }
    for (index = cases->first; index != KJ_NONE; index = kj_child(golden, index)->next) {
        const kj_value *entry = kj_child(golden, index);
        const char *name = member(golden, entry, "name")->text;
        const kj_value *new_digest = member(golden, entry, "digest");
        kor_status expected = status_named(member(golden, entry, "expected"), 1);
        kor_model *model = NULL;
        kor_policy *policy = NULL;
        size_t length = 0;
        char *edited = edited_model(model_text, model_length, member(golden, entry, "find")->text,
                                    member(golden, entry, "replace")->text, old_digest,
                                    new_digest->type == KJ_STRING ? new_digest->text : NULL, &length);
        kor_status status;
        CHECK(edited != NULL, "binding edit '%s' could not be applied", name);
        if (edited == NULL) {
            continue;
        }
        status = kor_model_load(edited, length, &model);
        CHECK(status == KOR_OK, "binding edit '%s': the edited model returned %s", name, kor_status_string(status));
        if (status == KOR_OK) {
            status = kor_policy_load(policy_text, policy_length, model, &policy);
            CHECK(status == expected, "binding edit '%s' returned %s", name, kor_status_string(status));
            CHECK((status == KOR_OK) == (policy != NULL), "a policy is returned exactly on success");
        }
        /* A policy keeps no reference to the model it was checked against. */
        kor_model_free(model);
        if (policy != NULL) {
            kor_calibrated calibrated;
            CHECK(kor_calibrate(policy, 0.5, &calibrated) == KOR_OK, "a policy outlives its model");
        }
        kor_policy_free(policy);
        free(edited);
    }
}

static void test_policy_api(const kor_model *model, const char *policy_text, size_t policy_length)
{
    static const char *const names[] = {"review_unscored", "monitor", "mfa", "review"};
    const double refused[] = {NAN, INFINITY, -INFINITY, -DBL_TRUE_MIN, 1.0 + DBL_EPSILON};
    kor_policy *policy = NULL;
    kor_policy *other;
    kor_calibrated calibrated;
    size_t i;
    CHECK(kor_policy_load(policy_text, policy_length, model, &policy) == KOR_OK, "the committed policy must load");
    if (policy == NULL) {
        return;
    }
    for (i = 0; i < sizeof refused / sizeof refused[0]; i++) {
        memset(&calibrated, 0x5A, sizeof calibrated);
        CHECK(kor_calibrate(policy, refused[i], &calibrated) == KOR_ABSTAIN && calibrated.risk_score == 0 &&
                  calibrated.probability == 0.0 && calibrated.action == KOR_ACTION_REVIEW_UNSCORED,
              "calibrating refused probability %zu", i);
    }
    CHECK(kor_calibrate(policy, -0.0, &calibrated) == KOR_OK && calibrated.risk_score == 0 &&
              calibrated.action == KOR_ACTION_REVIEW,
          "negative zero is a probability");
    CHECK(kor_calibrate(NULL, 0.5, &calibrated) == KOR_ERR_ARGUMENT, "NULL policy");
    CHECK(kor_calibrate(policy, 0.5, NULL) == KOR_ERR_ARGUMENT, "NULL calibration output");
    CHECK(kor_policy_action(NULL, 50) == KOR_ACTION_REVIEW_UNSCORED, "action without a policy");
    CHECK(kor_policy_action(policy, -1) == KOR_ACTION_REVIEW_UNSCORED &&
              kor_policy_action(policy, 101) == KOR_ACTION_REVIEW_UNSCORED &&
              kor_policy_action(policy, INT_MIN) == KOR_ACTION_REVIEW_UNSCORED &&
              kor_policy_action(policy, INT_MAX) == KOR_ACTION_REVIEW_UNSCORED,
          "scores outside 0 to 100 are unscored");
    CHECK(kor_policy_action(policy, 0) == KOR_ACTION_REVIEW && kor_policy_action(policy, 100) == KOR_ACTION_REVIEW,
          "without an MFA threshold every score needs review");
    for (i = 0; i < sizeof names / sizeof names[0]; i++) {
        const char *name = kor_action_name((kor_action)i);
        CHECK(name != NULL && strcmp(name, names[i]) == 0, "action name %zu", i);
    }
    /* NOLINTNEXTLINE(clang-analyzer-optin.core.EnumCastOutOfRange): out of range on purpose. */
    CHECK(kor_action_name((kor_action)4) == NULL, "action name out of range");
    /* On failure the output is NULL, whatever it held before. */
    other = policy;
    CHECK(kor_policy_load(NULL, 0, model, &other) == KOR_ERR_ARGUMENT && other == NULL, "NULL policy text");
    other = policy;
    CHECK(kor_policy_load(policy_text, policy_length, NULL, &other) == KOR_ERR_ARGUMENT && other == NULL, "NULL model");
    CHECK(kor_policy_load(policy_text, policy_length, model, NULL) == KOR_ERR_ARGUMENT, "NULL policy output");
    CHECK(kor_policy_load(policy_text, KOR_MAX_POLICY_BYTES + 1, model, &other) == KOR_ERR_TOO_LARGE && other == NULL,
          "oversized policy");
    CHECK(kor_policy_load("[]", 2, model, &other) == KOR_ERR_POLICY_CONTRACT && other == NULL, "array policy");
    CHECK(kor_policy_load("{}", 2, model, &other) == KOR_ERR_POLICY_CONTRACT && other == NULL, "empty policy");
    CHECK(kor_policy_load("\xef\xbb\xbf{}", 5, model, &other) == KOR_ERR_POLICY_CONTRACT && other == NULL,
          "a leading byte order mark is ignored");
    CHECK(kor_policy_load("{\"a\":", 5, model, &other) == KOR_ERR_JSON && other == NULL, "incomplete policy");
    CHECK(kor_policy_version(NULL) == NULL, "version of NULL");
    kor_policy_free(policy);
    kor_policy_free(NULL);
}

/*
 * Runs the scoring and repr() tests again under every installed locale from
 * the list whose decimal point is not '.', once per distinct decimal point:
 * a comma in de_DE and fr_FR, and the two-byte U+066B in ps_AF.
 */
static void test_locale(const char *model_text, size_t model_length, const char *policy_text, size_t policy_length,
                        const kj_document *golden)
{
    static const char *const names[] = {"de_DE.UTF-8", "de_DE.utf8", "fr_FR.UTF-8", "fr_FR.utf8", "ps_AF.UTF-8",
                                        "ps_AF.utf8",  "German_Germany.1252", "de_DE", "fr_FR"};
    char tested[8][8] = {{0}};
    size_t tested_count = 0;
    size_t i;
    for (i = 0; i < sizeof names / sizeof names[0] && tested_count < 8; i++) {
        const struct lconv *conventions;
        kor_model *model = NULL;
        kor_policy *policy = NULL;
        size_t j;
        int seen = 0;
        if (setlocale(LC_ALL, names[i]) == NULL) {
            continue;
        }
        conventions = localeconv();
        if (strcmp(conventions->decimal_point, ".") == 0 || strlen(conventions->decimal_point) >= sizeof tested[0]) {
            continue;
        }
        for (j = 0; j < tested_count; j++) {
            seen = seen || strcmp(tested[j], conventions->decimal_point) == 0;
        }
        if (seen) {
            continue;
        }
        (void)snprintf(tested[tested_count++], sizeof tested[0], "%s", conventions->decimal_point);
        report(stdout, "locale check: %s, decimal point of %zu byte(s)\n", names[i], strlen(tested[tested_count - 1]));
        CHECK(kor_model_load(model_text, model_length, &model) == KOR_OK, "model loads under %s", names[i]);
        if (model != NULL) {
            test_scoring(model, golden, names[i]);
            CHECK(kor_policy_load(policy_text, policy_length, model, &policy) == KOR_OK, "policy loads under %s",
                  names[i]);
        }
        if (policy != NULL) {
            test_calibration(policy, golden, names[i]);
        }
        test_repr(golden);
        kor_policy_free(policy);
        kor_model_free(model);
    }
    CHECK(setlocale(LC_ALL, "C") != NULL, "the C locale is always available");
    if (tested_count == 0) {
        report(stdout, "locale check: skipped, no locale with another decimal point is installed\n");
    }
}

static uint64_t next_random(uint64_t *state)
{
    uint64_t z = (*state += UINT64_C(0x9e3779b97f4a7c15));
    z = (z ^ (z >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    z = (z ^ (z >> 27)) * UINT64_C(0x94d049bb133111eb);
    return z ^ (z >> 31);
}

/* Doubles of several shapes for a large Python cross-check of kj_repr_double(). */
static int repr_dump(const char *count_text, const char *seed_text)
{
    unsigned long count = strtoul(count_text, NULL, 10);
    uint64_t state = (uint64_t)strtoull(seed_text, NULL, 10);
    unsigned long i;
    for (i = 0; i < count; i++) {
        uint64_t bits = next_random(&state);
        double value;
        char text[KJ_REPR_SIZE];
        uint64_t stored;
        switch (i % 6) {
        case 0:
            value = from_bits(bits);
            break;
        case 1:
            value = (double)(bits >> 11) * 0x1p-53 * pow(10.0, (double)(int)(bits % 41) - 20.0);
            break;
        case 2: {
            char decimal[48];
            uint64_t digits = next_random(&state) % UINT64_C(100000000000000000);
            int exponent = (int)(bits % 61) - 30;
            if (snprintf(decimal, sizeof decimal, "%" PRIu64 "e%d", digits % (UINT64_C(1) << (bits % 57 + 1)), exponent) <
                0) {
                return 1;
            }
            value = strtod(decimal, NULL);
            break;
        }
        case 3:
            value = ldexp((double)(1 + 2 * (bits % 8)), (int)(bits % 2098) - 1074);
            break;
        case 4: {
            /* Near the middle between two 15-digit decimals, where their rounding turns. */
            char decimal[48];
            uint64_t digits = UINT64_C(100000000000000) + next_random(&state) % UINT64_C(900000000000000);
            if (snprintf(decimal, sizeof decimal, "%" PRIu64 "5e%d", digits, (int)(bits % 633) - 340) < 0) {
                return 1;
            }
            value = strtod(decimal, NULL);
            if (bits >> 62 == 1) {
                value = nextafter(value, INFINITY);
            } else if (bits >> 62 == 2) {
                value = nextafter(value, 0.0);
            }
            break;
        }
        default: {
            /* Next to a power of ten, or to the smallest normal value. */
            char decimal[16];
            if (bits >> 63) {
                value = from_bits(UINT64_C(0x0010000000000000) - UINT64_C(1048576) + bits % UINT64_C(2097152));
                break;
            }
            if (snprintf(decimal, sizeof decimal, "1e%d", (int)(bits % 632) - 323) < 0) {
                return 1;
            }
            value = nextafter(strtod(decimal, NULL), bits >> 62 ? INFINITY : 0.0);
            break;
        }
        }
        if (!isfinite(value)) {
            continue;
        }
        if (kj_repr_double(value, text) == 0) {
            return 1;
        }
        memcpy(&stored, &value, sizeof stored);
        if (printf("%016" PRIx64 " %s\n", stored, text) < 0) {
            return 1;
        }
    }
    return fflush(stdout) == 0 ? 0 : 1;
}

#ifdef KOR_TEST_POLICY
#define DEFAULT_POLICY KOR_TEST_POLICY
#else
#define DEFAULT_POLICY NULL
#endif

int main(int argc, char **argv)
{
    char *model_text = NULL;
    char *golden_text = NULL;
    char *policy_text = NULL;
    size_t model_length = 0;
    size_t golden_length = 0;
    size_t policy_length = 0;
    const char *policy_path;
    char *const *paths = argv + 1;
    int path_count = argc - 1;
    kj_document golden;
    kor_model *model = NULL;
    kor_policy *policy = NULL;
    if (argc == 4 && strcmp(argv[1], "--repr-dump") == 0) {
        return repr_dump(argv[2], argv[3]);
    }
    if (path_count > 0 && strcmp(paths[0], "--exact") == 0) {
        require_identical = 1;
        paths++;
        path_count--;
    }
    policy_path = path_count == 3 ? paths[2] : DEFAULT_POLICY;
    if ((path_count != 2 && path_count != 3) || policy_path == NULL) {
        report(stderr, "usage: kor_tests [--exact] MODEL.json GOLDEN.json [POLICY.json] | --repr-dump COUNT SEED\n");
        return 2;
    }
    if (read_file(paths[0], &model_text, &model_length) != 0 ||
        read_file(paths[1], &golden_text, &golden_length) != 0 ||
        read_file(policy_path, &policy_text, &policy_length) != 0) {
        free(model_text);
        free(golden_text);
        return 2;
    }
    if (kj_parse(golden_text, golden_length, &golden) != KOR_OK ||
        !kj_is_string(kj_member(&golden, kj_root(&golden), "format"), "kor-native-golden-v1")) {
        report(stderr, "cannot read the golden vectors\n");
        free(model_text);
        free(golden_text);
        free(policy_text);
        return 2;
    }
    test_version();
    test_sha256(&golden);
    test_repr(&golden);
    test_json_reader();
    test_canonical(&golden);
    test_model_loading(model_text, model_length, &golden);
    if (kor_model_load(model_text, model_length, &model) == KOR_OK) {
        test_scoring(model, &golden, "golden");
        test_api(model);
        test_policy_loading(model, policy_text, policy_length, &golden);
        test_policy_api(model, policy_text, policy_length);
        if (kor_policy_load(policy_text, policy_length, model, &policy) == KOR_OK) {
            test_calibration(policy, &golden, "golden");
        }
        kor_policy_free(policy);
    }
    kor_model_free(model);
    test_policy_binding(model_text, model_length, policy_text, policy_length, &golden);
    test_locale(model_text, model_length, policy_text, policy_length, &golden);
    report(stdout,
           "%lu checks, %lu failed. Largest differences from Python: probability %g, contribution %g, "
           "calibrated probability %g\n",
           check_count, failure_count, max_probability_difference, max_contribution_difference,
           max_calibrated_difference);
    kj_free(&golden);
    free(model_text);
    free(golden_text);
    free(policy_text);
    if (fflush(stdout) != 0) {
        output_failed = 1;
    }
    return failure_count == 0 && !output_failed ? 0 : 1;
}
