#include "json.h"

#include <float.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct kj_parser {
    const unsigned char *at;
    const unsigned char *end;
    kj_document *document;
    int depth;
} kj_parser;

typedef struct kj_member_ref {
    const char *key;
    size_t key_length;
    size_t index;
} kj_member_ref;

static kor_status parse_value(kj_parser *parser, size_t *index);

static int is_digit(unsigned char c)
{
    return c >= '0' && c <= '9';
}

static void skip_space(kj_parser *parser)
{
    while (parser->at < parser->end) {
        unsigned char c = *parser->at;
        if (c != ' ' && c != '\t' && c != '\n' && c != '\r') {
            return;
        }
        parser->at++;
    }
}

static kor_status add_value(kj_parser *parser, kj_type type, size_t *index)
{
    kj_document *document = parser->document;
    if (document->count >= KJ_MAX_VALUES) {
        return KOR_ERR_TOO_LARGE;
    }
    if (document->count == document->capacity) {
        size_t capacity = document->capacity == 0 ? 64 : document->capacity * 2;
        kj_value *grown;
        if (capacity > KJ_MAX_VALUES) {
            capacity = KJ_MAX_VALUES;
        }
        grown = realloc(document->values, capacity * sizeof *grown);
        if (grown == NULL) {
            return KOR_ERR_MEMORY;
        }
        document->values = grown;
        document->capacity = capacity;
    }
    document->values[document->count] = (kj_value){.type = type, .first = KJ_NONE, .next = KJ_NONE};
    *index = document->count++;
    return KOR_OK;
}

static kor_status parse_literal(kj_parser *parser, const char *word, kj_type type, size_t *index)
{
    size_t length = strlen(word);
    if ((size_t)(parser->end - parser->at) < length || memcmp(parser->at, word, length) != 0) {
        return KOR_ERR_JSON;
    }
    parser->at += length;
    return add_value(parser, type, index);
}

/* Length of the well-formed UTF-8 sequence at `at`, or 0 (Unicode Table 3-7). */
static size_t utf8_length(const unsigned char *at, const unsigned char *end)
{
    unsigned char lead = at[0];
    unsigned char low = 0x80;
    unsigned char high = 0xBF;
    size_t length;
    size_t i;
    if (lead >= 0xC2 && lead <= 0xDF) {
        length = 2;
    } else if (lead >= 0xE0 && lead <= 0xEF) {
        length = 3;
        if (lead == 0xE0) {
            low = 0xA0;
        } else if (lead == 0xED) {
            high = 0x9F;
        }
    } else if (lead >= 0xF0 && lead <= 0xF4) {
        length = 4;
        if (lead == 0xF0) {
            low = 0x90;
        } else if (lead == 0xF4) {
            high = 0x8F;
        }
    } else {
        return 0;
    }
    if ((size_t)(end - at) < length || at[1] < low || at[1] > high) {
        return 0;
    }
    for (i = 2; i < length; i++) {
        if (at[i] < 0x80 || at[i] > 0xBF) {
            return 0;
        }
    }
    return length;
}

static int read_hex4(kj_parser *parser, unsigned long *code)
{
    unsigned long result = 0;
    int i;
    if (parser->end - parser->at < 4) {
        return -1;
    }
    for (i = 0; i < 4; i++) {
        unsigned char c = parser->at[i];
        unsigned long digit;
        if (c >= '0' && c <= '9') {
            digit = (unsigned long)(c - '0');
        } else if (c >= 'a' && c <= 'f') {
            digit = (unsigned long)(c - 'a') + 10;
        } else if (c >= 'A' && c <= 'F') {
            digit = (unsigned long)(c - 'A') + 10;
        } else {
            return -1;
        }
        result = result * 16 + digit;
    }
    parser->at += 4;
    *code = result;
    return 0;
}

static size_t put_utf8(unsigned long code, unsigned char *out)
{
    if (code < 0x80) {
        out[0] = (unsigned char)code;
        return 1;
    }
    if (code < 0x800) {
        out[0] = (unsigned char)(0xC0 | (code >> 6));
        out[1] = (unsigned char)(0x80 | (code & 0x3F));
        return 2;
    }
    if (code < 0x10000) {
        out[0] = (unsigned char)(0xE0 | (code >> 12));
        out[1] = (unsigned char)(0x80 | ((code >> 6) & 0x3F));
        out[2] = (unsigned char)(0x80 | (code & 0x3F));
        return 3;
    }
    out[0] = (unsigned char)(0xF0 | (code >> 18));
    out[1] = (unsigned char)(0x80 | ((code >> 12) & 0x3F));
    out[2] = (unsigned char)(0x80 | ((code >> 6) & 0x3F));
    out[3] = (unsigned char)(0x80 | (code & 0x3F));
    return 4;
}

/*
 * Decodes the string at parser->at (an opening quote) into the document's
 * string buffer. A decoded string plus its NUL never needs more bytes than
 * its quoted source, so a buffer of input length + 1 always suffices.
 */
static kor_status parse_string(kj_parser *parser, const char **text, size_t *length)
{
    kj_document *document = parser->document;
    unsigned char *out = (unsigned char *)document->strings + document->strings_used;
    size_t used = 0;
    parser->at++;
    for (;;) {
        unsigned char c;
        unsigned long code;
        if (parser->at >= parser->end) {
            return KOR_ERR_JSON;
        }
        c = *parser->at;
        if (c == '"') {
            parser->at++;
            break;
        }
        if (c < 0x20) {
            return KOR_ERR_JSON;
        }
        if (c >= 0x80) {
            size_t sequence = utf8_length(parser->at, parser->end);
            if (sequence == 0) {
                return KOR_ERR_JSON;
            }
            memcpy(out + used, parser->at, sequence);
            used += sequence;
            parser->at += sequence;
            continue;
        }
        if (c != '\\') {
            out[used++] = c;
            parser->at++;
            continue;
        }
        if (parser->end - parser->at < 2) {
            return KOR_ERR_JSON;
        }
        c = parser->at[1];
        parser->at += 2;
        switch (c) {
        case '"':
        case '\\':
        case '/':
            out[used++] = c;
            continue;
        case 'b':
            out[used++] = '\b';
            continue;
        case 'f':
            out[used++] = '\f';
            continue;
        case 'n':
            out[used++] = '\n';
            continue;
        case 'r':
            out[used++] = '\r';
            continue;
        case 't':
            out[used++] = '\t';
            continue;
        case 'u':
            break;
        default:
            return KOR_ERR_JSON;
        }
        if (read_hex4(parser, &code) != 0) {
            return KOR_ERR_JSON;
        }
        if (code >= 0xD800 && code <= 0xDBFF) {
            unsigned long low;
            if (parser->end - parser->at < 2 || parser->at[0] != '\\' || parser->at[1] != 'u') {
                return KOR_ERR_JSON;
            }
            parser->at += 2;
            if (read_hex4(parser, &low) != 0 || low < 0xDC00 || low > 0xDFFF) {
                return KOR_ERR_JSON;
            }
            code = 0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00);
        } else if (code >= 0xDC00 && code <= 0xDFFF) {
            return KOR_ERR_JSON;
        }
        used += put_utf8(code, out + used);
    }
    out[used] = '\0';
    *text = (const char *)out;
    *length = used;
    document->strings_used += used + 1;
    return KOR_OK;
}

static kor_status parse_number(kj_parser *parser, size_t *index)
{
    const unsigned char *start = parser->at;
    const unsigned char *at = start;
    const unsigned char *integer_start;
    const unsigned char *integer_end;
    const unsigned char *fraction = NULL;
    const unsigned char *fraction_end = NULL;
    long exponent = 0;
    int integer = 1;
    char buffer[KJ_MAX_NUMBER_LENGTH + 32];
    size_t used = 0;
    int written;
    kor_status status;
    kj_value *value;

    if (at < parser->end && *at == '-') {
        at++;
    }
    integer_start = at;
    if (at >= parser->end) {
        return KOR_ERR_JSON;
    }
    if (*at == '0') {
        at++;
    } else if (*at >= '1' && *at <= '9') {
        while (at < parser->end && is_digit(*at)) {
            at++;
        }
    } else {
        return KOR_ERR_JSON;
    }
    integer_end = at;
    if (at < parser->end && *at == '.') {
        integer = 0;
        at++;
        fraction = at;
        while (at < parser->end && is_digit(*at)) {
            at++;
        }
        if (at == fraction) {
            return KOR_ERR_JSON;
        }
        fraction_end = at;
    }
    if (at < parser->end && (*at == 'e' || *at == 'E')) {
        int negative = 0;
        const unsigned char *digits;
        integer = 0;
        at++;
        if (at < parser->end && (*at == '+' || *at == '-')) {
            negative = *at == '-';
            at++;
        }
        digits = at;
        while (at < parser->end && is_digit(*at)) {
            /* Saturate: beyond this the result is already 0 or infinity. */
            if (exponent < 100000) {
                exponent = exponent * 10 + (long)(*at - '0');
            }
            at++;
        }
        if (at == digits) {
            return KOR_ERR_JSON;
        }
        if (negative) {
            exponent = -exponent;
        }
    }
    if ((size_t)(at - start) > KJ_MAX_NUMBER_LENGTH) {
        return KOR_ERR_TOO_LARGE;
    }
    /*
     * Rewrite "12.5e3" as "125e2" so that strtod never meets a decimal point,
     * which it would read according to the current locale.
     */
    if (start != integer_start) {
        buffer[used++] = '-';
    }
    memcpy(buffer + used, integer_start, (size_t)(integer_end - integer_start));
    used += (size_t)(integer_end - integer_start);
    if (fraction != NULL) {
        memcpy(buffer + used, fraction, (size_t)(fraction_end - fraction));
        used += (size_t)(fraction_end - fraction);
        exponent -= (long)(fraction_end - fraction);
    }
    written = snprintf(buffer + used, sizeof buffer - used, "e%ld", exponent);
    if (written < 0 || (size_t)written >= sizeof buffer - used) {
        return KOR_ERR_JSON;
    }
    status = add_value(parser, KJ_NUMBER, index);
    if (status != KOR_OK) {
        return status;
    }
    value = &parser->document->values[*index];
    value->is_integer = integer;
    value->number = strtod(buffer, NULL);
    value->text = (const char *)start;
    value->length = (size_t)(at - start);
    parser->at = at;
    return KOR_OK;
}

static int compare_keys(const char *a, size_t a_length, const char *b, size_t b_length)
{
    size_t shared = a_length < b_length ? a_length : b_length;
    int order = shared == 0 ? 0 : memcmp(a, b, shared);
    if (order != 0) {
        return order;
    }
    return (a_length > b_length) - (a_length < b_length);
}

static int compare_member_refs(const void *left, const void *right)
{
    const kj_member_ref *a = left;
    const kj_member_ref *b = right;
    return compare_keys(a->key, a->key_length, b->key, b->key_length);
}

/*
 * Relinks the members of an object in key order (UTF-8 byte order, which is
 * code point order, as Python's sort_keys uses) and rejects repeated keys.
 */
static kor_status sort_members(kj_document *document, size_t object)
{
    kj_value *values = document->values;
    size_t count = values[object].length;
    size_t member;
    size_t i = 0;
    kj_member_ref *refs;
    if (count < 2) {
        return KOR_OK;
    }
    refs = malloc(count * sizeof *refs);
    if (refs == NULL) {
        return KOR_ERR_MEMORY;
    }
    for (member = values[object].first; member != KJ_NONE && i < count; member = values[member].next) {
        refs[i].key = values[member].key;
        refs[i].key_length = values[member].key_length;
        refs[i].index = member;
        i++;
    }
    qsort(refs, count, sizeof *refs, compare_member_refs);
    for (i = 1; i < count; i++) {
        if (compare_member_refs(&refs[i - 1], &refs[i]) == 0) {
            free(refs);
            return KOR_ERR_JSON;
        }
    }
    values[object].first = refs[0].index;
    for (i = 0; i + 1 < count; i++) {
        values[refs[i].index].next = refs[i + 1].index;
    }
    values[refs[count - 1].index].next = KJ_NONE;
    free(refs);
    return KOR_OK;
}

/* NOLINTNEXTLINE(misc-no-recursion): nesting is limited to KJ_MAX_DEPTH levels. */
static kor_status parse_container(kj_parser *parser, size_t *index, int object)
{
    char close = object ? '}' : ']';
    size_t self;
    size_t last = KJ_NONE;
    size_t count = 0;
    kor_status status;
    if (++parser->depth > KJ_MAX_DEPTH) {
        return KOR_ERR_TOO_LARGE;
    }
    status = add_value(parser, object ? KJ_OBJECT : KJ_ARRAY, &self);
    if (status != KOR_OK) {
        return status;
    }
    parser->at++;
    skip_space(parser);
    if (parser->at < parser->end && *parser->at == (unsigned char)close) {
        parser->at++;
    } else {
        for (;;) {
            const char *key = NULL;
            size_t key_length = 0;
            size_t child;
            skip_space(parser);
            if (object) {
                if (parser->at >= parser->end || *parser->at != '"') {
                    return KOR_ERR_JSON;
                }
                status = parse_string(parser, &key, &key_length);
                if (status != KOR_OK) {
                    return status;
                }
                skip_space(parser);
                if (parser->at >= parser->end || *parser->at != ':') {
                    return KOR_ERR_JSON;
                }
                parser->at++;
                skip_space(parser);
            }
            status = parse_value(parser, &child);
            if (status != KOR_OK) {
                return status;
            }
            parser->document->values[child].key = key;
            parser->document->values[child].key_length = key_length;
            if (last == KJ_NONE) {
                parser->document->values[self].first = child;
            } else {
                parser->document->values[last].next = child;
            }
            last = child;
            count++;
            skip_space(parser);
            if (parser->at < parser->end && *parser->at == ',') {
                parser->at++;
                continue;
            }
            if (parser->at < parser->end && *parser->at == (unsigned char)close) {
                parser->at++;
                break;
            }
            return KOR_ERR_JSON;
        }
    }
    parser->document->values[self].length = count;
    if (object) {
        status = sort_members(parser->document, self);
        if (status != KOR_OK) {
            return status;
        }
    }
    parser->depth--;
    *index = self;
    return KOR_OK;
}

/* NOLINTNEXTLINE(misc-no-recursion): nesting is limited to KJ_MAX_DEPTH levels. */
static kor_status parse_value(kj_parser *parser, size_t *index)
{
    const char *text;
    size_t length;
    kor_status status;
    if (parser->at >= parser->end) {
        return KOR_ERR_JSON;
    }
    switch (*parser->at) {
    case '{':
        return parse_container(parser, index, 1);
    case '[':
        return parse_container(parser, index, 0);
    case '"':
        status = parse_string(parser, &text, &length);
        if (status != KOR_OK) {
            return status;
        }
        status = add_value(parser, KJ_STRING, index);
        if (status != KOR_OK) {
            return status;
        }
        parser->document->values[*index].text = text;
        parser->document->values[*index].length = length;
        return KOR_OK;
    case 't':
        return parse_literal(parser, "true", KJ_TRUE, index);
    case 'f':
        return parse_literal(parser, "false", KJ_FALSE, index);
    case 'n':
        return parse_literal(parser, "null", KJ_NULL, index);
    default:
        return parse_number(parser, index);
    }
}

void kj_free(kj_document *document)
{
    if (document == NULL) {
        return;
    }
    free(document->values);
    free(document->strings);
    document->values = NULL;
    document->strings = NULL;
    document->count = 0;
    document->capacity = 0;
    document->strings_used = 0;
}

kor_status kj_parse(const char *input, size_t length, kj_document *document)
{
    kj_parser parser;
    size_t root;
    kor_status status;
    if (document == NULL) {
        return KOR_ERR_ARGUMENT;
    }
    document->values = NULL;
    document->count = 0;
    document->capacity = 0;
    document->strings = NULL;
    document->strings_used = 0;
    if (input == NULL) {
        return KOR_ERR_ARGUMENT;
    }
    if (length > KOR_MAX_MODEL_BYTES) {
        return KOR_ERR_TOO_LARGE;
    }
    document->strings = malloc(length + 1);
    if (document->strings == NULL) {
        return KOR_ERR_MEMORY;
    }
    parser.at = (const unsigned char *)input;
    parser.end = parser.at + length;
    parser.document = document;
    parser.depth = 0;
    skip_space(&parser);
    status = parse_value(&parser, &root);
    if (status == KOR_OK) {
        skip_space(&parser);
        if (parser.at != parser.end) {
            status = KOR_ERR_JSON;
        }
    }
    if (status != KOR_OK) {
        kj_free(document);
    }
    return status;
}

const kj_value *kj_root(const kj_document *document)
{
    return document->count == 0 ? NULL : &document->values[0];
}

const kj_value *kj_child(const kj_document *document, size_t index)
{
    return index == KJ_NONE || index >= document->count ? NULL : &document->values[index];
}

const kj_value *kj_member(const kj_document *document, const kj_value *object, const char *key)
{
    size_t length = strlen(key);
    size_t member;
    if (object == NULL || object->type != KJ_OBJECT) {
        return NULL;
    }
    for (member = object->first; member != KJ_NONE; member = document->values[member].next) {
        const kj_value *value = &document->values[member];
        if (value->key_length == length && memcmp(value->key, key, length) == 0) {
            return value;
        }
    }
    return NULL;
}

int kj_is_string(const kj_value *value, const char *text)
{
    size_t length = strlen(text);
    return value != NULL && value->type == KJ_STRING && value->length == length &&
           memcmp(value->text, text, length) == 0;
}

static kor_status emit(kj_sink sink, void *context, const char *bytes, size_t length)
{
    return sink(context, bytes, length) == 0 ? KOR_OK : KOR_ERR_MEMORY;
}

kor_status kj_write_string(const char *text, size_t length, kj_sink sink, void *context)
{
    static const char hex[] = "0123456789abcdef";
    size_t start = 0;
    size_t i;
    kor_status status = emit(sink, context, "\"", 1);
    for (i = 0; status == KOR_OK && i < length; i++) {
        unsigned char c = (unsigned char)text[i];
        char escape[6];
        size_t escape_length = 2;
        if (c >= 0x20 && c != '"' && c != '\\') {
            continue;
        }
        escape[0] = '\\';
        switch (c) {
        case '"':
            escape[1] = '"';
            break;
        case '\\':
            escape[1] = '\\';
            break;
        case '\b':
            escape[1] = 'b';
            break;
        case '\f':
            escape[1] = 'f';
            break;
        case '\n':
            escape[1] = 'n';
            break;
        case '\r':
            escape[1] = 'r';
            break;
        case '\t':
            escape[1] = 't';
            break;
        default:
            escape[1] = 'u';
            escape[2] = '0';
            escape[3] = '0';
            escape[4] = hex[c >> 4];
            escape[5] = hex[c & 0x0F];
            escape_length = 6;
            break;
        }
        if (i > start) {
            status = emit(sink, context, text + start, i - start);
        }
        if (status == KOR_OK) {
            status = emit(sink, context, escape, escape_length);
        }
        start = i + 1;
    }
    if (status == KOR_OK && length > start) {
        status = emit(sink, context, text + start, length - start);
    }
    if (status == KOR_OK) {
        status = emit(sink, context, "\"", 1);
    }
    return status;
}

static int round_trips(const char *digits, size_t count, int exponent, double value)
{
    char text[64];
    int written;
    memcpy(text, digits, count);
    /* An integer mantissa and an exponent: no locale-specific decimal point. */
    written = snprintf(text + count, sizeof text - count, "e%d", exponent - (int)count + 1);
    if (written < 0 || (size_t)written >= sizeof text - count) {
        return 0;
    }
    return strtod(text, NULL) == value;
}

/* Adds one unit in the last place (delta 1) or removes one (delta -1). Fails if the length would change. */
static int step_digits(char *digits, size_t count, int delta)
{
    size_t i = count;
    while (i > 0) {
        i--;
        if (delta > 0) {
            if (digits[i] != '9') {
                digits[i]++;
                return 1;
            }
            digits[i] = '0';
        } else {
            if (digits[i] != '0') {
                digits[i]--;
                return digits[0] != '0';
            }
            digits[i] = '9';
        }
    }
    return 0;
}

/*
 * Writes the first `precision` significant digits of value, correctly
 * rounded, and the decimal exponent of the first digit, as "%.*e" does.
 */
static int rounded_digits(double value, int precision, char *digits, size_t size, int *exponent)
{
    char text[64];
    size_t n = 0;
    const char *at;
    long decimal_exponent;
    int written = snprintf(text, sizeof text, "%.*e", precision - 1, value);
    if (written < 0 || (size_t)written >= sizeof text) {
        return -1;
    }
    /* Keep only the digits: the decimal point between them depends on the locale. */
    for (at = text; *at != '\0' && *at != 'e' && *at != 'E'; at++) {
        if (*at >= '0' && *at <= '9' && n < size) {
            digits[n++] = *at;
        }
    }
    if (*at == '\0' || n != (size_t)precision) {
        return -1;
    }
    decimal_exponent = strtol(at + 1, NULL, 10);
    if (decimal_exponent < -400 || decimal_exponent > 400) {
        return -1;
    }
    *exponent = (int)decimal_exponent;
    return 0;
}

/*
 * Finds the shortest decimal digits that read back as value, preferring the
 * nearest when several of that length exist, as Python's repr does. For each
 * length the correctly rounded digits are tried first. When they fall
 * outside the rounding interval (which is lopsided at powers of two), only
 * their neighbour on the wider side can be inside it.
 *
 * For a normal value one check covers every length up to DBL_DIG (15). A
 * decimal that reads back as a normal double lies within 2^-53 of it,
 * relative to its size. Let 10^k be the largest power of ten at or below the
 * value. Decimals of up to 15 digits below 10^k are at most 10^k - 10^(k-15),
 * too far below to read back, since 2^-53 is less than 10^-15. From 10^k up
 * they are all multiples of 10^(k-14), which is more than 10^-15 of the
 * value, and 2^-53 is less than half of that. So a decimal of up to 15
 * digits that reads back is the 15-digit rounding of the value, perhaps with
 * zeros at its end. If that rounding does not read back, no shorter decimal
 * does, and the search goes on at 16 digits. This holds in the default
 * rounding mode, round to nearest, which Python always uses. Subnormal values
 * have fewer significant bits, so their search starts at 1 digit.
 */
static int shortest_digits(double value, char *digits, size_t *count, int *exponent)
{
    char candidate[24];
    int precision = 1;
    int found = 0;
    if (value >= DBL_MIN) {
        if (rounded_digits(value, DBL_DIG, candidate, sizeof candidate, exponent) != 0) {
            return -1;
        }
        *count = DBL_DIG;
        memcpy(digits, candidate, DBL_DIG);
        found = round_trips(digits, DBL_DIG, *exponent, value);
        precision = DBL_DIG + 1;
    }
    for (; !found && precision <= 17; precision++) {
        size_t n = (size_t)precision;
        int delta;
        if (rounded_digits(value, precision, candidate, sizeof candidate, exponent) != 0) {
            return -1;
        }
        *count = n;
        memcpy(digits, candidate, n);
        /* 17 digits always read back. */
        found = precision == 17 || round_trips(digits, n, *exponent, value);
        for (delta = 1; !found && delta >= -1; delta -= 2) {
            memcpy(digits, candidate, n);
            found = step_digits(digits, n, delta) && round_trips(digits, n, *exponent, value);
        }
    }
    while (*count > 1 && digits[*count - 1] == '0') {
        (*count)--;
    }
    return 0;
}

size_t kj_repr_double(double value, char *buffer)
{
    char digits[24];
    size_t count = 0;
    size_t used = 0;
    size_t i;
    int exponent = 0;
    int point;
    if (!isfinite(value)) {
        return 0;
    }
    if (signbit(value)) {
        buffer[used++] = '-';
        value = -value;
    }
    if (value == 0.0) {
        memcpy(buffer + used, "0.0", 4);
        return used + 3;
    }
    if (shortest_digits(value, digits, &count, &exponent) != 0 || count == 0) {
        return 0;
    }
    /* Python's decpt: the value is 0.<digits> times ten to the power `point`. */
    point = exponent + 1;
    if (point <= -4 || point > 16) {
        unsigned magnitude = (unsigned)(exponent < 0 ? -exponent : exponent);
        buffer[used++] = digits[0];
        if (count > 1) {
            buffer[used++] = '.';
            memcpy(buffer + used, digits + 1, count - 1);
            used += count - 1;
        }
        buffer[used++] = 'e';
        buffer[used++] = exponent < 0 ? '-' : '+';
        if (magnitude >= 100) {
            buffer[used++] = (char)('0' + magnitude / 100);
        }
        buffer[used++] = (char)('0' + magnitude / 10 % 10);
        buffer[used++] = (char)('0' + magnitude % 10);
    } else if (point <= 0) {
        buffer[used++] = '0';
        buffer[used++] = '.';
        for (i = 0; i < (size_t)-point; i++) {
            buffer[used++] = '0';
        }
        memcpy(buffer + used, digits, count);
        used += count;
    } else if ((size_t)point >= count) {
        memcpy(buffer + used, digits, count);
        used += count;
        for (i = count; i < (size_t)point; i++) {
            buffer[used++] = '0';
        }
        buffer[used++] = '.';
        buffer[used++] = '0';
    } else {
        memcpy(buffer + used, digits, (size_t)point);
        used += (size_t)point;
        buffer[used++] = '.';
        memcpy(buffer + used, digits + point, count - (size_t)point);
        used += count - (size_t)point;
    }
    buffer[used] = '\0';
    return used;
}

/* NOLINTNEXTLINE(misc-no-recursion): nesting is limited to KJ_MAX_DEPTH levels. */
static kor_status write_value(const kj_document *document, const kj_value *value, const char *skip_key,
                              kj_sink sink, void *context)
{
    char number[KJ_REPR_SIZE];
    size_t length;
    size_t member;
    int first = 1;
    kor_status status;
    switch (value->type) {
    case KJ_NULL:
        return emit(sink, context, "null", 4);
    case KJ_FALSE:
        return emit(sink, context, "false", 5);
    case KJ_TRUE:
        return emit(sink, context, "true", 4);
    case KJ_STRING:
        return kj_write_string(value->text, value->length, sink, context);
    case KJ_NUMBER:
        if (value->is_integer) {
            /* Python reads -0 as the integer 0. */
            if (value->length == 2 && value->text[0] == '-' && value->text[1] == '0') {
                return emit(sink, context, "0", 1);
            }
            return emit(sink, context, value->text, value->length);
        }
        length = kj_repr_double(value->number, number);
        return length == 0 ? KOR_ERR_CONTRACT : emit(sink, context, number, length);
    case KJ_ARRAY:
    case KJ_OBJECT:
        break;
    default:
        return KOR_ERR_CONTRACT;
    }
    status = emit(sink, context, value->type == KJ_ARRAY ? "[" : "{", 1);
    for (member = value->first; status == KOR_OK && member != KJ_NONE; member = document->values[member].next) {
        const kj_value *item = &document->values[member];
        if (skip_key != NULL && item->key_length == strlen(skip_key) &&
            memcmp(item->key, skip_key, item->key_length) == 0) {
            continue;
        }
        if (!first) {
            status = emit(sink, context, ",", 1);
        }
        first = 0;
        if (status == KOR_OK && value->type == KJ_OBJECT) {
            status = kj_write_string(item->key, item->key_length, sink, context);
            if (status == KOR_OK) {
                status = emit(sink, context, ":", 1);
            }
        }
        if (status == KOR_OK) {
            status = write_value(document, item, NULL, sink, context);
        }
    }
    if (status == KOR_OK) {
        status = emit(sink, context, value->type == KJ_ARRAY ? "]" : "}", 1);
    }
    return status;
}

kor_status kj_write_canonical(const kj_document *document, const kj_value *value, const char *skip_key,
                              kj_sink sink, void *context)
{
    if (document == NULL || value == NULL || sink == NULL) {
        return KOR_ERR_ARGUMENT;
    }
    return write_value(document, value, value->type == KJ_OBJECT ? skip_key : NULL, sink, context);
}
