/*
 * libFuzzer harness for the strict JSON reader and the canonical writer.
 *
 * Beyond memory safety it checks three properties: every finite number's
 * repr() reads back as the same double, accepted input has a canonical form
 * unless it holds an infinite number, and that canonical form reads back
 * and canonicalizes to the very same bytes.
 */
#include "fuzz_common.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    kj_document document;
    kj_document again;
    fuzz_output first = {NULL, 0, 0};
    fuzz_output second = {NULL, 0, 0};
    kor_status status;
    size_t i;
    if (kj_parse((const char *)data, size, &document) != KOR_OK) {
        return 0;
    }
    for (i = 0; i < document.count; i++) {
        if (document.values[i].type == KJ_NUMBER) {
            fuzz_check_repr(document.values[i].number);
        }
    }
    status = kj_write_canonical(&document, kj_root(&document), NULL, fuzz_append, &first);
    kj_free(&document);
    if (status == KOR_ERR_CONTRACT || status == KOR_ERR_MEMORY) {
        /* An infinite number, which Python refuses too, or no memory for the output. */
        free(first.data);
        return 0;
    }
    if (status != KOR_OK || first.length == 0) {
        abort();
    }
    status = kj_parse(first.data, first.length, &again);
    if (status == KOR_ERR_TOO_LARGE && first.length > KOR_MAX_MODEL_BYTES) {
        /* Numbers such as 1e15 grow when written out, which can pass the size limit. */
        free(first.data);
        return 0;
    }
    if (status != KOR_OK) {
        abort();
    }
    status = kj_write_canonical(&again, kj_root(&again), NULL, fuzz_append, &second);
    kj_free(&again);
    if (status != KOR_ERR_MEMORY &&
        (status != KOR_OK || second.length != first.length || memcmp(first.data, second.data, first.length) != 0)) {
        abort();
    }
    free(first.data);
    free(second.data);
    return 0;
}
