# Kor C scoring library

A portable C11 library and command line tool that reproduce the scores of the default Kor model from its existing model file, `models/demo_model.json` (`els-logistic-v1`). It reimplements `predict_portable()` from `src/models/core.py` and the model checks of `validate_artifact()`, and it is tested against golden vectors written by the Python reference. It never trains, changes or calibrates the model.

**Tested boundary:** x86-64 Linux (Ubuntu 24.04) with GCC 13 and Clang 18. It has not been built or run on Windows, macOS, IBM Z or s390x, and it has no production or real-world validation. Its scores carry the same synthetic-data limits as the rest of the project, described in [what is actually validated](../README.md#what-is-actually-validated).

## Build and test

You need CMake 3.16 or newer and a C11 compiler. Run from the repository root:

```bash
cmake -S native -B native/build -DCMAKE_BUILD_TYPE=Release -DKOR_WERROR=ON
cmake --build native/build
(cd native/build && ctest --output-on-failure)
cmake --install native/build --prefix /tmp/kor-install
```

The install step copies `libkor_score.a`, `include/kor/score.h` and `kor-score` under the prefix. Build options:

| Option | Default | Effect |
|---|---|---|
| `KOR_WERROR` | `OFF` | Treat compiler warnings as errors. |
| `KOR_SANITIZE` | `OFF` | Build with AddressSanitizer and UndefinedBehaviorSanitizer. |
| `KOR_FUZZ` | `OFF` | Build the libFuzzer harnesses. Needs Clang. |
| `KOR_BUILD_TESTS` | `ON` | Build the unit, command line and thread tests. |

GCC and Clang builds use `-Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wformat=2` and `-ffp-contract=off`, which keeps every multiply and add separately rounded as in Python. The thread test needs POSIX threads and is skipped where they are missing.

## Command line

```bash
native/build/kor-score models/demo_model.json < features.jsonl > results.jsonl
native/build/kor-score --verify models/demo_model.json
```

Each input line is one JSON object with the eleven model features. Every input line produces exactly one output line, in order:

```bash
printf '%s\n' '{"attempts_2m": 12, "attempts_1h": 40, "distinct_accounts_2m": 9, "failed_ratio_24h": 1, "hour_deviation": 11.5, "typical_weekday": 0, "geo_velocity_kmh": 4800.5, "network_familiarity": "unfamiliar", "asn_category": "vpn", "device_managed": 0, "device_new": 1}' '{"attempts_2m": 1}' '{"attempts_2m": 1,}' | native/build/kor-score models/demo_model.json
```

```text
{"status":"scored","risk_score":54,"probability":0.5388013989946268,"reasons":["Login attempts in 2 minutes: positive model contribution (+6.20)","Distinct accounts in 2 minutes: positive model contribution (+4.62)","Managed device status: positive model contribution (+1.79)"],"model_version":"els-lr-41383a34524c-s42","contributions":{"attempts_2m":6.201108751616336,"attempts_1h":-12.952663878278958,"distinct_accounts_2m":4.6224166255374355,"failed_ratio_24h":0.29992789315442264,"hour_deviation":1.7330233378709883,"typical_weekday":-0.3414678323184123,"geo_velocity_kmh":0.1433890109126643,"network_familiarity":0.5794421550370097,"asn_category":-0.6194762854908704,"device_managed":1.7885616946799527,"device_new":0.42612513669077046}}
{"status":"abstained","risk_score":null}
{"status":"error","error":"input is not strict UTF-8 JSON or repeats an object key"}
```

The probability is the model's uncalibrated synthetic probability, not a proven attack probability. Numbers are written the way Python's `repr()` writes them, and each line is exactly what Python's `json.dumps(..., separators=(",", ":"), ensure_ascii=False)` writes for the same values.

| Exit code | Meaning |
|---|---|
| 0 | Every line was scored or abstained, or `--verify` accepted the model. |
| 1 | The model could not be read or was refused, or reading the input or writing the output failed. |
| 2 | Usage error. |
| 3 | At least one line was not acceptable JSON. Each such line has an `"error"` result. |

Lines may end in `\n` or `\r\n` and may hold up to 64 KiB before that ending. A longer line gets an error result.

## Input contract

A line is scored only when it is an object with exactly these eleven names and every value is in range. Anything else, including a missing name, an extra name, a `null` or a value of the wrong type, abstains, as the Python reference does. Missing context never becomes zero. A line that the JSON reader refuses gets an error result instead, including the few kinds of JSON that Python reads but this library refuses, listed under [limits](#limits-and-behaviour).

| Feature | Accepted values |
|---|---|
| `attempts_2m`, `attempts_1h`, `distinct_accounts_2m` | Whole numbers from 1 to 9007199254740991, with `attempts_2m` at most `attempts_1h` |
| `failed_ratio_24h` | 0 to 1 |
| `hour_deviation` | 0 to 12 |
| `typical_weekday`, `device_managed`, `device_new` | 0 or 1 |
| `geo_velocity_kmh` | 0 to 9007199254740991 |
| `network_familiarity` | `"familiar"` or `"unfamiliar"` |
| `asn_category` | `"residential"`, `"business"`, `"cloud"`, `"vpn"` or `"unknown"` |

## C API

The whole API is in [`include/kor/score.h`](include/kor/score.h).

```c
#include <stdio.h>
#include <string.h>

#include <kor/score.h>

/* model_text holds the bytes of models/demo_model.json. */
int score_one(const char *model_text, size_t model_length, const char *line)
{
    kor_model *model = NULL;
    kor_features features;
    kor_result result;
    kor_status status = kor_model_load(model_text, model_length, &model);
    if (status != KOR_OK) {
        fprintf(stderr, "model refused: %s\n", kor_status_string(status));
        return -1;
    }
    status = kor_features_parse(line, strlen(line), &features);
    if (status == KOR_OK) {
        status = kor_score(model, &features, &result);
    }
    if (status == KOR_OK) {
        printf("risk %d: %s\n", result.risk_score, result.reasons[0]);
    } else {
        printf("no score: %s\n", kor_status_string(status));
    }
    kor_model_free(model);
    return 0;
}
```

| Function | Purpose |
|---|---|
| `kor_model_load()` | Parses and checks a model, verifies its digest and returns a model the caller frees with `kor_model_free()`. The input text is not kept. |
| `kor_model_version()` | The model's `model_version`, owned by the model. |
| `kor_features_parse()` | Reads one JSON feature object. Missing or unusable values are marked missing, which makes `kor_score()` abstain. |
| `kor_features_init()` | Marks every feature missing, for callers that fill `kor_features` themselves. |
| `kor_score()` | Returns `KOR_OK` with the risk score, probability, per-feature contributions and up to three reasons, or `KOR_ABSTAIN`. |
| `kor_feature_name()`, `kor_status_string()` | Names for features and status codes. |

Functions that return a `kor_status` return `KOR_ERR_ARGUMENT` for a NULL pointer argument, and `kor_model_free(NULL)` does nothing. The model is the only allocation that outlives a call.

## How parity with Python is checked

`native/tests/golden_vectors.json` is written by [`tools/make_golden.py`](tools/make_golden.py) from the Python reference: 248 feature cases (parity cases, synthetic CSV rows, boundaries and refusals), 38 edited models with the result Python gives for each, 9 canonical JSON cases, 2,524 `repr()` cases including every power of two, and 19 SHA-256 lengths. `python3 native/tools/make_golden.py --check` fails when the file is out of date.

The stated tolerance is 1e-12 for the probability and, for each contribution, 1e-12 times the larger of 1 and the contribution's size. The risk score, the reasons, abstention and the model version must match exactly. On the tested platform every result was bit-identical, so the largest measured difference is 0. Python's `math.exp()` and the C `exp()` come from the same C library there. Another C library may differ in the last bit, which the tolerance allows for.

[`tools/crosscheck.py`](tools/crosscheck.py) runs all 20,000 rows of both synthetic CSV files through `kor-score` and compares every line with `predict_portable()`. It also checks the exit codes, line handling including the 64 KiB limit, and 199,927 random doubles from a fixed seed against `repr()`.

The model loader applies the checks of `validate_artifact()` and also requires the declared score semantics, score rounding, explanation semantics and integrity purpose that `app/model-adapter.js` requires. It also refuses a `model_version` that contains a NUL character, which a C string cannot return, although Python accepts one. The digest is SHA-256 over Python's canonical JSON of the model without `artifact_integrity`. As the model file itself states, it detects accidental corruption and is not an authenticity signature.

## Limits and behaviour

- Models are at most 512 KiB, as in the Python runtime. JSON must have no comments, trailing commas, `NaN`, `Infinity` or repeated keys, which the Python runtime refuses too. A leading UTF-8 byte order mark is ignored, as Python's `json.loads()` ignores it on bytes.
- The reader is stricter than Python's `json.loads()` in these ways, for models and feature lines alike: the text must be UTF-8, not UTF-16 or UTF-32, it may not contain lone surrogates, escaped or as raw bytes, and it may hold at most 32 levels of nesting, 32,768 values and 128 characters per number. Python reads such input, so a feature line that Python would score or abstain on gets an error result here. The committed model and all synthetic CSV rows are far inside these limits.
- Results do not depend on the C locale. Numbers are read and written without the locale's decimal point, and the tests repeat under a comma decimal point (`de_DE.UTF-8`) and a two-byte one (`ps_AF.UTF-8`) when those locales are installed.
- A loaded model is never modified, and no function keeps state between calls, so several threads may parse and score with one model at once. `tests/test_threads.c` does that with four threads and runs under ThreadSanitizer in CI. As with any C code that reads or formats numbers, do not call `setlocale()` while another thread is inside the library.

## All checks

Besides the GCC and Clang builds above, the `native` CI job runs these checks. Commands run from the repository root.

```bash
python3 native/tools/make_golden.py --check
python3 native/tools/crosscheck.py native/build

cmake -S native -B native/build-asan -DCMAKE_BUILD_TYPE=Debug -DKOR_WERROR=ON -DKOR_SANITIZE=ON
cmake --build native/build-asan
(cd native/build-asan && ctest --output-on-failure)
ASAN_OPTIONS=exitcode=86 UBSAN_OPTIONS=exitcode=86 python3 native/tools/crosscheck.py native/build-asan

CC=clang cmake -S native -B native/build-tsan -DCMAKE_BUILD_TYPE=Debug -DKOR_WERROR=ON -DCMAKE_C_FLAGS=-fsanitize=thread
cmake --build native/build-tsan
(cd native/build-tsan && ctest --output-on-failure --no-tests=error -R threads)

valgrind --error-exitcode=1 --leak-check=full native/build/kor_tests models/demo_model.json native/tests/golden_vectors.json
cppcheck --enable=warning,style,performance,portability --error-exitcode=1 --std=c11 --inline-suppr -q -I native/include -I native/src native/src native/tests native/fuzz
run-clang-tidy -p native/build -quiet
```

The second cross-check runs `kor-score` under AddressSanitizer and UndefinedBehaviorSanitizer, with their exit code moved to 86 so that a report cannot pass for one of the tool's own exit codes. `run-clang-tidy` runs one clang-tidy process per file with the checks in [`.clang-tidy`](.clang-tidy). On Ubuntu, `sudo locale-gen de_DE.UTF-8 ps_AF.UTF-8` installs the locales for the locale test, which otherwise reports that it was skipped.

The fuzz harnesses cover the three parsers of untrusted input: the JSON reader with its canonical writer, the model loader and the feature parser. `fuzz_model` re-signs each mutated model so that mutations reach the contract checks and the scorer instead of stopping at the digest. Each run below lasts 60 seconds:

```bash
CC=clang cmake -S native -B native/build-fuzz -DCMAKE_BUILD_TYPE=RelWithDebInfo -DKOR_FUZZ=ON
cmake --build native/build-fuzz
run-clang-tidy -p native/build-fuzz -quiet native/fuzz/
mkdir -p native/build-fuzz/corpus/json native/build-fuzz/corpus/model native/build-fuzz/corpus/features
cp models/demo_model.json native/build-fuzz/corpus/model/
native/build-fuzz/fuzz_json -max_total_time=60 -artifact_prefix=native/build-fuzz/ native/build-fuzz/corpus/json native/fuzz/corpus/json
native/build-fuzz/fuzz_model -max_total_time=60 -artifact_prefix=native/build-fuzz/ native/build-fuzz/corpus/model
native/build-fuzz/fuzz_features -max_total_time=60 -artifact_prefix=native/build-fuzz/ native/build-fuzz/corpus/features native/fuzz/corpus/features
```

New corpus entries and any crash files stay in the git-ignored `native/build-fuzz/`.

## Files

```text
include/kor/score.h   Public API
src/                  JSON reader and canonical writer, SHA-256, model loading and scoring, kor-score
tests/                Unit and parity tests, thread test, golden vectors
tools/                Golden vector generator and the Python cross-check
fuzz/                 libFuzzer harnesses and their small seed corpora
```
