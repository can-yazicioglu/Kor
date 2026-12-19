# Kor C scoring library

A portable C11 library and command line tool that reproduce the scores of the default Kor model from its existing model file, `models/demo_model.json` (`els-logistic-v1`), and the calibrated scores of its reliability policy, `models/reliability_policy.json` (`els-reliability-policy-v1`). It reimplements `predict_portable()` from `src/models/core.py` with the model checks of `validate_artifact()`, and `apply_calibration()` and `policy_action()` from `src/models/calibrate_reliability.py` with the policy checks of `validate_policy()`. It is tested against golden vectors written by the Python reference. It never trains, fits or changes the model or the policy.

**Tested boundary:** x86-64 Linux (Ubuntu 24.04) with GCC 13 and Clang 18. The shared library build is tested there with its ctest tests and the install check. 64-bit ARM Linux (AArch64) is tested with GCC 13 and Clang 18 on the ARM64 processors of GitHub's Ubuntu 24.04 runners, as described under [64-bit ARM check](#64-bit-arm-check). The big-endian s390x Linux target is checked by building with the Ubuntu 24.04 GCC 13 cross compiler and running the programs under QEMU user-mode emulation on x86-64. It has not been built or run on Windows, macOS or IBM Z hardware, and it has no production or real-world validation. Its scores carry the same synthetic-data limits as the rest of the project, described in [what is actually validated](../README.md#what-is-actually-validated).

## Build and test

You need CMake 3.16 or newer and a C11 compiler. Run from the repository root:

```bash
cmake -S native -B native/build -DCMAKE_BUILD_TYPE=Release -DKOR_WERROR=ON
cmake --build native/build
(cd native/build && ctest --output-on-failure)
cmake --install native/build --prefix /tmp/kor-install
```

The install step copies the library, `include/kor/score.h`, `kor-score`, a pkg-config file and a CMake package under the prefix, as described under [use from another project](#use-from-another-project). Build options:

| Option | Default | Effect |
|---|---|---|
| `BUILD_SHARED_LIBS` | `OFF` | Build `libkor_score` as a shared library instead of a static one. Not supported on Windows yet. |
| `KOR_WERROR` | `OFF` | Treat compiler warnings as errors. |
| `KOR_HARDEN` | `ON` | Build with the stack protection, fortified libc calls, full RELRO and other flags under [hardening](#hardening). |
| `KOR_SANITIZE` | `OFF` | Build with AddressSanitizer and UndefinedBehaviorSanitizer. |
| `KOR_FUZZ` | `OFF` | Build the libFuzzer harnesses. Needs Clang. |
| `KOR_BUILD_TESTS` | `ON`, or `OFF` under `add_subdirectory()` | Build the unit, command line, example and thread tests. |
| `KOR_INSTALL` | `ON`, or `OFF` under `add_subdirectory()` | Add the install rules for the library, the header, `kor-score` and the package files. |

GCC and Clang builds use `-Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wformat=2` and `-ffp-contract=off`, which keeps every multiply and add separately rounded as in Python. The thread test needs POSIX threads and is skipped where they are missing.

### Hardening

With `KOR_HARDEN`, which is on by default, GCC and Clang builds for targets other than Windows add these flags from the [OpenSSF compiler options hardening guide](https://best.openssf.org/Compiler-Hardening-Guides/Compiler-Options-Hardening-Guide-for-C-and-C++). Each is added only where the compiler or linker accepts it, and only to kor's own targets, so a project that adds `native/` with `add_subdirectory()` keeps its own flags.

| Flags | Effect |
|---|---|
| `-fstack-protector-strong` | A canary in each function that has a local array or takes the address of a local variable, checked before the function returns. |
| `-fstack-clash-protection` | Large stack allocations are probed page by page, so that they cannot jump over the guard page below the stack. |
| `-U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3` | glibc checks calls such as `memcpy()` and `snprintf()` against the size of their destination. Level 3 needs GCC 12 or Clang 9, so with an older compiler the build uses level 2, the highest level that compiles without a warning. Only in `Release`, `RelWithDebInfo` and `MinSizeRel` builds, because it needs optimization. |
| `-fstrict-flex-arrays=3` | Only an array declared as `[]` counts as a flexible array member, so the fortified calls also use the declared size of any other array at the end of a structure. |
| `-fcf-protection=full` | On x86, marks the code for the indirect branch tracking and shadow stacks of Intel CET. |
| `-mbranch-protection=standard` | On AArch64, a landing pad for branch target identification (BTI) at the start of each function that can be called indirectly, and return address signing with pointer authentication (PAC). |
| `-fPIE -pie` and `-fPIC` | Position-independent programs and library code, which address space layout randomization can move. |
| `-Wl,-z,relro -Wl,-z,now` | Full RELRO: every function is bound at startup, and the global offset table is then read-only. |
| `-Wl,-z,noexecstack` | A non-executable stack. |

The sanitizers do not support fortified libc calls, so builds with `KOR_SANITIZE`, `KOR_FUZZ` or `-fsanitize=` in `CMAKE_C_FLAGS` undefine `_FORTIFY_SOURCE` instead, which some compilers define by default.

Ubuntu's GCC already enables most of these protections by default, but Clang and many other compilers do not. Without `KOR_HARDEN`, a Clang 18 build of `kor-score` on Ubuntu 24.04 has no stack protector, no fortified libc calls, partial RELRO and no CET marking. The flags change no result: the exact checks under [all checks](#all-checks) pass with them for the GCC, Clang and s390x builds. In a local run on 11 December 2026, scoring 100,000 feature lines with `--policy` took about 11.7 seconds of processor time before and after, with GCC 13 and with Clang 18, and wrote the same bytes. The medians of 9 runs differed by 0.5 percent or less. Packagers who apply their own flags, as Linux distributions do, can turn `KOR_HARDEN` off. MSVC builds get none of these flags, and MSVC enables its stack checks (`/GS`), ASLR and DEP by default.

On AArch64 the processor enforces the BTI landing pads only in a program or shared library marked for BTI, and the linker marks a file only when every object linked into it is marked, the C library's start files included. Those of Ubuntu 24.04 are not marked, so there `kor-score` and the shared library carry the landing pads without the marking, and only the return address signing takes effect, on processors with pointer authentication. The start files of Ubuntu 25.04 and later are marked. In a local cross build on 16 December 2026 against the C library of Ubuntu 26.04 (glibc 2.43), `kor-score`, the shared library and the test programs carried the marking. Under QEMU, which enforces the landing pads of a marked program, all their ctest tests passed, and so did `kor_tests --exact` and every row of the exact cross-check. A marked test program whose indirectly called function had no landing pad stopped there with an illegal instruction.

The guide lists more options. Two are left out on purpose: `-Wl,-z,nodlopen` would stop programs from loading the shared library with `dlopen()`, as Python's `ctypes` does, and `-ftrivial-auto-var-init=zero` would hide reads of uninitialized variables from valgrind, which CI runs on the release build. Others, such as `-fzero-call-used-regs=used-gpr`, `-fno-strict-overflow`, `-fno-strict-aliasing`, `-fno-delete-null-pointer-checks` and the linker's `--as-needed`, are not used.

[`tools/check_hardening.py`](tools/check_hardening.py) reads a program or shared library with `readelf`, without running it, and checks for a position-independent executable, no text relocations, full RELRO, a non-executable stack, the stack protector, fortified libc calls where the file uses glibc, the CET marking on x86, and the AArch64 branch protection described above. It reads the stack protector and the fortified calls from the file's imports, so it reports them as not checked for a statically linked file. A file whose every fortifiable call the compiler proved safe imports no `__*_chk` function either, while `kor-score` and the shared library import several. `--no-fortify` leaves out the fortified calls, for Debug builds, which are not fortified. On AArch64 it reads the first instruction of each global function of default or protected visibility, which another file can call and which therefore needs a BTI landing pad, and requires at least one of them to sign its return address. The C library's start code and functions of hidden visibility are left out. A statically linked program holds the C library's own functions, and a stripped program has no symbols for its functions, so for them these two checks report that they were not checked. It then checks the BTI marking, and reports it as not checked where the C library's start code has no landing pads, as on Ubuntu 24.04, because the linker then leaves the marking out whatever kor's own code carries. It does not check stack clash protection or strict flexible arrays, which leave no mark in the file.

```bash
python3 native/tools/check_hardening.py native/build/kor-score
```

### Use from another project

A static build installs `libkor_score.a`. A shared build installs `libkor_score.so.0.1.0` with the links `libkor_score.so.0.1` and `libkor_score.so`. Both install these files too:

```text
include/kor/score.h                          The public API
bin/kor-score                                The command line tool, with the library code built in
lib/pkgconfig/kor_score.pc                   For pkg-config
lib/cmake/kor_score/kor_scoreConfig.cmake    For find_package(kor_score), with a version file and the targets
```

`lib` stands for the platform's library folder, such as `lib/x86_64-linux-gnu` for the `/usr` prefix on Debian and Ubuntu. The CMake package finds the library relative to its own location. The pkg-config file is written when it is installed, with the prefix of that install, so both still work after `cmake --install --prefix` puts the files somewhere else. With `DESTDIR`, as when building a distribution package, the pkg-config file keeps the configured prefix, and for `/usr` pkg-config then leaves the system folders out of the flags. With CMake:

```cmake
find_package(kor_score 0.1 CONFIG REQUIRED)
target_link_libraries(app PRIVATE kor::kor_score)
```

A project that adds `native/` with `add_subdirectory()` links the same `kor::kor_score` target. There `KOR_BUILD_TESTS` and `KOR_INSTALL` default to `OFF`, so kor's tests and install rules stay out of that project unless it turns them on. With pkg-config, a static library also needs `--static`, which adds the math library:

```bash
cc -std=c11 app.c $(pkg-config --cflags kor_score) -o app $(pkg-config --libs kor_score)
cc -std=c11 app.c $(pkg-config --cflags kor_score) -o app $(pkg-config --static --libs kor_score)
```

The library is compiled with hidden symbol visibility, and only the 16 functions that `include/kor/score.h` marks with `KOR_API` are visible. A shared library exports nothing else, and a shared library that another project builds from the static one does not export the internal helpers, such as the JSON reader and SHA-256, either. The header also builds as C++17. The version is `KOR_VERSION_MAJOR`, `KOR_VERSION_MINOR` and `KOR_VERSION_PATCH` in that header, now 0.1.0, and the build reads it from there. While the major version is 0, a new minor version may change the binary interface, for example with a new member of `kor_result`. So the shared library's name carries the minor version too, and the CMake package satisfies a request only for the same major and minor version. `kor-score` and the unit tests always have the library code built in, because they also use internal functions such as the JSON writer. In a shared build they use the same compiled objects as the shared library, and the example and thread tests link the shared library itself.

The library also reports its version at run time. `kor_version()` gives it as text, such as `0.1.0`, and `kor_version_number()` as the number that `KOR_VERSION_NUMBER` gives for the header, `KOR_VERSION_MAJOR * 10000 + KOR_VERSION_MINOR * 100 + KOR_VERSION_PATCH`, which is 100 for 0.1.0. A program linked against the shared library gets the major and minor version it was built for, because the dynamic linker loads the library by its SONAME, `libkor_score.so.0.1`. A program that loads the library by another name at run time, such as `libkor_score.so` with `dlopen()` or Python's `ctypes`, gets whichever version that name leads to. Another minor version may lay out a structure such as `kor_result` differently, so such a program should check the version before it uses the API. With `ctypes`:

```python
import ctypes

kor = ctypes.CDLL("libkor_score.so")
kor.kor_version.argtypes = []
kor.kor_version.restype = ctypes.c_char_p
kor.kor_version_number.argtypes = []
kor.kor_version_number.restype = ctypes.c_int
if kor.kor_version_number() // 100 != 1:  # major version 0, minor version 1
    raise RuntimeError(f"kor_score 0.1 is needed, but {kor.kor_version().decode()} was loaded")
```

A C program that loads the library with `dlopen()` makes the same check: it gets `kor_version_number()` with `dlsym()` and compares its result divided by 100 with `KOR_VERSION_NUMBER / 100`.

## Command line

```bash
native/build/kor-score models/demo_model.json < features.jsonl > results.jsonl
native/build/kor-score --policy models/reliability_policy.json models/demo_model.json < features.jsonl > results.jsonl
native/build/kor-score --verify models/demo_model.json
native/build/kor-score --verify --policy models/reliability_policy.json models/demo_model.json
native/build/kor-score --version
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

With `--policy`, the tool also loads the reliability policy made for the model and adds four members to the end of every scored or abstained line. The same three lines give:

```text
{"status":"scored","risk_score":54,"probability":0.5388013989946268,"reasons":["Login attempts in 2 minutes: positive model contribution (+6.20)","Distinct accounts in 2 minutes: positive model contribution (+4.62)","Managed device status: positive model contribution (+1.79)"],"model_version":"els-lr-41383a34524c-s42","contributions":{"attempts_2m":6.201108751616336,"attempts_1h":-12.952663878278958,"distinct_accounts_2m":4.6224166255374355,"failed_ratio_24h":0.29992789315442264,"hour_deviation":1.7330233378709883,"typical_weekday":-0.3414678323184123,"geo_velocity_kmh":0.1433890109126643,"network_familiarity":0.5794421550370097,"asn_category":-0.6194762854908704,"device_managed":1.7885616946799527,"device_new":0.42612513669077046},"calibrated_score":13,"calibrated_probability":0.12594405639617204,"policy_action":"review","policy_version":"els-reliability-v1-validation-only"}
{"status":"abstained","risk_score":null,"calibrated_score":null,"calibrated_probability":null,"policy_action":"review_unscored","policy_version":"els-reliability-v1-validation-only"}
{"status":"error","error":"input is not strict UTF-8 JSON or repeats an object key"}
```

`calibrated_score` and `calibrated_probability` are what `apply_calibration()` gives for the model probability, and the calibrated score is the score that the Kor app and runtime show. `policy_action` is what `policy_action()` gives for that score: `monitor`, `mfa` or `review`, or `review_unscored` when there is no calibrated score. The committed policy has no MFA or review threshold, because its predeclared false positive and recall constraints could not be met, so every scored line gets `review`. The calibration was fitted on synthetic validation data only, so the calibrated score is not a validated attack probability either. The runtime's sequence rules can raise the action further, and this library does not implement them. Error lines are unchanged, and `--verify --policy` adds the `policy_version` to its output.

The tool refuses a policy that the Python runtime would refuse: one that breaks the policy contract, one whose digest does not match its content, and one made for another model file. As in `RuntimeService`, the policy must name the model's `model_version` and `training_data_sha256`, and its `base_model_sha256` must be the SHA-256 of the exact bytes of the model file, byte order mark included.

| Exit code | Meaning |
|---|---|
| 0 | Every line was scored or abstained, `--verify` accepted the model and the policy, or `--help` or `--version` printed its text. |
| 1 | The model or the policy could not be read or was refused, or reading the input or writing the output failed. |
| 2 | Usage error. |
| 3 | At least one line was not acceptable JSON. Each such line has an `"error"` result. |

Lines may end in `\n` or `\r\n` and may hold up to 64 KiB before that ending. A longer line gets an error result.

`--version` prints the version of `kor-score` and of the library built into it, such as `kor-score 0.1.0`, and `--help` or `-h` prints how to use the tool. Each must be the only argument. With other arguments it is a usage error, and it is never read as a file name.

### Speed

Most of the tool's work is writing numbers the way `repr()` does: with the fewest digits that read back as the same double, and the nearest such digits when there is a choice. A decimal of 15 digits or fewer reads back as a normal double only if it is that double's 15-digit rounding, perhaps with zeros at its end. So the tool checks the 15-digit rounding first, which settles every length up to 15 at once, and tries 16 and 17 digits only when that rounding does not read back. Subnormal doubles, below about 2.2e-308, have fewer significant bits, so their search starts at 1 digit. Until 13 December 2026 the tool tried every length from 1 digit up. In a local run on that day on x86-64 Linux, scoring 100,000 feature lines with `--policy` took 1.55 seconds of processor time with GCC 13 and 1.57 with Clang 18, against 8.57 and 8.63 seconds with the full search (medians of 9 alternating runs), and wrote the same bytes. The old and the new search also gave the same text for each of about 81 million doubles, among them every power of two and of ten with 8 neighbours on each side, and the 4 million doubles closest to the smallest normal double.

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

The whole API is in [`include/kor/score.h`](include/kor/score.h). This function scores one feature line and calibrates its score:

```c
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
```

Load the policy against the loaded model, before the model is freed. Calibrate only the probability of a result that `kor_score()` returned with `KOR_OK`, because an abstained result holds a zero probability, which would calibrate like a real one. An abstained line, and a scored line without a finite calibration, get the action `review_unscored`, as in the results of `kor-score`. A line that `kor_features_parse()` refuses gets no action, like an error result of `kor-score`. [`tests/example.c`](tests/example.c) is this function with a `main()` that reads the two files and exits with 1 when something is refused. For the first line of the [command line](#command-line) example it prints `risk 54` with the first reason and then `calibrated 13: review`, for the second it prints `no score: review_unscored`, and it refuses the third. ctest builds it from the public header and `kor_score` alone, and `tools/check_install.py` builds it against installed copies and checks that the code above is the code in that file.

| Function | Purpose |
|---|---|
| `kor_model_load()` | Parses and checks a model, verifies its digest and returns a model the caller frees with `kor_model_free()`. The input text is not kept. |
| `kor_model_version()` | The model's `model_version`, owned by the model. |
| `kor_features_parse()` | Reads one JSON feature object. Missing or unusable values are marked missing, which makes `kor_score()` abstain. |
| `kor_features_init()` | Marks every feature missing, for callers that fill `kor_features` themselves. |
| `kor_score()` | Returns `KOR_OK` with the risk score, probability, per-feature contributions and up to three reasons, or `KOR_ABSTAIN`. |
| `kor_policy_load()` | Parses and checks a reliability policy, verifies its digest and its binding to a loaded model, and returns a policy the caller frees with `kor_policy_free()`. The input text is not kept, and the policy does not refer to the model afterwards. |
| `kor_policy_version()` | The policy's `policy_version`, owned by the policy. |
| `kor_calibrate()` | Returns `KOR_OK` with the calibrated score and probability and the policy's action for a model probability, or `KOR_ABSTAIN` when the probability is outside 0 to 1 or the calibration has no finite result. |
| `kor_policy_action()` | The policy's action for a calibrated score from 0 to 100, and `KOR_ACTION_REVIEW_UNSCORED` for any other score. |
| `kor_feature_name()`, `kor_action_name()`, `kor_status_string()` | Names for features, actions and status codes. |
| `kor_version()`, `kor_version_number()` | The version of the library that runs, as text such as `0.1.0` and as the number that `KOR_VERSION_NUMBER` gives for the header, as described under [use from another project](#use-from-another-project). |

Functions that return a `kor_status` return `KOR_ERR_ARGUMENT` for a NULL pointer argument, and `kor_model_free(NULL)` and `kor_policy_free(NULL)` do nothing. The model and the policy are the only allocations that outlive a call. The zero value of `kor_action` is `KOR_ACTION_REVIEW_UNSCORED`, so a zeroed result never reads as `monitor`.

## How parity with Python is checked

`native/tests/golden_vectors.json` is written by [`tools/make_golden.py`](tools/make_golden.py) from the Python reference: 248 feature cases (parity cases, synthetic CSV rows, boundaries and refusals), 38 edited models with the result Python gives for each, 591 calibration cases (edge values, the middle of every calibrated score, the neighbouring probabilities on both sides of every step of the calibrated score, the probability of every scored feature case and random values), 82 edited policies with the result the Python runtime gives for each, 7 binding cases (the unchanged model and 6 edited models that load but that the policy must refuse), 9 canonical JSON cases, 2,586 `repr()` cases including every power of two and both neighbours of each power of ten from 1e-7 to 1e22 and of the smallest normal double, and 19 SHA-256 lengths. For each accepted policy edit the file also holds the action for every score from 0 to 100 and five calibrations. `python3 native/tools/make_golden.py --check` fails when the file is out of date.

The stated tolerance is 1e-12 for the probability and the calibrated probability and, for each contribution, 1e-12 times the larger of 1 and the contribution's size. The risk score, the reasons, abstention, the model version, the calibrated score, the action and every accept or refuse decision must match exactly, with one allowance for the calibration cases that sit right at a step of the calibrated score: where the calibrated probability is not bit-identical to Python's, the unit tests accept a score one step away if it is the score that this probability rounds to. On x86-64 and under s390x emulation every result was bit-identical, so the largest measured difference is 0. On x86-64, Python's `math.exp()` and `math.log()` and the C `exp()` and `log()` come from the same C library. The emulated s390x programs use the s390x build of the same upstream glibc version, 2.39. Another C library may differ in the last bit, which the tolerance allows for, so the ctest tests apply the tolerance. CI holds its own builds to the measured result instead: `kor_tests --exact` and `crosscheck.py --exact` also require every probability, contribution and calibrated probability to be bit-identical to Python's, and the `native` and `native-s390x` jobs run both for the GCC, Clang and s390x builds.

[`tools/crosscheck.py`](tools/crosscheck.py) runs all 20,000 rows of both synthetic CSV files through `kor-score` and compares every line with `predict_portable()`. It runs them again with `--policy`, once with the committed policy and once with a re-signed copy that has example thresholds (MFA from 5 and review from 20, chosen only so that every action occurs), and checks that each line is the line written without `--policy` plus the calibration and action that Python gives. It also checks 30 exit code cases, the output of `--version`, that every kind of output exits with code 1 when it cannot be written, line handling including the 64 KiB limit, and 299,915 doubles from a fixed seed against `repr()`: random bit patterns, random values of many sizes, short decimals, small odd multiples of powers of two, values near the middle between two 15-digit decimals, and neighbours of powers of ten and of the smallest normal double.

The model loader applies the checks of `validate_artifact()` and also requires the declared score semantics, score rounding, explanation semantics and integrity purpose that `app/model-adapter.js` requires. It also refuses a `model_version` that contains a NUL character, which a C string cannot return, although Python accepts one. The digest is SHA-256 over Python's canonical JSON of the model without `artifact_integrity`. As the model file itself states, it detects accidental corruption and is not an authenticity signature.

The policy loader applies every check of `validate_policy()` with Python's own comparisons. A threshold must be null or an integer from 0 to 100, as `type(threshold) is int` requires, so `20.0` and `true` are refused. The `score_threshold` of the matching selection entry is compared with `==`, so `20.0` matches 20 and `true` matches 1, as in Python. The loader then binds the policy to the model file as described under [command line](#command-line). Like the model loader, it refuses a `policy_version` that contains a NUL character, which Python accepts. The policy digest has the same canonical form and the same purpose as the model digest.

## Limits and behaviour

- Models and policies are each at most 512 KiB, as in the Python runtime. JSON must have no comments, trailing commas, `NaN`, `Infinity` or repeated keys, which the Python runtime refuses too. A leading UTF-8 byte order mark is ignored, as Python's `json.loads()` ignores it on bytes.
- The reader is stricter than Python's `json.loads()` in these ways, for models, policies and feature lines alike: the text must be UTF-8, not UTF-16 or UTF-32, it may not contain lone surrogates, escaped or as raw bytes, and it may hold at most 32,768 values and 128 characters per number. Python reads such input, so a feature line that Python would score or abstain on gets an error result here. The reader also allows at most 32 levels of nesting, the same limit as the runtime's `strict_json()`, which reads models, policies and API requests. The committed model and policy and all synthetic CSV rows are far inside these limits.
- Results do not depend on the C locale. Numbers are read and written without the locale's decimal point, and the tests repeat under a comma decimal point (`de_DE.UTF-8`) and a two-byte one (`ps_AF.UTF-8`) when those locales are installed.
- Results match Python only in the default floating-point rounding mode, round to nearest, which Python always uses. If the calling program switches the mode with `fesetround()`, probabilities can differ in their last bits and written numbers can have other digits.
- A loaded model or policy is never modified, and no function keeps state between calls, so several threads may parse, score and calibrate with one model and one policy at once. `tests/test_threads.c` does that with four threads and runs under ThreadSanitizer in CI. As with any C code that reads or formats numbers, do not call `setlocale()` while another thread is inside the library.

## All checks

Besides the GCC and Clang builds above, the `native` CI job runs these checks. Commands run from the repository root.

```bash
python3 native/tools/make_golden.py --check
native/build/kor_tests --exact models/demo_model.json native/tests/golden_vectors.json models/reliability_policy.json
python3 native/tools/crosscheck.py native/build --exact
python3 native/tools/check_hardening.py native/build/kor-score
python3 native/tools/check_install.py
CC=clang CXX=clang++ python3 native/tools/check_install.py

cmake -S native -B native/build-asan -DCMAKE_BUILD_TYPE=Debug -DKOR_WERROR=ON -DKOR_SANITIZE=ON
cmake --build native/build-asan
(cd native/build-asan && ctest --output-on-failure)
ASAN_OPTIONS=exitcode=86 UBSAN_OPTIONS=exitcode=86 python3 native/tools/crosscheck.py native/build-asan

CC=clang cmake -S native -B native/build-tsan -DCMAKE_BUILD_TYPE=Debug -DKOR_WERROR=ON -DCMAKE_C_FLAGS=-fsanitize=thread
cmake --build native/build-tsan
(cd native/build-tsan && ctest --output-on-failure --no-tests=error -R threads)

valgrind --error-exitcode=1 --leak-check=full native/build/kor_tests models/demo_model.json native/tests/golden_vectors.json models/reliability_policy.json
cppcheck --enable=warning,style,performance,portability --error-exitcode=1 --std=c11 --inline-suppr -q -I native/include -I native/src native/src native/tests native/fuzz
run-clang-tidy -p native/build -quiet
```

The job runs the same two `--exact` commands and the hardening check for its Clang build. The `native-arm64` job runs the checks under [64-bit ARM check](#64-bit-arm-check) on an ARM64 processor. `tools/check_install.py` makes a static and a shared build, runs their ctest tests and installs each under a temporary prefix, away from the prefix it was configured with. It then builds `tests/example.c` against each installed copy with `find_package(kor_score)` and with pkg-config, and runs it. It also checks that the header marks every function it declares with `KOR_API`, the installed files, the shared library's name and exported functions, the hidden visibility of everything else in the static library, the prefix and flags of the pkg-config file, also under `DESTDIR`, the package versions, that the CMake package accepts a request only for its own major and minor version, the header as C++17 in a program that checks the version the installed library reports, the `ctypes` version check under [use from another project](#use-from-another-project), which must accept the installed shared library and a stub library of another patch version and refuse stub libraries of other major and minor versions, and the installed `kor-score` and its `--version`. The installed `kor-score` and shared library must also pass `tools/check_hardening.py`. Last, it builds `tests/example.c` in a project that adds `native/` with `add_subdirectory()`, checks that this adds none of kor's tests or install rules, and runs it on the three lines of the command line example. It needs `pkg-config`, and `readelf` and `nm` from GNU binutils. The second cross-check runs `kor-score` under AddressSanitizer and UndefinedBehaviorSanitizer, with their exit code moved to 86 so that a report cannot pass for one of the tool's own exit codes. `run-clang-tidy` runs one clang-tidy process per file with the checks in [`.clang-tidy`](.clang-tidy). On Ubuntu, `sudo locale-gen de_DE.UTF-8 ps_AF.UTF-8` installs the locales for the locale test, which otherwise reports that it was skipped.

The fuzz harnesses cover the four parsers of untrusted input: the JSON reader with its canonical writer, the model loader, the policy loader and the feature parser. `fuzz_model` and `fuzz_policy` re-sign each mutated file so that mutations reach the contract checks instead of stopping at the digest. `fuzz_policy` loads each policy against the committed model, so a mutated policy that keeps its binding is calibrated too. Each run below lasts 60 seconds:

```bash
CC=clang cmake -S native -B native/build-fuzz -DCMAKE_BUILD_TYPE=RelWithDebInfo -DKOR_FUZZ=ON
cmake --build native/build-fuzz
run-clang-tidy -p native/build-fuzz -quiet native/fuzz/
mkdir -p native/build-fuzz/corpus/json native/build-fuzz/corpus/model native/build-fuzz/corpus/features native/build-fuzz/corpus/policy
cp models/demo_model.json native/build-fuzz/corpus/model/
cp models/reliability_policy.json native/build-fuzz/corpus/policy/
native/build-fuzz/fuzz_json -max_total_time=60 -artifact_prefix=native/build-fuzz/ native/build-fuzz/corpus/json native/fuzz/corpus/json
native/build-fuzz/fuzz_model -max_total_time=60 -artifact_prefix=native/build-fuzz/ native/build-fuzz/corpus/model
native/build-fuzz/fuzz_features -max_total_time=60 -artifact_prefix=native/build-fuzz/ native/build-fuzz/corpus/features native/fuzz/corpus/features
native/build-fuzz/fuzz_policy -max_total_time=60 -artifact_prefix=native/build-fuzz/ native/build-fuzz/corpus/policy
```

New corpus entries and any crash files stay in the git-ignored `native/build-fuzz/`.

## Big-endian s390x check

The `native-s390x` CI job builds the library for the s390x Linux target, the big-endian 64-bit architecture of IBM Z, with the Ubuntu GCC cross compiler. It then runs the ctest tests and the Python cross-check on an x86-64 host, with each s390x program started under QEMU user-mode emulation. The s390x target is big-endian and its plain `char` is unsigned, while x86-64 is little-endian with a signed `char`, so code that assumes a byte order or a signed `char` can pass every x86-64 check and still fail here. On Ubuntu 24.04, from the repository root:

```bash
sudo apt-get install --yes --no-install-recommends gcc-s390x-linux-gnu libc6-dev-s390x-cross qemu-user locales
cmake -S native -B native/build-s390x -DCMAKE_TOOLCHAIN_FILE=cmake/s390x-linux-gnu.cmake -DCMAKE_BUILD_TYPE=Release -DKOR_WERROR=ON
cmake --build native/build-s390x
python3 native/tools/check_hardening.py native/build-s390x/kor-score
mkdir -p native/build-s390x/locales
localedef --big-endian -i de_DE -f UTF-8 native/build-s390x/locales/de_DE.UTF-8
localedef --big-endian -i ps_AF -f UTF-8 native/build-s390x/locales/ps_AF.UTF-8
(cd native/build-s390x && LOCPATH="$PWD/locales" ctest --output-on-failure)
LOCPATH="$PWD/native/build-s390x/locales" qemu-s390x -L /usr/s390x-linux-gnu native/build-s390x/kor_tests --exact models/demo_model.json native/tests/golden_vectors.json models/reliability_policy.json
python3 native/tools/crosscheck.py native/build-s390x --exact --emulator "qemu-s390x -L /usr/s390x-linux-gnu"
```

CMake finds the relative toolchain path in `native/`. The [toolchain file](cmake/s390x-linux-gnu.cmake) makes ctest start each test program through `qemu-s390x`, and `--emulator` does the same for the cross-check. The hardening check reads the s390x `kor-score` with the host's `readelf` and does not run it. The s390x C library cannot use the host's little-endian locale files, so the commands build big-endian copies of the two test locales and set `LOCPATH` only for the ctest run and the direct `kor_tests` run, since the host's own programs cannot read those copies. Without them the locale test reports that it was skipped.

In a local run on Ubuntu 24.04 on 3 December 2026, with GCC 13.3 and QEMU 8.2, the build had no warnings, all 4 ctest tests passed, the unit tests ran 26,448 checks including both locales, and all 16,310 scored rows of the cross-check were bit-identical to Python. The 9 exit code cases and the 199,927 `repr()` comparisons matched too. To confirm that the job catches bugs the x86-64 checks miss, the SHA-256 code was changed to read each message word with `memcpy` and a byte swap, which is correct only on a little-endian machine. That change still passed the x86-64 GCC and Clang tests and the x86-64 cross-check, and it failed all 4 s390x tests and the s390x cross-check.

A second local run on 6 December 2026, with the same versions and the reliability policy added, passed all 6 ctest tests, and `kor_tests --exact` passed all 57,096 of its checks including both locales. All 16,310 scored rows were bit-identical to Python again, for the model score and for the calibrated score under both the committed policy and the cross-check's example policy, and the 22 exit code cases matched. The exact check also guards `-ffp-contract=off`: built with `-ffp-contract=fast` instead, GCC fuses the calibration's multiply and add into one s390x instruction, and `kor_tests --exact` then fails 265 of its 57,096 checks while the tolerant run still passes all 48,740.

The emulated run covers the byte order, the `char` sign, the s390x C library and the compiler's s390x code. It runs on the host's x86-64 Linux kernel, not on IBM Z hardware, and says nothing about speed, Secure Execution or production use on IBM Z.

## 64-bit ARM check

The `native-arm64` CI job runs on a GitHub-hosted Ubuntu 24.04 runner with a 64-bit ARM processor, with the Ubuntu GCC 13 and Clang 18 compilers. It prints the processor's features, then builds the library and `kor-score` with GCC, as a static and as a shared library, and with Clang. It runs the ctest tests of all three builds, `kor_tests --exact` and `crosscheck.py --exact` for the GCC and Clang builds, and the hardening check on the `kor-score` of the GCC and Clang builds and on the shared library. Last, it builds `kor-score` with `KOR_HARDEN` off and `-mbranch-protection=none` and requires the hardening check to fail it for its missing landing pads and return address signing, so that the AArch64 checks cannot pass by finding nothing to check. AArch64 Linux has an unsigned plain `char` like s390x, and is little-endian like x86-64.

On an x86-64 machine with Ubuntu 24.04, the checks of the GCC build run in a cross build under QEMU user-mode emulation. From the repository root:

```bash
sudo apt-get install --yes --no-install-recommends gcc-aarch64-linux-gnu libc6-dev-arm64-cross qemu-user
cmake -S native -B native/build-aarch64 -DCMAKE_TOOLCHAIN_FILE=cmake/aarch64-linux-gnu.cmake -DCMAKE_BUILD_TYPE=Release -DKOR_WERROR=ON
cmake --build native/build-aarch64
(cd native/build-aarch64 && ctest --output-on-failure)
qemu-aarch64 -L /usr/aarch64-linux-gnu native/build-aarch64/kor_tests --exact models/demo_model.json native/tests/golden_vectors.json models/reliability_policy.json
python3 native/tools/crosscheck.py native/build-aarch64 --exact --emulator "qemu-aarch64 -L /usr/aarch64-linux-gnu"
python3 native/tools/check_hardening.py native/build-aarch64/kor-score
```

For the Clang build, add `-DCMAKE_C_COMPILER=clang` to the first `cmake` command, and the [toolchain file](cmake/aarch64-linux-gnu.cmake) points Clang at the AArch64 target. For the shared library, add `-DBUILD_SHARED_LIBS=ON`. The toolchain file makes ctest start each test program through `qemu-aarch64`. The emulated C library reads the host's locale files, which have the same byte order, so the locale test needs no extra copies. QEMU's default processor model has pointer authentication and BTI, so the emulated programs run with signed return addresses.

In a local run on 16 December 2026 with GCC 13.3, Clang 18.1 and QEMU 8.2, the GCC, shared and Clang builds had no warnings and passed all 8 ctest tests each. `kor_tests --exact` passed all 57,303 checks for the GCC and Clang builds, including both locales. In both cross-checks all 16,310 scored rows were bit-identical to Python, for the model score and for the calibrated score under both policies, and the 22 exit code cases and the 299,915 `repr()` comparisons matched. The hardening check passed 8 checks for each `kor-score` and 7 for the shared library, and reported the BTI marking as not checked, as explained under [hardening](#hardening). It failed builds with `KOR_HARDEN` off for their missing landing pads and return address signing, with GCC and with Clang, and GCC builds with only `-mbranch-protection=bti` or only `pac-ret` in place of `standard` for the one they lacked. Linked against the C library of Ubuntu 26.04, a build passed all 9 checks, and the same build without branch protection also failed the BTI marking check.

Emulation covers the compiler's AArch64 code, the AArch64 C library and the processor features that QEMU models, on the host's x86-64 Linux kernel. The CI job adds ARM64 hardware. Neither says anything about speed or production use on ARM64.

## Files

```text
include/kor/score.h   Public API
cmake/                Toolchain files for the s390x and AArch64 cross builds, pkg-config and CMake package templates
src/                  JSON reader and canonical writer, SHA-256, model loading and scoring, policy loading and calibration, kor-score
tests/                Unit and parity tests, thread test, API example and its consumer project, golden vectors
tools/                Golden vector generator, the Python cross-check, the install check and the hardening check
fuzz/                 libFuzzer harnesses and their small seed corpora
```
