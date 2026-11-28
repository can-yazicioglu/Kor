# Changelog

## Unreleased

### Added

- A portable C11 scoring library and `kor-score` command line tool in `native/`. They reproduce the default model's scores, reasons and abstentions from `models/demo_model.json`, apply the model checks of `validate_artifact()` and verify the model digest. Golden vectors from the Python reference fix a tolerance of 1e-12. On x86-64 Linux with GCC 13 and Clang 18 every result matched Python bit for bit, including all 20,000 synthetic CSV rows. The library has not been built or run on IBM Z, s390x or in production. See the [C library guide](native/README.md).
- A `native` CI job that builds the library with GCC and Clang with warnings as errors and runs its tests, also under AddressSanitizer and UndefinedBehaviorSanitizer. It runs the unit tests under valgrind, the thread test under ThreadSanitizer and the Python cross-check against the release and sanitizer builds, then cppcheck, clang-tidy and 60-second fuzz runs.
