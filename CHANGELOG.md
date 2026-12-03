# Changelog

## Unreleased

### Added

- A portable C11 scoring library and `kor-score` command line tool in `native/`. They reproduce the default model's scores, reasons and abstentions from `models/demo_model.json`, apply the model checks of `validate_artifact()` and verify the model digest. Golden vectors from the Python reference fix a tolerance of 1e-12. On x86-64 Linux with GCC 13 and Clang 18 every result matched Python bit for bit, including all 20,000 synthetic CSV rows. The library has not been run on IBM Z hardware or in production. See the [C library guide](native/README.md).
- A `native` CI job that builds the library with GCC and Clang with warnings as errors and runs its tests, also under AddressSanitizer and UndefinedBehaviorSanitizer. It runs the unit tests under valgrind, the thread test under ThreadSanitizer and the Python cross-check against the release and sanitizer builds, then cppcheck, clang-tidy and 60-second fuzz runs.
- A `native-s390x` CI job that builds the C library for the big-endian s390x Linux target with the GCC cross compiler and runs its ctest tests and the Python cross-check under QEMU user-mode emulation on x86-64, with big-endian builds of both test locales. In a local run every result matched Python bit for bit there too. `native/tools/crosscheck.py` takes `--emulator` to run a cross build's programs. Emulation is not IBM Z hardware.

### Fixed

- A signed shadow event whose numeric feature is a JSON integer too large for a float (above about 1.8e308) now gets the 400 contract error. The server answered it with the 503 "Risk service unavailable" response, and `python -m src.runtime.adapter` stopped with an `OverflowError` traceback instead of its error message.
- JSON requests and the model, reliability policy and tuned demo files nested more than 32 levels deep are now rejected as invalid, the same limit the C library reader applies. The risk engine copies events, models and policies recursively, so a signed event field nested a few hundred levels deep got the 503 response and an adapter traceback, a resealed model or reliability policy with such an extra key stopped the local server from starting, and a tuned candidate with one broke every demo start.
- A model file whose `artifact_integrity` is not an object, or a password reference file nested too deeply to parse, now leaves that artifact unavailable, as any other corrupted artifact does. `RuntimeService` raised `AttributeError` or `RecursionError` for them, so the local server could not start.
- Downloading a model or password reference file nested too deeply to parse now gets the 503 unavailable response. The server closed the connection without answering.
