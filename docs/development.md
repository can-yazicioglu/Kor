# Development and reproduction

The included demo runs with Python 3.10+ and the standard library. The recorded full development/CI environment uses **Python 3.13 and Node.js 24**. Run commands from the repository root.

## Install test and training dependencies

```bash
python3.13 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt -r requirements-optional.txt
npm install --global pnpm@12.14.0
pnpm --dir app install --frozen-lockfile
pnpm --dir app exec playwright install --with-deps chromium
```

On Windows, activate with `.venv\Scripts\activate` in Command Prompt. Training dependencies are not needed for normal demo inference.

## Verify the application

```bash
python -m unittest discover -s tests -v
python -m unittest discover -s app/tests -p 'test_*.py' -v
pnpm --dir app test
pnpm --dir app test:browser
python scripts/preflight.py
```

The demo itself needs only Python 3.10 or later and its standard library. To check that a change keeps it that way, run the tests that need no packages:

```bash
python scripts/stdlib_tests.py
```

It runs the 224 tests in `tests/` that need no packages and the 22 in `app/tests/`, which it finds as the `unittest discover` commands of CI do. Three of them skip without the app's Node packages. It blocks the packages of `requirements.txt` and `requirements-optional.txt`, so it picks the same tests whether they are installed or not, and it fails when a test module other than the six it lists as training tests needs them, when a listed one no longer does, or when the tests import another installed package. Tests that start their own Python process, such as the server's command line, use whatever that Python has installed, so the full check needs a Python without packages. The `quickstart` CI job runs this script and the preflight with no packages installed on Windows, macOS and Linux, with Python 3.10 and 3.14.

Python coverage includes real ephemeral HTTP requests, signed ingestion, replay/tamper checks, retention, MFA, authorization, TLS 1.3 and model artifact integrity. JavaScript checks cover rendering and response contracts. Playwright exercises Chromium desktop/mobile sign-in, attack replay, receipt tampering, resource denial, reset, keyboard navigation and viewport overflow. Browser tests start isolated local servers on ports 18331 and 18332.

The [GitHub Actions workflow](../.github/workflows/tests.yml) runs these suites with pinned action commits. Current recorded totals and residual risks are in the [security review](security_review.md). Passing tests are not a production security certification.

## Examples of the replay and the stream mode

The [replay guide](replay.md) shows the report of the example recording in `docs/examples/`. Tests check that the script below still writes that recording and that the guide shows its real report. After a change to the script, the engine or the report, run both commands and copy the report into the guide:

```bash
python scripts/make_replay_example.py
python -m src.runtime.replay docs/examples/replay-events.jsonl --labels docs/examples/replay-labels.jsonl
```

`scripts/live_example.py` prints new events of the same kind as they happen, for the [stream mode](live_stream.md) of the adapter. A test streams them in simulated time and requires that all are taken.

## C scoring library

The portable C11 library in `native/` needs CMake 3.16+ and a C compiler, and its checks need Python 3.13 with the standard library only. Build it, run its tests and compare it with the Python reference on every synthetic CSV row:

```bash
cmake -S native -B native/build -DCMAKE_BUILD_TYPE=Release -DKOR_WERROR=ON
cmake --build native/build
(cd native/build && ctest --output-on-failure)
python3 native/tools/make_golden.py --check
python3 native/tools/crosscheck.py native/build
```

If the Python reference changes, `python3 native/tools/make_golden.py` rewrites the golden vectors. Its model and policy edits match exact text in `models/demo_model.json` and `models/reliability_policy.json`, so a changed model or policy also needs those edits updated first. After a change to the build, the public header or the API example, `python3 native/tools/check_install.py` installs a static and a shared build and builds a program against each, as another project would. GCC and Clang builds are hardened by default, except on Windows, and `python3 native/tools/check_hardening.py native/build/kor-score` checks the protections of the built program. The [C library guide](../native/README.md) lists the sanitizer, valgrind, static-analysis and fuzzing commands that the `native` CI job runs, the big-endian s390x commands of the `native-s390x` job, and the 64-bit ARM checks of the `native-arm64` job with their QEMU commands for an x86-64 machine.

## Release-file verification

`python scripts/preflight.py` compares 59 runtime files to the committed SHA-256 manifest, checks artifact readiness and ensures the blocked candidate is not activated. A checksum is not an authenticity signature.

The manifest names files with forward slashes on every system. Its checksums, the reliability policy's binding to the model file and the frozen tuning protocol all cover exact bytes, so the repository's `.gitattributes` keeps LF line endings in every checkout, also where Git would write CRLF, as Git for Windows does by default with `core.autocrlf=true`. It also tells Git never to convert binary files or the fuzzing inputs in `native/fuzz/corpus`. When release files differ from the manifest only by CRLF line endings, as in a clone made before `.gitattributes` existed, the preflight says so, names one of them and asks for a new clone. `tests/test_release_files.py` checks out every tracked file with `core.autocrlf=true` and with `core.eol=crlf` and requires the stored bytes, and checks that Git stores files added later with LF, apart from those it never converts.

After reviewing intentional runtime changes, maintainers may rebuild the manifest:

```bash
python scripts/preflight.py --write-manifest
```

Do not regenerate it just to hide unexpected changes. A new checksum never qualifies an otherwise blocked model. Documentation, screenshots and recording scripts are outside this runtime manifest.

## Models and historical experiments

The default model remains the original 11-feature logistic model. Its score calibration and unavailable action thresholds are explained in [reliability results](reliability_results.md). To reproduce known evaluations without retraining the baseline:

```bash
python -m src.models.evaluate_password_policy
python -m src.models.calibrate_reliability
```

These commands can rewrite evaluation artifacts; run them in a separate checkout when comparing a frozen release. The historical browser CSV page preserves an old additive password-score experiment, separate from the current login flow.

Two completed tuning studies preserve protocols, datasets, source snapshots and model artifacts in `experiments/`. The second candidate improved synthetic ranking but missed all scored suspicious-success sessions in both final cohorts. Its release is blocked and `--tuned-demo` rejects it. Follow [model tuning](model_tuning.md) for reproduction into a **new output directory**; reusing inspected seeds is reproduction, not new validation.

To intentionally regenerate the original baseline in a separate checkout:

```bash
python src/data/generate_synthetic.py --rows 10000 --seed 42 --attack-rate 0.08
python -m src.models.train
python -m src.models.evaluate
python -m src.data.extend_password_flags
```

The final command fetches two pinned public password-only dictionaries in memory. It requires internet; ordinary demo use does not. Rebuilding data/model files also requires reviewing dependent artifacts and the manifest. Do not overwrite frozen experiment evidence or silently change the shared CSV schema.

## Capture repository visuals

See [media provenance and recording commands](media/README.md). Captures use the real local UI with public synthetic fixtures. No customer browser profile, credentials or data should appear in screenshots, recordings, issues or AI conversations.
