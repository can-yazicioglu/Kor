#!/usr/bin/env python3
"""Cross-check the C command line tool and float formatting against Python.

Every row of both synthetic CSV files goes through kor-score as one JSON line
and through predict_portable() in src/models/core.py. The results must agree:
the same status, risk score, reasons and model version, a probability within
1e-12, each contribution within 1e-12 times the larger of 1 and its size, and
each output line must be exactly the JSON that Python's json module writes for
the same values. The rows then go through kor-score --policy, with the
committed reliability policy and with a re-signed copy that has example
thresholds, and each line must add the calibrated score of apply_calibration()
(probability within 1e-12) and the action of policy_action() in
src/models/calibrate_reliability.py to exactly the line written without
--policy. The script also checks the documented exit codes and line handling,
the version that --version prints, that every kind of output fails with exit
code 1 when it cannot be written, and compares kj_repr_double() with repr() on
random doubles from kor_tests --repr-dump.

    python native/tools/crosscheck.py BUILD_DIR
    python native/tools/crosscheck.py BUILD_DIR --exact
    python native/tools/crosscheck.py BUILD_DIR --emulator "qemu-s390x -L /usr/s390x-linux-gnu"

--exact also requires every probability, contribution and calibrated
probability to be bit-identical to Python's, which holds where the C program
and Python use the same exp() and log(). --emulator runs both programs
through that command, for a cross build.
"""
from __future__ import annotations

import argparse
import collections
import copy
import csv
import json
import math
import re
import shlex
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from make_golden import CSV_PATHS, MODEL_PATH, POLICY_PATH, TOLERANCE, csv_features  # noqa: E402
from src.models.calibrate_reliability import apply_calibration, policy_action, seal_policy  # noqa: E402
from src.models.core import FEATURES, predict_portable, validate_artifact  # noqa: E402
from src.runtime.service import strict_json  # noqa: E402

HEADER_PATH = Path(__file__).resolve().parents[1] / "include" / "kor" / "score.h"
REPR_COUNT = 300000
REPR_SEED = 20261128
LINE_LIMIT = 64 * 1024
# Thresholds for a re-signed copy of the policy, only to exercise every action on the synthetic rows. The
# committed policy has none, because its predeclared constraints were infeasible.
EXAMPLE_THRESHOLDS = {"mfa": 5, "review": 20}
POLICY_KEYS = ["calibrated_score", "calibrated_probability", "policy_action", "policy_version"]


class Failures:
    def __init__(self):
        self.messages = []

    def check(self, condition, message):
        if not condition:
            self.messages.append(message)
        return condition


def run(command, stdin=b""):
    return subprocess.run(command, input=stdin, capture_output=True, check=False, timeout=600)


def output_lines(data):
    """The lines of a program's output. str.splitlines() would also split at U+2028, which a JSON string may hold."""
    lines = data.decode().split("\n")
    if lines[-1] == "":
        lines.pop()
    return lines


def same_bits(first, second):
    """True when two numbers are the same double, which also tells 0.0 from -0.0."""
    return struct.pack("<d", first) == struct.pack("<d", second)


def csv_rows():
    rows = []
    for path in CSV_PATHS:
        with path.open(newline="", encoding="utf-8") as stream:
            rows.extend(csv_features(row) for row in csv.DictReader(stream))
    return rows


def compare_rows(cli, model, failures, exact):
    """Scores every CSV row in one kor-score run, compares each line with Python and returns the lines."""
    rows = csv_rows()
    payload = "".join(json.dumps(row) + "\n" for row in rows).encode()
    result = run([*cli, str(MODEL_PATH)], payload)
    failures.check(result.returncode == 0, f"CSV run exited {result.returncode}: {result.stderr!r}")
    lines = output_lines(result.stdout)
    failures.check(len(lines) == len(rows), f"{len(rows)} rows gave {len(lines)} lines")
    scored = abstained = identical = 0
    worst_probability = worst_contribution = 0.0
    for index, (row, line) in enumerate(zip(rows, lines)):
        output = json.loads(line)
        failures.check(json.dumps(output, separators=(",", ":"), ensure_ascii=False) == line,
                       f"row {index}: line is not what Python's json writes: {line}")
        expected = predict_portable(model, row)
        if expected is None:
            abstained += 1
            failures.check(output == {"status": "abstained", "risk_score": None}, f"row {index}: {line}")
            continue
        scored += 1
        if not failures.check(output.get("status") == "scored", f"row {index}: expected a score, got {line}"):
            continue
        difference = abs(output["probability"] - expected["probability"])
        worst_probability = max(worst_probability, difference)
        failures.check(output["risk_score"] == expected["risk_score"], f"row {index}: risk score")
        failures.check(difference <= TOLERANCE["probability_absolute"], f"row {index}: probability")
        failures.check(output["reasons"] == expected["reasons"], f"row {index}: reasons")
        failures.check(output["model_version"] == model["model_version"], f"row {index}: model version")
        failures.check(list(output["contributions"]) == list(FEATURES), f"row {index}: contribution order")
        same = same_bits(output["probability"], expected["probability"])
        for name in FEATURES:
            wanted = expected["contributions"][name]
            gap = abs(output["contributions"][name] - wanted)
            worst_contribution = max(worst_contribution, gap)
            same = same and same_bits(output["contributions"][name], wanted)
            failures.check(gap <= TOLERANCE["contribution_scaled"] * max(1.0, abs(wanted)),
                           f"row {index}: contribution {name}")
        identical += same
        failures.check(same or not exact, f"row {index}: --exact, the score is not bit-identical to Python's")
    print(f"CSV rows: {len(rows)} ({scored} scored, {abstained} abstained), {identical} of {scored} scores "
          f"bit-identical, largest differences: probability {worst_probability:g}, "
          f"contribution {worst_contribution:g}")
    return lines


def example_policy(directory):
    """A re-signed copy of the committed policy with EXAMPLE_THRESHOLDS, written next to the other test files."""
    policy = copy.deepcopy(strict_json(POLICY_PATH.read_bytes()))
    for name, threshold in EXAMPLE_THRESHOLDS.items():
        policy["thresholds"][name] = threshold
        policy["selection"][name]["feasible"] = True
        policy["selection"][name]["score_threshold"] = threshold
    del policy["artifact_integrity"]
    path = Path(directory) / "example_policy.json"
    path.write_text(json.dumps(seal_policy(policy), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return path


def compare_policy_rows(cli, model, plain_lines, policy_path, failures, exact):
    """Scores every CSV row with --policy. Each line must be the line without it, plus Python's calibration."""
    policy = strict_json(policy_path.read_bytes())
    rows = csv_rows()
    payload = "".join(json.dumps(row) + "\n" for row in rows).encode()
    result = run([*cli, "--policy", str(policy_path), str(MODEL_PATH)], payload)
    failures.check(result.returncode == 0, f"--policy run exited {result.returncode}: {result.stderr!r}")
    lines = output_lines(result.stdout)
    failures.check(len(lines) == len(rows) == len(plain_lines), f"{len(rows)} rows gave {len(lines)} lines")
    actions = collections.Counter()
    calibrated = identical = 0
    worst = 0.0
    for index, (row, line, plain) in enumerate(zip(rows, lines, plain_lines)):
        output = json.loads(line)
        failures.check(json.dumps(output, separators=(",", ":"), ensure_ascii=False) == line,
                       f"policy row {index}: line is not what Python's json writes: {line}")
        failures.check(line.startswith(plain[:-1] + ',"calibrated_score":') and list(output)[-4:] == POLICY_KEYS,
                       f"policy row {index}: {line} does not extend {plain}")
        expected = predict_portable(model, row)
        result = apply_calibration(policy, expected["probability"]) if expected else None
        wanted_action = policy_action(policy, result["risk_score"]) if result else "review_unscored"
        actions[output.get("policy_action")] += 1
        failures.check(output.get("policy_action") == wanted_action, f"policy row {index}: action {line}")
        failures.check(output.get("policy_version") == policy["policy_version"], f"policy row {index}: version")
        if result is None:
            failures.check(output.get("calibrated_score", 0) is None and
                           output.get("calibrated_probability", 0) is None,
                           f"policy row {index}: expected no calibrated score, got {line}")
            continue
        calibrated += 1
        difference = abs(output["calibrated_probability"] - result["probability"])
        worst = max(worst, difference)
        same = same_bits(output["calibrated_probability"], result["probability"])
        identical += same
        failures.check(output["calibrated_score"] == result["risk_score"], f"policy row {index}: calibrated score")
        failures.check(difference <= TOLERANCE["calibrated_absolute"], f"policy row {index}: calibrated probability")
        failures.check(same or not exact, f"policy row {index}: --exact, the calibration is not bit-identical")
    shown = ", ".join(f"{name} {count}" for name, count in sorted(actions.items()))
    print(f"--policy {policy_path.name}: {calibrated} calibrated, {identical} bit-identical, largest difference "
          f"{worst:g}, actions: {shown}")


def compare_lines(cli, model, failures):
    """Line handling: order, CRLF, a missing final newline, bad JSON and oversized lines."""
    base = None
    with CSV_PATHS[0].open(newline="", encoding="utf-8") as stream:
        for row in csv.DictReader(stream):
            if all(row[name] != "" for name in FEATURES):
                base = csv_features(row)
                break
    good = json.dumps(base)
    expected = predict_portable(model, base)
    payload = (f"{good}\r\n[1,]\n{{}}\n" + "[" * 70000 + "\n\xef\xbb\xbf" + good + "\n" + good).encode("latin-1")
    result = run([*cli, str(MODEL_PATH)], payload)
    with_policy = run([*cli, "--policy", str(POLICY_PATH), str(MODEL_PATH)], payload)
    plain_errors = [line for line in output_lines(result.stdout) if '"status":"error"' in line]
    policy_errors = [line for line in output_lines(with_policy.stdout) if '"status":"error"' in line]
    failures.check(with_policy.returncode == 3 and len(plain_errors) == 2 and policy_errors == plain_errors,
                   f"--policy changes error lines or the exit code: {with_policy.returncode}")
    lines = [json.loads(line) for line in output_lines(result.stdout)]
    failures.check(result.returncode == 3, f"malformed lines should exit 3, got {result.returncode}")
    statuses = [line["status"] for line in lines]
    failures.check(statuses == ["scored", "error", "abstained", "error", "scored", "scored"],
                   f"line statuses: {statuses}")
    if len(lines) == 6:
        failures.check(lines[0]["probability"] == expected["probability"], "CRLF line scores the same")
        failures.check(lines[1]["error"] == kor_status("json"), f"bad JSON error text: {lines[1]}")
        failures.check(lines[3]["error"] == kor_status("too_large"), f"long line error text: {lines[3]}")
        failures.check(lines[4] == lines[0] and lines[5] == lines[0], "BOM and final line without a newline")
    empty = run([*cli, str(MODEL_PATH)], b"")
    failures.check(empty.returncode == 0 and empty.stdout == b"", "empty input gives no output and exit 0")
    # A line may hold 64 KiB before its "\n" or "\r\n" ending, and no more.
    longest = good + " " * (LINE_LIMIT - len(good))
    payload = (longest + "\n" + longest + "\r\n" + longest + " \n").encode()
    result = run([*cli, str(MODEL_PATH)], payload)
    statuses = [json.loads(line)["status"] for line in output_lines(result.stdout)]
    failures.check(statuses == ["scored", "scored", "error"] and result.returncode == 3,
                   f"64 KiB lines: {statuses}, exit {result.returncode}")


def kor_status(name):
    return {"json": "input is not strict UTF-8 JSON or repeats an object key",
            "too_large": "input exceeds a size, nesting or count limit",
            "policy_integrity": "policy content does not match its artifact_integrity digest",
            "policy_model": "policy belongs to a different model file"}[name]


def changed_digit(text, key):
    """The text with the first digit after key changed, which breaks its artifact_integrity digest."""
    marker = text.find(key)
    digit = next(index for index in range(marker, len(text)) if text[index:index + 1].isdigit())
    changed = b"1" if text[digit:digit + 1] != b"1" else b"2"
    return text[:digit] + changed + text[digit + 1:]


def header_version():
    """The version that include/kor/score.h defines, such as "0.1.0"."""
    text = HEADER_PATH.read_text(encoding="utf-8")
    parts = [re.search(rf"^#define KOR_VERSION_{part} ([0-9]+)$", text, re.MULTILINE)
             for part in ("MAJOR", "MINOR", "PATCH")]
    if None in parts:
        raise SystemExit(f"{HEADER_PATH} does not define KOR_VERSION_MAJOR, KOR_VERSION_MINOR and KOR_VERSION_PATCH")
    return ".".join(part.group(1) for part in parts)


def compare_exit_codes(cli, failures):
    model_text = MODEL_PATH.read_bytes()
    policy = str(POLICY_PATH)
    with tempfile.TemporaryDirectory() as directory:
        corrupt = Path(directory) / "corrupt.json"
        corrupt_policy = Path(directory) / "corrupt_policy.json"
        # The same model with a byte order mark: it loads, but it is no longer the file the policy names.
        marked = Path(directory) / "marked_model.json"
        failures.check(b'"intercept": ' in model_text, "the model has an intercept")
        corrupt.write_bytes(changed_digit(model_text, b'"intercept": '))
        corrupt_policy.write_bytes(changed_digit(POLICY_PATH.read_bytes(), b'"slope": '))
        marked.write_bytes(b"\xef\xbb\xbf" + model_text)
        model = str(MODEL_PATH)
        verified = (b'{"status":"valid","model_version":"els-lr-41383a34524c-s42",'
                    b'"policy_version":"els-reliability-v1-validation-only"}\n')
        cases = [
            ([], 2, b""),
            (["-x"], 2, b""),
            (["a", "b"], 2, b""),
            (["--verify"], 2, b""),
            (["--help"], 0, b"usage: kor-score"),
            (["-h"], 0, b"usage: kor-score"),
            (["--version"], 0, f"kor-score {header_version()}\n".encode()),
            ([str(Path(directory) / "missing.json")], 1, b""),
            ([str(corrupt)], 1, b""),
            (["--verify", str(corrupt)], 1, b""),
            (["--verify", model], 0, b'{"status":"valid","model_version":'),
            (["-x", model], 2, b""),
            (["--help", model], 2, b""),
            (["--version", model], 2, b""),
            (["--version", "--version"], 2, b""),
            (["--verify", "--version"], 2, b""),
            (["--verify", "--help"], 2, b""),
            (["--policy", "--version", model], 2, b""),
            (["--policy", policy, "-h"], 2, b""),
            (["--verify", "--verify", model], 2, b""),
            (["--policy", policy], 2, b""),
            (["--policy", policy, "--policy", policy, model], 2, b""),
            (["--policy", policy, model], 0, b""),
            (["--verify", "--policy", policy, model], 0, verified),
            (["--policy", policy, "--verify", model], 0, verified),
            (["--policy", str(Path(directory) / "missing.json"), model], 1, b""),
            (["--policy", str(corrupt_policy), model], 1, b""),
            (["--verify", "--policy", policy, str(corrupt)], 1, b""),
            (["--verify", "--policy", policy, str(marked)], 1, b""),
            (["--verify", str(marked)], 0, b'{"status":"valid","model_version":'),
        ]
        for arguments, code, prefix in cases:
            result = run([*cli, *arguments])
            shown = " ".join(Path(part).name if "/" in part else part for part in arguments)
            failures.check(result.returncode == code, f"kor-score {shown}: exit {result.returncode}, expected {code}")
            failures.check(result.stdout.startswith(prefix), f"kor-score {shown}: output {result.stdout[:80]!r}")
        version = run([*cli, "--version"])
        failures.check(
            (version.stdout, version.stderr) == (f"kor-score {header_version()}\n".encode(), b""),
            f"kor-score --version printed {version.stdout!r} and {version.stderr!r}",
        )
        stderr = run([*cli, str(corrupt)]).stderr.decode()
        failures.check("artifact_integrity digest" in stderr, f"corrupt model message: {stderr!r}")
        stderr = run([*cli, "--policy", str(corrupt_policy), model]).stderr.decode()
        failures.check(kor_status("policy_integrity") in stderr, f"corrupt policy message: {stderr!r}")
        stderr = run([*cli, "--policy", policy, str(marked)]).stderr.decode()
        failures.check(kor_status("policy_model") in stderr, f"policy for another model file message: {stderr!r}")
    print(f"exit codes: {len(cases)} cases")


def compare_write_failures(cli, failures):
    """Every kind of output exits with 1 and a message when standard output cannot be written."""
    full = Path("/dev/full")
    if not full.exists():
        print("write failures: not checked, /dev/full is missing")
        return
    model = str(MODEL_PATH)
    # The first line of the command line example in native/README.md, which scores.
    line = (b'{"attempts_2m": 12, "attempts_1h": 40, "distinct_accounts_2m": 9, "failed_ratio_24h": 1, '
            b'"hour_deviation": 11.5, "typical_weekday": 0, "geo_velocity_kmh": 4800.5, '
            b'"network_familiarity": "unfamiliar", "asn_category": "vpn", "device_managed": 0, "device_new": 1}\n')
    cases = [
        (["--help"], b"", b"kor-score: cannot write to standard output\n"),
        (["--version"], b"", b"kor-score: cannot write to standard output\n"),
        (["--verify", model], b"", b"kor-score: cannot write the results\n"),
        (["--verify", "--policy", str(POLICY_PATH), model], b"", b"kor-score: cannot write the results\n"),
        ([model], line, b"kor-score: cannot write the results\n"),
        (["--policy", str(POLICY_PATH), model], line * 1000, b"kor-score: cannot write the results\n"),
    ]
    with full.open("wb") as sink:
        for arguments, stdin, message in cases:
            result = subprocess.run([*cli, *arguments], input=stdin, stdout=sink, stderr=subprocess.PIPE,
                                    check=False, timeout=600)
            shown = " ".join(Path(part).name if "/" in part else part for part in arguments)
            failures.check(
                (result.returncode, result.stderr) == (1, message),
                f"kor-score {shown} to a full device: exit {result.returncode}, message {result.stderr!r}",
            )
    print(f"write failures: {len(cases)} cases")


def compare_repr(tests, failures):
    result = run([*tests, "--repr-dump", str(REPR_COUNT), str(REPR_SEED)])
    failures.check(result.returncode == 0, f"--repr-dump exited {result.returncode}")
    lines = output_lines(result.stdout)
    mismatches = 0
    for line in lines:
        bits, text = line.split(" ")
        value = struct.unpack(">d", bytes.fromhex(bits))[0]
        if not math.isfinite(value) or repr(value) != text:
            mismatches += 1
            failures.check(False, f"repr of {bits}: C {text}, Python {value!r}")
    failures.check(len(lines) > REPR_COUNT * 0.9, f"only {len(lines)} repr lines")
    print(f"repr: {len(lines)} random doubles, {mismatches} differ from Python")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("build", type=Path, help="CMake build directory holding kor-score and kor_tests")
    parser.add_argument("--emulator", default="", metavar="COMMAND",
                        help="command that runs the programs of a cross build, such as an emulator")
    parser.add_argument("--exact", action="store_true",
                        help="also require every probability, contribution and calibration to be bit-identical")
    arguments = parser.parse_args()
    emulator = shlex.split(arguments.emulator)
    cli = [*emulator, str(arguments.build / "kor-score")]
    tests = [*emulator, str(arguments.build / "kor_tests")]
    model = validate_artifact(strict_json(MODEL_PATH.read_bytes()))
    failures = Failures()
    plain_lines = compare_rows(cli, model, failures, arguments.exact)
    with tempfile.TemporaryDirectory() as directory:
        for policy_path in (POLICY_PATH, example_policy(directory)):
            compare_policy_rows(cli, model, plain_lines, policy_path, failures, arguments.exact)
    compare_lines(cli, model, failures)
    compare_exit_codes(cli, failures)
    compare_write_failures(cli, failures)
    compare_repr(tests, failures)
    for message in failures.messages[:20]:
        print("FAIL:", message)
    if failures.messages:
        print(f"{len(failures.messages)} checks failed")
        return 1
    print("cross-check passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
