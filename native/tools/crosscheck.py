#!/usr/bin/env python3
"""Cross-check the C command line tool and float formatting against Python.

Every row of both synthetic CSV files goes through kor-score as one JSON line
and through predict_portable() in src/models/core.py. The results must agree:
the same status, risk score, reasons and model version, a probability within
1e-12, each contribution within 1e-12 times the larger of 1 and its size, and
each output line must be exactly the JSON that Python's json module writes for
the same values. The script also checks the documented exit codes and line
handling, and compares kj_repr_double() with repr() on random doubles from
kor_tests --repr-dump.

    python native/tools/crosscheck.py BUILD_DIR
    python native/tools/crosscheck.py BUILD_DIR --emulator "qemu-s390x -L /usr/s390x-linux-gnu"

--emulator runs both programs through that command, for a cross build.
"""
from __future__ import annotations

import argparse
import csv
import json
import math
import shlex
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from make_golden import CSV_PATHS, MODEL_PATH, TOLERANCE, csv_features  # noqa: E402
from src.models.core import FEATURES, predict_portable, validate_artifact  # noqa: E402
from src.runtime.service import strict_json  # noqa: E402

REPR_COUNT = 200000
REPR_SEED = 20261128
LINE_LIMIT = 64 * 1024


class Failures:
    def __init__(self):
        self.messages = []

    def check(self, condition, message):
        if not condition:
            self.messages.append(message)
        return condition


def run(command, stdin=b""):
    return subprocess.run(command, input=stdin, capture_output=True, check=False, timeout=600)


def compare_rows(cli, model, failures):
    """Scores every CSV row in one kor-score run and compares each line with Python."""
    rows = []
    for path in CSV_PATHS:
        with path.open(newline="", encoding="utf-8") as stream:
            rows.extend(csv_features(row) for row in csv.DictReader(stream))
    payload = "".join(json.dumps(row) + "\n" for row in rows).encode()
    result = run([*cli, str(MODEL_PATH)], payload)
    failures.check(result.returncode == 0, f"CSV run exited {result.returncode}: {result.stderr!r}")
    lines = result.stdout.decode().splitlines()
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
        same = output["probability"] == expected["probability"]
        for name in FEATURES:
            wanted = expected["contributions"][name]
            gap = abs(output["contributions"][name] - wanted)
            worst_contribution = max(worst_contribution, gap)
            same = same and output["contributions"][name] == wanted
            failures.check(gap <= TOLERANCE["contribution_scaled"] * max(1.0, abs(wanted)),
                           f"row {index}: contribution {name}")
        identical += same
    print(f"CSV rows: {len(rows)} ({scored} scored, {abstained} abstained), {identical} of {scored} scores "
          f"bit-identical, largest differences: probability {worst_probability:g}, "
          f"contribution {worst_contribution:g}")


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
    lines = [json.loads(line) for line in result.stdout.decode().splitlines()]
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
    statuses = [json.loads(line)["status"] for line in result.stdout.decode().splitlines()]
    failures.check(statuses == ["scored", "scored", "error"] and result.returncode == 3,
                   f"64 KiB lines: {statuses}, exit {result.returncode}")


def kor_status(name):
    return {"json": "input is not strict UTF-8 JSON or repeats an object key",
            "too_large": "input exceeds a size, nesting or count limit"}[name]


def compare_exit_codes(cli, failures):
    model_text = MODEL_PATH.read_bytes()
    with tempfile.TemporaryDirectory() as directory:
        corrupt = Path(directory) / "corrupt.json"
        marker = model_text.find(b'"intercept": ')
        digit = next(index for index in range(marker, len(model_text)) if model_text[index:index + 1].isdigit())
        changed = b"1" if model_text[digit:digit + 1] != b"1" else b"2"
        failures.check(marker >= 0, "the model has an intercept")
        corrupt.write_bytes(model_text[:digit] + changed + model_text[digit + 1:])
        cases = [
            ([], 2, b""),
            (["-x"], 2, b""),
            (["a", "b"], 2, b""),
            (["--verify"], 2, b""),
            (["--help"], 0, b"usage: kor-score"),
            ([str(Path(directory) / "missing.json")], 1, b""),
            ([str(corrupt)], 1, b""),
            (["--verify", str(corrupt)], 1, b""),
            (["--verify", str(MODEL_PATH)], 0, b'{"status":"valid","model_version":'),
        ]
        for arguments, code, prefix in cases:
            result = run([*cli, *arguments])
            shown = " ".join(Path(part).name if "/" in part else part for part in arguments)
            failures.check(result.returncode == code, f"kor-score {shown}: exit {result.returncode}, expected {code}")
            failures.check(result.stdout.startswith(prefix), f"kor-score {shown}: output {result.stdout[:80]!r}")
        stderr = run([*cli, str(corrupt)]).stderr.decode()
        failures.check("artifact_integrity digest" in stderr, f"corrupt model message: {stderr!r}")
    print(f"exit codes: {len(cases)} cases")


def compare_repr(tests, failures):
    result = run([*tests, "--repr-dump", str(REPR_COUNT), str(REPR_SEED)])
    failures.check(result.returncode == 0, f"--repr-dump exited {result.returncode}")
    lines = result.stdout.decode().splitlines()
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
    arguments = parser.parse_args()
    emulator = shlex.split(arguments.emulator)
    cli = [*emulator, str(arguments.build / "kor-score")]
    tests = [*emulator, str(arguments.build / "kor_tests")]
    model = validate_artifact(strict_json(MODEL_PATH.read_bytes()))
    failures = Failures()
    compare_rows(cli, model, failures)
    compare_lines(cli, model, failures)
    compare_exit_codes(cli, failures)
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
