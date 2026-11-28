#!/usr/bin/env python3
"""Build native/tests/golden_vectors.json from the Python reference implementation.

The C tests compare the library with these vectors. Expected scores come from
predict_portable() and validate_artifact() in src/models/core.py, model files
are read with the runtime's strict_json(), and canonical text and float
formatting come from Python's own json module and repr().

    python native/tools/make_golden.py           # rewrite the file
    python native/tools/make_golden.py --check   # exit 1 if the file is out of date
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
import random
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from src.models.core import FEATURES, predict_portable, validate_artifact  # noqa: E402
from src.runtime.service import strict_json  # noqa: E402

MODEL_PATH = ROOT / "models" / "demo_model.json"
PARITY_PATH = ROOT / "outputs" / "parity_cases.json"
CSV_PATHS = (ROOT / "data" / "mvp_synthetic_logins.csv", ROOT / "data" / "mvp_synthetic_logins_v2.csv")
OUTPUT = ROOT / "native" / "tests" / "golden_vectors.json"
SEED = 20261128
# The probability may differ by 1e-12, each contribution by 1e-12 times the larger of 1 and its size.
TOLERANCE = {"probability_absolute": 1e-12, "contribution_scaled": 1e-12}
CATEGORICAL = ("network_familiarity", "asn_category")
# Declared semantics that app/model-adapter.js and the C loader check but validate_artifact() does not,
# and a model_version holding a NUL character, which a C string cannot return.
C_STRICTER = {"score semantics", "score rounding", "integrity purpose", "model version with NUL"}


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def strict_loads(text):
    """Python's json with the runtime's extra rules: no repeated keys, no NaN or Infinity."""
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError("repeated key")
            result[key] = value
        return result

    def constant(_):
        raise ValueError("non-finite constant")

    return json.loads(text, object_pairs_hook=pairs, parse_constant=constant)


def csv_features(row):
    features = {}
    for name in FEATURES:
        text = row[name]
        if text == "":
            features[name] = None
        elif name in CATEGORICAL:
            features[name] = text
        elif text.isdigit():
            features[name] = int(text)
        else:
            features[name] = float(text)
    return features


def expected_for(model, text):
    try:
        row = strict_loads(text)
    except ValueError:
        return "json_error"
    result = predict_portable(model, row) if isinstance(row, dict) else None
    if result is None:
        return None
    return {"risk_score": result["risk_score"], "probability": result["probability"],
            "reasons": result["reasons"], "contributions": [result["contributions"][name] for name in FEATURES]}


def feature_inputs():
    """(name, JSON text) pairs: real synthetic rows, then boundaries and refusals."""
    cases = []
    parity = json.loads(PARITY_PATH.read_text(encoding="utf-8"))
    for index, case in enumerate(parity["cases"]):
        cases.append((f"parity case {index}", json.dumps(case["features"], allow_nan=False)))
    rng = random.Random(SEED)
    base = None
    for path in CSV_PATHS:
        with path.open(newline="", encoding="utf-8") as stream:
            rows = list(csv.DictReader(stream))
        seen = {}
        for row in rows:
            kind = row["attack_type"]
            if seen.get(kind, 0) < 4:
                seen[kind] = seen.get(kind, 0) + 1
                cases.append((f"{path.stem} {row['event_id']} {kind}", json.dumps(csv_features(row))))
        for row in rng.sample(rows, 40):
            cases.append((f"{path.stem} {row['event_id']} sample", json.dumps(csv_features(row))))
        if base is None:
            base = next(csv_features(row) for row in rows if all(row[name] != "" for name in FEATURES))

    def variant(name, **changes):
        cases.append((name, json.dumps({**base, **changes}, allow_nan=False)))

    def raw(name, text):
        cases.append((name, text))

    def swap(name, changes, old, new):
        text = json.dumps({**base, **changes}, allow_nan=False)
        if text.count(old) != 1:
            raise SystemExit(f"feature case {name!r}: expected exactly one match")
        cases.append((name, text.replace(old, new)))

    variant("smallest counts", attempts_2m=1, attempts_1h=1, distinct_accounts_2m=1)
    variant("largest safe counts", attempts_2m=9007199254740991, attempts_1h=9007199254740991,
            distinct_accounts_2m=9007199254740991)
    variant("largest safe hour count", attempts_2m=1, attempts_1h=9007199254740991)
    variant("ratio and hour lower bounds", failed_ratio_24h=0, hour_deviation=0)
    variant("ratio and hour upper bounds", failed_ratio_24h=1, hour_deviation=12)
    variant("still and fastest location", geo_velocity_kmh=0)
    variant("largest safe speed", geo_velocity_kmh=9007199254740991)
    variant("large float speed", geo_velocity_kmh=1e15)
    variant("counts written as floats", attempts_2m=2.0, attempts_1h=3.0, distinct_accounts_2m=1.0)
    variant("negative zero values", failed_ratio_24h=-0.0, geo_velocity_kmh=-0.0, typical_weekday=-0.0)
    for network in ("familiar", "unfamiliar"):
        for asn in ("residential", "business", "cloud", "vpn", "unknown"):
            variant(f"category {network} {asn}", network_familiarity=network, asn_category=asn)
    for managed in (0, 1):
        for new in (0, 1):
            for weekday in (0, 1):
                variant(f"flags managed={managed} new={new} weekday={weekday}",
                        device_managed=managed, device_new=new, typical_weekday=weekday)
    variant("quiet familiar sign-in", attempts_2m=1, attempts_1h=12, distinct_accounts_2m=1, failed_ratio_24h=0,
            hour_deviation=0, typical_weekday=1, geo_velocity_kmh=0, network_familiarity="familiar",
            asn_category="vpn", device_managed=1, device_new=0)
    variant("burst of attempts", attempts_2m=40, attempts_1h=60, distinct_accounts_2m=25, failed_ratio_24h=1,
            hour_deviation=11.5, typical_weekday=0, geo_velocity_kmh=5000, network_familiarity="unfamiliar",
            asn_category="cloud", device_managed=0, device_new=1)
    variant("huge contribution text", attempts_2m=9007199254740991, attempts_1h=9007199254740991,
            distinct_accounts_2m=9007199254740991, geo_velocity_kmh=9007199254740991)
    # Each of these must abstain, exactly as invalid_features() refuses them.
    variant("zero attempts", attempts_2m=0)
    variant("fractional attempts", attempts_2m=1.5)
    variant("negative attempts", attempts_2m=-1)
    variant("more in 2 minutes than in 1 hour", attempts_2m=5, attempts_1h=4)
    variant("zero distinct accounts", distinct_accounts_2m=0)
    variant("ratio above one", failed_ratio_24h=1.0000000000000002)
    variant("hour deviation above twelve", hour_deviation=12.000000000000002)
    variant("speed above the safe range", geo_velocity_kmh=9007199254740992)
    variant("negative tiny speed", geo_velocity_kmh=-1e-300)
    variant("weekday not a flag", typical_weekday=0.5)
    variant("device flag of two", device_managed=2)
    variant("boolean device flag", device_new=True)
    variant("string device flag", device_managed="1")
    variant("capitalised category", network_familiarity="Familiar")
    variant("empty category", network_familiarity="")
    variant("unknown network category", asn_category="satellite")
    variant("numeric category", asn_category=1)
    variant("list value", hour_deviation=[1])
    variant("object value", hour_deviation={"value": 1})
    for name in FEATURES:
        variant(f"missing {name}", **{name: None})
    without = dict(base)
    del without["device_new"]
    raw("absent key", json.dumps(without))
    raw("extra key", json.dumps({**base, "is_suspicious": 1}))
    raw("empty object", "{}")
    raw("array root", "[1, 2, 3]")
    raw("string root", '"attempts_2m"')
    raw("number root", "7")
    swap("overflowing number", {"geo_velocity_kmh": 12345.5}, "12345.5", "1e400")
    swap("escaped key and value", {"asn_category": "vpn"}, '"asn_category": "vpn"', '"asn_\\u0063ategory": "\\u0076pn"')
    raw("surrounding whitespace", "\r\n\t " + json.dumps(base) + " \r\n")
    # Text that is not acceptable JSON at all.
    raw("empty input", "")
    raw("unterminated object", "{")
    raw("trailing comma", json.dumps(base)[:-1] + ",}")
    raw("single quotes", "{'attempts_2m': 1}")
    swap("NaN constant", {"hour_deviation": 7.25}, "7.25", "NaN")
    raw("repeated key", json.dumps(base)[:-1] + ', "device_new": 0}')
    swap("leading zero", {"attempts_2m": 1, "attempts_1h": 2}, '"attempts_2m": 1,', '"attempts_2m": 01,')
    raw("trailing text", json.dumps(base) + " x")
    return cases


def model_cases(text, model):
    digest = model["artifact_integrity"]["digest"]
    mutations = [
        ("unchanged", "\"schema_version\": \"els-logistic-v1\"", "\"schema_version\": \"els-logistic-v1\"", True, "ok"),
        ("other schema", "\"els-logistic-v1\"", "\"els-logistic-v2\"", True, "contract"),
        ("not synthetic", "\"synthetic_only\": true", "\"synthetic_only\": false", True, "contract"),
        ("missing policy", "\"missing_policy\": \"abstain\"", "\"missing_policy\": \"zero\"", True, "contract"),
        ("category policy", "\"unknown_category_policy\": \"abstain\"", "\"unknown_category_policy\": \"ignore\"", True, "contract"),
        ("mfa threshold", "\"mfa_score\": 30", "\"mfa_score\": 31", True, "contract"),
        ("mfa threshold as float", "\"mfa_score\": 30", "\"mfa_score\": 30.0", True, "ok"),
        ("extra threshold", "\"review_score\": 70", "\"review_score\": 70,\n    \"block_score\": 90", True, "contract"),
        ("coefficient dropped", ",\n    -0.4149670520830446\n  ]", "\n  ]", True, "contract"),
        ("coefficient as string", "-0.4149670520830446", "\"-0.4149670520830446\"", True, "contract"),
        ("coefficient overflow", "-0.4149670520830446", "-1e400", True, "contract"),
        ("intercept as boolean", "\"intercept\": -1.7248683233885083", "\"intercept\": true", True, "contract"),
        ("zero scale", "\"scale\": 2.0152547159978145", "\"scale\": 0", True, "contract"),
        ("negative scale", "\"scale\": 2.0152547159978145", "\"scale\": -2.0152547159978145", True, "contract"),
        ("median as string", "\"median\": 2.0,\n        \"mean\": 2.6776893243519084",
         "\"median\": \"2.0\",\n        \"mean\": 2.6776893243519084", True, "contract"),
        ("swapped feature columns", "\"feature_columns\": [\n    \"attempts_2m\",\n    \"attempts_1h\"",
         "\"feature_columns\": [\n    \"attempts_1h\",\n    \"attempts_2m\"", True, "contract"),
        ("transformed order", "\"asn_category=vpn\",\n    \"asn_category=unknown\"",
         "\"asn_category=unknown\",\n    \"asn_category=vpn\"", True, "contract"),
        ("repeated category", "\"familiar\",\n          \"unfamiliar\"",
         "\"familiar\",\n          \"unfamiliar\",\n          \"familiar\"", True, "contract"),
        ("empty model version", "\"els-lr-41383a34524c-s42\"", "\"\"", True, "contract"),
        ("blank model version", "\"els-lr-41383a34524c-s42\"", "\"\\u3000 \\t\"", True, "contract"),
        ("model version with no-break space", "\"els-lr-41383a34524c-s42\"", "\"\\u00a0els\"", True, "ok"),
        ("model version with NUL", "\"els-lr-41383a34524c-s42\"", "\"els\\u0000x\"", True, "contract"),
        ("score semantics", "\"uncalibrated_synthetic_probability\"", "\"calibrated_probability\"", True, "contract"),
        ("score rounding", "\"floor(probability * 100 + 0.5)\"", "\"round(probability * 100)\"", True, "contract"),
        ("integrity purpose", "\"accidental_corruption_not_authenticity\"", "\"authenticity\"", True, "contract"),
        ("integrity algorithm", "\"algorithm\": \"sha256\"", "\"algorithm\": \"sha512\"", True, "contract"),
        ("escaped label text", "\"Login attempts in 2 minutes\"",
         "\"Login attempts in 2 minutes \\u00e9\\u4e2d\\ud83d\\ude00 \\\"q\\\" \\\\ \\/ \\u0001\\u001f\\u007f\"", True, "ok"),
        ("extra member", "\"seed\": 42,", "\"seed\": 42,\n  \"notes\": \"line\\nbreak\\ttab\",", True, "ok"),
        ("seed as float", "\"seed\": 42,", "\"seed\": 42.0,", True, "ok"),
        ("seed with exponent", "\"seed\": 42,", "\"seed\": 4.2E+1,", True, "ok"),
        ("seed as negative zero", "\"seed\": 42,", "\"seed\": -0,", True, "ok"),
        ("seed beyond 64 bits", "\"seed\": 42,", "\"seed\": 123456789012345678901234567890,", True, "ok"),
        ("byte order mark", "{\n  \"schema_version\"", "\ufeff{\n  \"schema_version\"", True, "ok"),
        ("coefficient changed without a new digest", "-0.4149670520830446", "-0.4149670520830447", False, "integrity"),
        ("uppercase digest", digest, digest.upper(), False, "contract"),
        ("repeated key", "\"seed\": 42,", "\"seed\": 42,\n  \"seed\": 42,", True, "json"),
        ("truncated", "\n}\n", "\n", True, "json"),
        ("comment", "\"seed\": 42,", "\"seed\": 42, // seed", True, "json"),
    ]
    cases = []
    for name, find, replace, resign, expected in mutations:
        if text.count(find) != 1:
            raise SystemExit(f"mutation {name!r}: expected exactly one match")
        mutated = text.replace(find, replace)
        new_digest = None
        try:
            parsed = strict_loads(mutated.lstrip("\ufeff"))
        except ValueError:
            parsed = None
        if resign and isinstance(parsed, dict):
            try:
                payload = {key: value for key, value in parsed.items() if key != "artifact_integrity"}
                new_digest = hashlib.sha256(canonical(payload).encode()).hexdigest()
            except ValueError:
                new_digest = None
        if new_digest is not None:
            mutated = mutated.replace(digest, new_digest)
        try:
            validate_artifact(strict_json(mutated.encode()))
            python = "accepts"
        except Exception:  # The runtime refuses these through several exception types.
            python = "rejects"
        # The C loader is stricter only where it checks the declared semantics it implements.
        if (expected == "ok") != (python == "accepts") and name not in C_STRICTER:
            raise SystemExit(f"mutation {name!r}: C expects {expected} but Python {python}")
        cases.append({"name": name, "find": find, "replace": replace, "digest": new_digest,
                      "expected": expected, "python": python})
    return cases


CANONICAL_INPUTS = [
    '{"b": 1, "a": [1, 2.5, -0, -0.0, 1e5, 1E-7, 123.0, 0.1, 1e16, 1e15, 12345678901234567890, true, false, null]}',
    '{"z": 0, "a": 0, "\\u00e9": 0, "A": 0, "\\ud83d\\ude00": 0, "\\uff00": 0, "aa": 0, "": 0}',
    '"a\\"b\\\\c\\/d\\b\\f\\n\\r\\t\\u0001\\u001f\\u007f\\u2028\\u00e9"',
    '{"a": {}, "b": [], "c": [{}], "d": {"y": [[]], "x": {"k": "v"}}}',
    '[5e-324, 2.2250738585072014e-308, 1.7976931348623157e308, 9007199254740993, 9007199254740993.0]',
    '[0.30000000000000004, 100.0, 1e22, 1e21, 1.2345678901234568e20, 1e-4, 1.5e-4, 1e-5, 9999999999999998.0]',
    '[-1.5, -1e-7, -123456.789, 0.5, 2.5e-310, 1e300, 4.35, 0.000123456789, 1234567890123456.7]',
    '"\\u0000 nul and \\u0080 C1"',
    '  {"nested": {"deeper": {"deepest": [1, {"k": [true]}]}}}  ',
]


def canonical_cases():
    return [{"input": text, "canonical": canonical(strict_loads(text))} for text in CANONICAL_INPUTS]


def repr_cases():
    values = [0.0, -0.0, 1.0, -1.0, 0.1, 0.5, 1e16, 1e15, 1e-4, 1e-5, 5e-324, 2.2250738585072014e-308,
              1.7976931348623157e308, 9007199254740992.0, 9007199254740993.0, 0.30000000000000004, 123.456,
              1e22, 1e23, 4.35, 2.675, 1e-7, 0.001, 12345678.9]
    values += [math.ldexp(1.0, exponent) for exponent in range(-1074, 1024)]
    rng = random.Random(SEED)
    while len(values) < 2098 + 24 + 400:
        bits = rng.getrandbits(64)
        value = struct.unpack("<d", struct.pack("<Q", bits))[0]
        if math.isfinite(value):
            values.append(value)
        values.append(rng.random() * 10 ** rng.randint(-6, 20))
        values.append(rng.randint(1, 10 ** rng.randint(1, 17)) / 10 ** rng.randint(0, 12))
    cases = []
    for value in values:
        bits = struct.unpack("<Q", struct.pack("<d", value))[0]
        cases.append([f"{bits:016x}", repr(value)])
    return cases


def sha256_cases():
    """Digests of a repeating alphabet, around every block and padding boundary."""
    lengths = [0, 1, 3, 31, 55, 56, 57, 63, 64, 65, 111, 119, 120, 127, 128, 129, 1000, 4096, 65537]
    text = "abcdefghijklmnopqrstuvwxyz"
    return [[length, hashlib.sha256((text * (length // 26 + 1))[:length].encode()).hexdigest()] for length in lengths]


def build():
    text = MODEL_PATH.read_text(encoding="utf-8")
    model = validate_artifact(strict_json(text.encode()))
    feature_cases = [{"name": name, "input": source, "expected": expected_for(model, source)}
                     for name, source in feature_inputs()]
    golden = {
        "format": "kor-native-golden-v1",
        "generator": "native/tools/make_golden.py",
        "model_file": "models/demo_model.json",
        "model_sha256": hashlib.sha256(MODEL_PATH.read_bytes()).hexdigest(),
        "model_version": model["model_version"],
        "tolerance": TOLERANCE,
        "feature_cases": feature_cases,
        "model_cases": model_cases(text, model),
        "canonical_cases": canonical_cases(),
        "repr_cases": repr_cases(),
        "sha256_cases": sha256_cases(),
    }
    return dump(golden)


def dump(golden):
    """One list item per line keeps diffs readable and the file well inside the C reader's 512 KiB limit."""
    lines = ["{"]
    items = list(golden.items())
    for index, (key, value) in enumerate(items):
        comma = "," if index + 1 < len(items) else ""
        if isinstance(value, list):
            lines.append(f" {json.dumps(key)}: [")
            lines.extend("  " + json.dumps(item, allow_nan=False) + ("," if position + 1 < len(value) else "")
                         for position, item in enumerate(value))
            lines.append(" ]" + comma)
        else:
            lines.append(f" {json.dumps(key)}: {json.dumps(value, allow_nan=False)}{comma}")
    lines.append("}")
    content = "\n".join(lines) + "\n"
    if len(content.encode()) > 400 * 1024:
        raise SystemExit("golden vectors grew past 400 KiB, which leaves too little room under the C reader's limit")
    return content


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check", action="store_true", help="fail if the committed file differs")
    args = parser.parse_args()
    content = build()
    if args.check:
        if not OUTPUT.is_file() or OUTPUT.read_text(encoding="utf-8") != content:
            print(f"{OUTPUT.relative_to(ROOT)} is out of date: run python native/tools/make_golden.py",
                  file=sys.stderr)
            return 1
        print(f"{OUTPUT.relative_to(ROOT)} matches the Python reference")
        return 0
    OUTPUT.write_text(content, encoding="utf-8")
    print(f"wrote {OUTPUT.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
