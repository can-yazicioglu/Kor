#!/usr/bin/env python3
"""Build native/tests/golden_vectors.json from the Python reference implementation.

The C tests compare the library with these vectors. Expected scores come from
predict_portable() and validate_artifact() in src/models/core.py, calibrated
scores, policy actions and policy checks from apply_calibration(),
policy_action() and validate_policy() in src/models/calibrate_reliability.py,
model and policy files are read with the runtime's strict_json(), and
canonical text and float formatting come from Python's own json module and
repr().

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

from src.models.calibrate_reliability import (  # noqa: E402
    apply_calibration, policy_action, policy_digest, validate_policy)
from src.models.core import FEATURES, predict_portable, validate_artifact  # noqa: E402
from src.runtime.service import strict_json  # noqa: E402

MODEL_PATH = ROOT / "models" / "demo_model.json"
POLICY_PATH = ROOT / "models" / "reliability_policy.json"
PARITY_PATH = ROOT / "outputs" / "parity_cases.json"
CSV_PATHS = (ROOT / "data" / "mvp_synthetic_logins.csv", ROOT / "data" / "mvp_synthetic_logins_v2.csv")
OUTPUT = ROOT / "native" / "tests" / "golden_vectors.json"
SEED = 20261128
# The probability may differ by 1e-12, each contribution by 1e-12 times the larger of 1 and its size,
# and the calibrated probability by 1e-12.
TOLERANCE = {"probability_absolute": 1e-12, "contribution_scaled": 1e-12, "calibrated_absolute": 1e-12}
CATEGORICAL = ("network_familiarity", "asn_category")
# Declared semantics that app/model-adapter.js and the C loader check but validate_artifact() does not,
# and a model_version holding a NUL character, which a C string cannot return.
C_STRICTER = {"score semantics", "score rounding", "integrity purpose", "model version with NUL"}
# RuntimeService reads at most this many bytes of the policy file.
POLICY_LIMIT = 512 * 1024
# A policy_version holding a NUL character, which a C string cannot return.
POLICY_C_STRICTER = {"policy version with NUL"}
# Raw probabilities that every accepted policy edit calibrates.
POLICY_PROBES = (0.0, 0.05, 0.5, 0.95, 1.0)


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


def calibrated_values(policy, probability):
    """apply_calibration() as [calibrated probability, calibrated score], or [None, None] where it refuses."""
    result = apply_calibration(policy, probability)
    return [result["probability"], result["risk_score"]] if result else [None, None]


def score_boundaries(policy):
    """Neighbouring raw probabilities on both sides of each step of the calibrated score, found by bisection."""
    def score(bits):
        return calibrated_values(policy, struct.unpack("<d", struct.pack("<q", bits))[0])[1]

    values = []
    for target in range(1, 101):
        low, high = (struct.unpack("<q", struct.pack("<d", value))[0] for value in (0.0, 1.0))
        if not score(low) < target <= score(high):
            raise SystemExit(f"no calibrated score step to {target}")
        while high - low > 1:
            middle = (low + high) // 2
            if score(middle) >= target:
                high = middle
            else:
                low = middle
        values += [struct.unpack("<d", struct.pack("<q", bits))[0] for bits in (low, high)]
    return values


def calibration_cases(policy, feature_cases):
    """[raw probability, calibrated probability, calibrated score] for the committed policy."""
    calibration = policy["calibration"]
    values = [0.0, -0.0, 1.0, 5e-324, 1e-300, 1e-13, math.nextafter(1e-12, 0), 1e-12, math.nextafter(1e-12, 1),
              1e-11, 1e-6, 0.001, 0.1, 0.25, 0.5, 0.75, 0.9, 0.999, math.nextafter(1 - 1e-12, 0), 1 - 1e-12,
              math.nextafter(1 - 1e-12, 1), math.nextafter(1.0, 0)]
    # Outside 0 to 1, where apply_calibration() returns None.
    values += [-5e-324, -1e-300, -0.5, math.nextafter(1.0, 2), 1.5, 1e300]
    # The middle of every calibrated score, found by inverting the fitted sigmoid.
    for score in range(101):
        target = min(max(score / 100, 0.002), 0.998)
        raw_logit = (math.log(target / (1 - target)) - calibration["intercept"]) / calibration["slope"]
        value = 1 / (1 + math.exp(-raw_logit))
        if calibrated_values(policy, value)[1] != score:
            raise SystemExit(f"calibration case for score {score} missed its score")
        values.append(value)
    # Where floor(100 * p + 0.5) steps, so that any other rounding shows.
    values += score_boundaries(policy)
    # Every probability the scored feature cases give, then random ones, plain, tiny and close to one.
    values += sorted({case["expected"]["probability"] for case in feature_cases if isinstance(case["expected"], dict)})
    rng = random.Random(SEED)
    for _ in range(40):
        values += [rng.random(), 10 ** -rng.uniform(0, 15), 1 - 10 ** -rng.uniform(0, 15)]
    return [[value, *calibrated_values(policy, value)] for value in values]


def runtime_policy(text, model, model_digest):
    """The policy RuntimeService would use with this model and model file digest, or None."""
    body = text.encode()
    if len(body) > POLICY_LIMIT:
        return None
    try:
        policy = strict_json(body)
        validate_policy(policy, model)
        return policy if policy["base_model_sha256"] == model_digest else None
    except (ValueError, TypeError, KeyError):  # What RuntimeService catches, apart from OSError for the file.
        return None


def content_digest(text):
    """The artifact_integrity digest Python computes for the text, or None when it cannot compute one."""
    try:
        parsed = strict_loads(text.lstrip("﻿"))
        return policy_digest(parsed) if isinstance(parsed, dict) else None
    except (ValueError, TypeError, AttributeError):
        return None


def action_runs(policy):
    """policy_action() for scores 0 to 100, as [first score, action] wherever the action changes."""
    runs = []
    for score in range(101):
        action = policy_action(policy, score)
        if not runs or runs[-1][1] != action:
            runs.append([score, action])
    return runs


MFA_SELECTION = '"mfa": {\n      "feasible": false,\n      "score_threshold": null,'
REVIEW_SELECTION = '"review": {\n      "feasible": false,\n      "score_threshold": null,'


def selected(name, threshold, feasible="true"):
    """The start of selection[name] with the given JSON text for feasible and score_threshold."""
    return f'"{name}": {{\n      "feasible": {feasible},\n      "score_threshold": {threshold},'


def thresholds(mfa=None, review=None, mfa_selected=None, review_selected=None):
    """Edits that set thresholds, given as JSON text, and the selection entries that state them."""
    edits = []
    if mfa is not None:
        edits += [('"mfa": null,', f'"mfa": {mfa},'), (MFA_SELECTION, selected("mfa", mfa_selected or mfa))]
    if review is not None:
        edits += [('"review": null\n', f'"review": {review}\n'),
                  (REVIEW_SELECTION, selected("review", review_selected or review))]
    return edits


def policy_edits(digest):
    """(name, [(find, replace)], re-sign, expected C status) for the committed policy text."""
    version = '"policy_version": "els-reliability-v1-validation-only"'
    slope = '"slope": 0.7795499554212308'
    intercept = '"intercept": -2.05854084374347'
    epsilon = '"epsilon": 1e-12'
    salt = '"salt": "els-reliability-validation-partition-v1:"'
    training = '"training_data_sha256": "41383a34524cefb434a66608c74a6554bada4377968298c6d7b7a43e4168b625"'
    base = '"base_model_sha256": "a13373a72028088f455683d3d7bcfc2d38caee82006a7fa1448819657f160051"'
    manifest = '"base_manifest_sha256": "b336ed'

    def one(find, replace):
        return [(find, replace)]

    return [
        ("unchanged", [], True, "ok"),
        ("mfa and review thresholds", thresholds(mfa="20", review="60"), True, "ok"),
        ("mfa threshold only", thresholds(mfa="30"), True, "ok"),
        ("review threshold only", thresholds(review="70"), True, "ok"),
        ("equal thresholds", thresholds(mfa="50", review="50"), True, "ok"),
        ("lowest and highest thresholds", thresholds(mfa="0", review="100"), True, "ok"),
        ("threshold as negative zero", thresholds(mfa="-0", mfa_selected="0"), True, "ok"),
        ("selected threshold as float", thresholds(mfa="20", mfa_selected="20.0"), True, "ok"),
        ("selected threshold of one as true", thresholds(mfa="1", mfa_selected="true"), True, "ok"),
        ("selected threshold of zero as false", thresholds(mfa="0", review="0", review_selected="false"), True, "ok"),
        ("selected threshold left out", one(MFA_SELECTION, '"mfa": {\n      "feasible": false,'), True, "ok"),
        ("slope as integer", one(slope, '"slope": 1'), True, "ok"),
        ("steep slope", one(slope, '"slope": 100'), True, "ok"),
        ("huge slope", one(slope, '"slope": 1e308'), True, "ok"),
        ("intercept of zero", one(intercept, '"intercept": 0'), True, "ok"),
        ("epsilon spelled out", one(epsilon, '"epsilon": 0.000000000001'), True, "ok"),
        ("epsilon with capital exponent", one(epsilon, '"epsilon": 1.0E-12'), True, "ok"),
        ("policy version of 120 characters", one(version, f'"policy_version": "{"v" * 120}"'), True, "ok"),
        ("policy version of 120 accented characters", one(version, f'"policy_version": "{"é" * 120}"'), True, "ok"),
        ("policy version with no-break space", one(version, '"policy_version": "\\u00a0els"'), True, "ok"),
        ("extra member", one('"schema_version"', '"notes": "line\\nbreak",\n  "schema_version"'), True, "ok"),
        ("escaped text", one(salt, '"salt": "\\u00e9\\u4e2d\\ud83d\\ude00 \\"q\\" \\\\ \\/ \\u0001\\u001f\\u007f"'),
         True, "ok"),
        ("count beyond 64 bits", one('"total_selection_sessions": 375',
                                     '"total_selection_sessions": 123456789012345678901234567890'), True, "ok"),
        ("count as negative zero", one('"rows": 1032,', '"rows": -0,'), True, "ok"),
        ("byte order mark", one('{\n  "schema_version"', '﻿{\n  "schema_version"'), True, "ok"),
        ("policy version with NUL", one(version, '"policy_version": "els\\u0000x"'), True, "contract"),
        ("other schema", one('"els-reliability-policy-v1"', '"els-reliability-policy-v2"'), True, "contract"),
        ("empty policy version", one(version, '"policy_version": ""'), True, "contract"),
        ("blank policy version", one(version, '"policy_version": "\\u3000 \\t"'), True, "contract"),
        ("policy version of 121 characters", one(version, f'"policy_version": "{"v" * 121}"'), True, "contract"),
        ("policy version as number", one(version, '"policy_version": 7'), True, "contract"),
        ("blank model version", one('"model_version": "els-lr-41383a34524c-s42"', '"model_version": "\\u2028"'),
         True, "contract"),
        ("base model digest in capitals", one(base, base.replace("a13373a", "A13373A")), True, "contract"),
        ("training data digest too short", one(training, training[:-2] + '"'), True, "contract"),
        ("manifest digest not hexadecimal", one(manifest, '"base_manifest_sha256": "g336ed'), True, "contract"),
        ("other calibration method", one('"sigmoid_logit"', '"platt"'), True, "contract"),
        ("other epsilon", one(epsilon, '"epsilon": 1e-11'), True, "contract"),
        ("epsilon as string", one(epsilon, '"epsilon": "1e-12"'), True, "contract"),
        ("zero slope", one(slope, '"slope": 0'), True, "contract"),
        ("negative slope", one(slope, '"slope": -0.7795499554212308'), True, "contract"),
        ("slope as boolean", one(slope, '"slope": true'), True, "contract"),
        ("slope overflow", one(slope, '"slope": 1e400'), True, "contract"),
        ("intercept overflow", one(intercept, '"intercept": -1e400'), True, "contract"),
        ("intercept as null", one(intercept, '"intercept": null'), True, "contract"),
        ("calibration left out", one('"calibration": {', '"calibration_v0": {'), True, "contract"),
        ("threshold as float", thresholds(mfa="20.0", mfa_selected="20"), True, "contract"),
        ("threshold as boolean", thresholds(mfa="true", mfa_selected="1"), True, "contract"),
        ("threshold above 100", thresholds(mfa="101"), True, "contract"),
        ("negative threshold", thresholds(mfa="-1"), True, "contract"),
        ("threshold as string", thresholds(mfa='"20"'), True, "contract"),
        ("review below mfa", thresholds(mfa="60", review="20"), True, "contract"),
        ("extra threshold", one('"review": null\n', '"review": null,\n    "block": null\n'), True, "contract"),
        ("review threshold left out", one('"mfa": null,\n    "review": null\n', '"mfa": null\n'), True, "contract"),
        ("thresholds as list", one('"thresholds": {\n    "mfa": null,\n    "review": null\n  }',
                                   '"thresholds": ["mfa", "review"]'), True, "contract"),
        ("feasible as string", one(MFA_SELECTION, MFA_SELECTION.replace("false", '"false"')), True, "contract"),
        ("feasible without a threshold", one(MFA_SELECTION, selected("mfa", "null")), True, "contract"),
        ("threshold not feasible", [('"mfa": null,', '"mfa": 20,'), (MFA_SELECTION, selected("mfa", "20", "false"))],
         True, "contract"),
        ("selected threshold without a threshold", one(MFA_SELECTION, selected("mfa", "20", "false")), True,
         "contract"),
        ("selected threshold differs", thresholds(mfa="20", mfa_selected="21"), True, "contract"),
        ("selected threshold as string", thresholds(mfa="20", mfa_selected='"20"'), True, "contract"),
        ("selected threshold null", thresholds(mfa="20", mfa_selected="null"), True, "contract"),
        ("selection entry left out", one(MFA_SELECTION, MFA_SELECTION.replace('"mfa"', '"mfa_v0"')), True,
         "contract"),
        ("other missing policy", one('"missing_policy": "abstain"', '"missing_policy": "zero"'), True, "contract"),
        ("other unavailable threshold policy", one('"missing_mfa_requires_review"', '"monitor"'), True, "contract"),
        ("other score semantics", one('"calibrated_on_synthetic_validation_only"', '"calibrated_probability"'),
         True, "contract"),
        ("other selection unit", one('"session_max_integer"', '"event"'), True, "contract"),
        ("other integrity algorithm", one('"algorithm": "sha256"', '"algorithm": "sha512"'), True, "contract"),
        ("other canonicalization", one('"python_json_sort_keys_utf8_excluding_artifact_integrity"', '"none"'),
         True, "contract"),
        ("other integrity purpose", one('"accidental_corruption_not_authenticity"', '"authenticity"'), True,
         "contract"),
        ("digest in capitals", one(digest, digest.upper()), False, "contract"),
        ("integrity left out", one('"artifact_integrity": {', '"integrity": {'), False, "contract"),
        ("number Python cannot write", one('"rows": 1032,', '"rows": 1e400,'), True, "contract"),
        ("slope changed without a new digest", one(slope, '"slope": 0.78'), False, "integrity"),
        ("text changed without a new digest", one(salt, '"salt": "els-reliability-validation-partition-v2:"'),
         False, "integrity"),
        ("other model version", one('"model_version": "els-lr-41383a34524c-s42"',
                                    '"model_version": "els-lr-41383a34524c-s43"'), True, "policy_model"),
        ("other training data", one(training, training.replace('"41383a', '"51383a')), True, "policy_model"),
        ("other model file", one(base, base.replace('"a13373a', '"b13373a')), True, "policy_model"),
        ("lone surrogate", one(salt, '"salt": "\\ud800"'), True, "json"),
        ("NaN slope", one(slope, '"slope": NaN'), True, "json"),
        ("repeated key", one('"missing_policy": "abstain",',
                             '"missing_policy": "abstain",\n  "missing_policy": "abstain",'), True, "json"),
        ("truncated", one("\n}\n", "\n"), True, "json"),
        ("comment", one('"missing_policy": "abstain",', '"missing_policy": "abstain", // abstain'), True, "json"),
    ]


def policy_cases(text, model, model_digest):
    digest = strict_loads(text)["artifact_integrity"]["digest"]
    cases = []
    for name, edits, resign, expected in policy_edits(digest):
        mutated = text
        for find, replace in edits:
            if mutated.count(find) != 1:
                raise SystemExit(f"policy edit {name!r}: expected exactly one match for {find!r}")
            mutated = mutated.replace(find, replace)
        new_digest = content_digest(mutated) if resign else None
        if new_digest is not None:
            mutated = mutated.replace(digest, new_digest)
        policy = runtime_policy(mutated, model, model_digest)
        python = "accepts" if policy is not None else "rejects"
        if (expected == "ok") != (policy is not None) and name not in POLICY_C_STRICTER:
            raise SystemExit(f"policy edit {name!r}: C expects {expected} but Python {python}")
        if expected == "integrity":
            fresh = content_digest(mutated)
            if fresh is None or runtime_policy(mutated.replace(digest, fresh), model, model_digest) is None:
                raise SystemExit(f"policy edit {name!r}: only its digest should be wrong")
        if expected == "policy_model":
            try:
                validate_policy(strict_json(mutated.encode()))
            except Exception:  # noqa: BLE001
                raise SystemExit(f"policy edit {name!r}: only its model binding should be wrong") from None
        case = {"name": name, "edits": [list(edit) for edit in edits], "digest": new_digest, "expected": expected,
                "python": python}
        if expected == "ok":
            case["version"] = policy["policy_version"]
            case["actions"] = action_runs(policy)
            case["calibrated"] = [[value, *calibrated_values(policy, value)] for value in POLICY_PROBES]
        cases.append(case)
    return cases


def binding_cases(model_text, model, policy_text):
    """Model edits that load, with whether the committed policy, made for the original file, still applies."""
    digest = model["artifact_integrity"]["digest"]
    training = '"training_data_sha256": "41383a34524cefb434a66608c74a6554bada4377968298c6d7b7a43e4168b625"'
    mutations = [
        ("unchanged model", '"seed": 42,', '"seed": 42,', True, "ok"),
        ("other model version", '"els-lr-41383a34524c-s42"', '"els-lr-41383a34524c-s43"', True, "policy_model"),
        ("other training data", training, training.replace('"41383a', '"51383a'), True, "policy_model"),
        ("training data digest in capitals", training, training.replace('"41383a', '"41383A'), True, "policy_model"),
        ("training data digest left out", '"training_data_sha256": ', '"training_data": ', True, "policy_model"),
        ("extra member", '"seed": 42,', '"seed": 42,\n  "notes": "x",', True, "policy_model"),
        ("byte order mark", '{\n  "schema_version"', '﻿{\n  "schema_version"', True, "policy_model"),
    ]
    cases = []
    for name, find, replace, resign, expected in mutations:
        if model_text.count(find) != 1:
            raise SystemExit(f"binding edit {name!r}: expected exactly one match")
        mutated = model_text.replace(find, replace)
        parsed = strict_loads(mutated.lstrip("﻿"))
        payload = {key: value for key, value in parsed.items() if key != "artifact_integrity"}
        new_digest = hashlib.sha256(canonical(payload).encode()).hexdigest() if resign else None
        if new_digest is not None:
            mutated = mutated.replace(digest, new_digest)
        edited = validate_artifact(strict_json(mutated.encode()))
        policy = runtime_policy(policy_text, edited, hashlib.sha256(mutated.encode()).hexdigest())
        if (expected == "ok") != (policy is not None):
            raise SystemExit(f"binding edit {name!r}: C expects {expected} but Python disagrees")
        cases.append({"name": name, "find": find, "replace": replace, "digest": new_digest, "expected": expected,
                      "python": "accepts" if policy is not None else "rejects"})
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
    # Next to powers of ten, where the 15-digit rounding can carry into the next power, and next to the smallest
    # normal value, where the shortest digits of a subnormal value need a search of their own.
    for exponent in range(-7, 23):
        power = float(f"1e{exponent}")
        values += [math.nextafter(power, 0.0), math.nextafter(power, math.inf)]
    values += [math.nextafter(sys.float_info.min, 0.0), math.nextafter(sys.float_info.min, 1.0)]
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
    model_digest = hashlib.sha256(MODEL_PATH.read_bytes()).hexdigest()
    policy_text = POLICY_PATH.read_text(encoding="utf-8")
    policy = runtime_policy(policy_text, model, model_digest)
    if policy is None:
        raise SystemExit("the runtime refuses models/reliability_policy.json for models/demo_model.json")
    feature_cases = [{"name": name, "input": source, "expected": expected_for(model, source)}
                     for name, source in feature_inputs()]
    golden = {
        "format": "kor-native-golden-v1",
        "generator": "native/tools/make_golden.py",
        "model_file": "models/demo_model.json",
        "model_sha256": model_digest,
        "model_version": model["model_version"],
        "policy_file": "models/reliability_policy.json",
        "policy_sha256": hashlib.sha256(POLICY_PATH.read_bytes()).hexdigest(),
        "policy_version": policy["policy_version"],
        "tolerance": TOLERANCE,
        "feature_cases": feature_cases,
        "model_cases": model_cases(text, model),
        "calibration_cases": calibration_cases(policy, feature_cases),
        "policy_cases": policy_cases(policy_text, model, model_digest),
        "binding_cases": binding_cases(text, model, policy_text),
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
