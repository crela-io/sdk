"""Gemeinsame Testfälle aller Crela-Lizenz-SDKs (shared/license.vectors.json, shared/age-signal.vectors.json).

Gleicher Ablauf wie "gemeinsame Testfälle" in packages/sdk-node/src/index.test.ts: env None heißt
Variable nicht gesetzt, cache None heißt keine Datei, Dev-Modus aus, Geräte-ID aus den Testfällen.
"""

import json
import os
import tempfile
import unittest
from pathlib import Path

from crela_license import AGE_BRACKETS, LicenseError, LicenseVerifier, age_signal

PACKAGE_ROOT = Path(__file__).resolve().parent.parent
SHARED = PACKAGE_ROOT / ".." / ".." / "shared"
TEST_MARKER = "CRELA_SDKv2_" + "A" * 43


def load_shared(name):
    with open(SHARED / name, encoding="utf-8") as f:
        return json.load(f)


class SharedLicenseVectorsTest(unittest.TestCase):
    vectors = load_shared("license.vectors.json")

    def setUp(self):
        self._saved = {k: os.environ.get(k) for k in ("CRELA_LICENSE_JWT", "CRELA_DEV_MODE")}
        os.environ.pop("CRELA_DEV_MODE", None)

    def tearDown(self):
        for key, value in self._saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value

    def test_all_cases_are_present(self):
        self.assertEqual(len(self.vectors["cases"]), 34)
        expected = set(self.vectors["codes"]) | {"ok"}
        self.assertTrue({c["expect"] for c in self.vectors["cases"]} <= expected)

    def test_cases(self):
        v = self.vectors
        for case in v["cases"]:
            with self.subTest(case=case["id"]):
                with tempfile.TemporaryDirectory(prefix="crela-license-vectors-") as tmp:
                    cache_path = os.path.join(tmp, v["tool"] + ".jwt")
                    if case["cache"] is not None:
                        with open(cache_path, "w", encoding="utf-8", newline="") as f:
                            f.write(case["cache"])
                    if case["env"] is None:
                        os.environ.pop("CRELA_LICENSE_JWT", None)
                    else:
                        os.environ["CRELA_LICENSE_JWT"] = case["env"]
                    verifier = LicenseVerifier(
                        v["tool"],
                        TEST_MARKER,
                        pubkey_hex=v["pubkey_hex"],
                        cache_path=cache_path,
                        device_fp=v["device_fp"],
                    )
                    claims = None
                    try:
                        claims = verifier.verify()
                        result = "ok"
                    except LicenseError as e:
                        result = e.code
                    self.assertEqual(result, case["expect"])
                    if "claims" in case:
                        self.assertFalse(claims.is_dev)
                        got = {k: getattr(claims, k) for k in ("sub", "tool", "fp", "iat", "exp", "grace")}
                        self.assertEqual(got, case["claims"])


class SharedAgeSignalVectorsTest(unittest.TestCase):
    vectors = load_shared("age-signal.vectors.json")

    def test_returns_the_bracket_the_launcher_sets(self):
        self.assertEqual(list(AGE_BRACKETS), self.vectors["brackets"])
        for bracket in AGE_BRACKETS:
            with self.subTest(bracket=bracket):
                self.assertEqual(age_signal({self.vectors["env"]: bracket}), bracket)

    def test_returns_none_without_signal(self):
        self.assertIsNone(age_signal({self.vectors["env"]: self.vectors["none"]}))
        self.assertIsNone(age_signal({}))
        self.assertIsNone(age_signal({self.vectors["env"]: "21"}))

    def test_reads_the_process_environment_by_default(self):
        name = self.vectors["env"]
        saved = os.environ.get(name)
        os.environ[name] = "13-15"
        try:
            self.assertEqual(age_signal(), "13-15")
        finally:
            if saved is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = saved


if __name__ == "__main__":
    unittest.main()
