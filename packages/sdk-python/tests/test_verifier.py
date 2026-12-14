"""Öffentliche Schnittstelle über die gemeinsamen Testfälle hinaus: Konstruktor, Claims, Dev-Modus,
Cache-Pfad, Maschinen-ID und Exit-Codes."""

import os
import subprocess
import sys
import tempfile
import unittest
import uuid
from pathlib import Path

import crela_license
from crela_license import (
    CRELA_SDK_MARKER_PREFIX,
    PRODUCTION_PUBKEY_HEX,
    LicenseClaims,
    LicenseError,
    LicenseVerifier,
    _claims_from_payload,
    _extract_platform_uuid,
    _read_machine_id_file,
    device_fingerprint,
)

from .test_vectors import PACKAGE_ROOT, TEST_MARKER, load_shared

VECTORS = load_shared("license.vectors.json")
VALID_TOKEN = next(c["env"] for c in VECTORS["cases"] if c["id"] == "valid")
CLAIM_KEYS = '"sub":"s","tool":"t","fp":"f"'


def payload(extra):
    return ("{" + CLAIM_KEYS + extra + "}").encode("utf-8")


def code_of(fn):
    try:
        fn()
    except LicenseError as e:
        return e.code
    return "ok"


class EnvIsolation(unittest.TestCase):
    names = ("CRELA_LICENSE_JWT", "CRELA_DEV_MODE", "LOCALAPPDATA", "XDG_DATA_HOME", "HOME")

    def setUp(self):
        self._saved = {k: os.environ.get(k) for k in self.names}
        os.environ.pop("CRELA_LICENSE_JWT", None)
        os.environ.pop("CRELA_DEV_MODE", None)

    def tearDown(self):
        for key, value in self._saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value

    def vector_verifier(self, **kwargs):
        options = dict(pubkey_hex=VECTORS["pubkey_hex"], device_fp=VECTORS["device_fp"])
        options.update(kwargs)
        return LicenseVerifier(VECTORS["tool"], TEST_MARKER, **options)


class ConstructorTest(unittest.TestCase):
    def test_marker_must_start_with_prefix(self):
        self.assertEqual(CRELA_SDK_MARKER_PREFIX, "CRELA_SDKv2_")
        for marker in ("", "CRELA_SDKv1_abc", "crela_sdkv2_abc", None):
            with self.subTest(marker=marker):
                self.assertEqual(code_of(lambda: LicenseVerifier("my-tool", marker)), "INVALID_MARKER")

    def test_tool_slug_is_required(self):
        self.assertEqual(code_of(lambda: LicenseVerifier("", TEST_MARKER)), "MISSING_CLAIM")

    def test_malformed_pubkey_is_rejected(self):
        not_on_curve = "ed" + "ff" * 30 + "7f"  # y = p, also nicht kleiner als p
        for pubkey in ("", "zz" * 32, "ab" * 31, "ab" * 33, not_on_curve):
            with self.subTest(pubkey=pubkey):
                self.assertEqual(
                    code_of(lambda: LicenseVerifier("my-tool", TEST_MARKER, pubkey_hex=pubkey)), "INVALID_PUBKEY"
                )

    def test_production_key_is_the_default(self):
        self.assertEqual(PRODUCTION_PUBKEY_HEX, "c6c37639c659cb9168d6af510d9696d141d980c5145212232f800b21a8210231")
        os.environ["CRELA_LICENSE_JWT"] = VALID_TOKEN
        try:
            verifier = LicenseVerifier(VECTORS["tool"], TEST_MARKER, device_fp=VECTORS["device_fp"])
            self.assertEqual(code_of(verifier.verify), "INVALID_SIGNATURE")
        finally:
            os.environ.pop("CRELA_LICENSE_JWT", None)

    def test_version_matches_the_other_sdks(self):
        self.assertEqual(crela_license.__version__, "1.2.0")


class ClaimsTest(unittest.TestCase):
    def test_exp_must_be_a_non_negative_integer(self):
        for exp in ('"exp":true', '"exp":1.0', '"exp":1e3', '"exp":-1', '"exp":null', '"exp":"1"', '"exp":[1]'):
            with self.subTest(exp=exp):
                self.assertEqual(code_of(lambda: _claims_from_payload(payload("," + exp))), "MISSING_CLAIM")

    def test_huge_exp_is_accepted(self):
        claims = _claims_from_payload(payload(',"exp":123456789012345678901234567890'))
        self.assertEqual(claims.exp, 123456789012345678901234567890)

    def test_iat_and_grace_with_wrong_type_count_as_zero(self):
        claims = _claims_from_payload(payload(',"exp":5,"iat":true,"grace":2.5'))
        self.assertEqual((claims.iat, claims.grace, claims.exp), (0, 0, 5))
        claims = _claims_from_payload(payload(',"exp":5,"iat":-3,"grace":7'))
        self.assertEqual((claims.iat, claims.grace), (0, 7))

    def test_strings_must_be_non_empty(self):
        for raw in (b'{"sub":"","tool":"t","fp":"f","exp":1}', b'{"sub":"s","tool":1,"fp":"f","exp":1}'):
            with self.subTest(raw=raw):
                self.assertEqual(code_of(lambda: _claims_from_payload(raw)), "MISSING_CLAIM")

    def test_payload_must_be_a_json_object(self):
        for raw in (b"null", b"[]", b'"x"', b"42", b"not json", b"\xff\xfe", b'{"exp":NaN}', b"[" * 100000):
            with self.subTest(raw=raw[:12]):
                self.assertEqual(code_of(lambda: _claims_from_payload(raw)), "INVALID_JWT_FORMAT")

    def test_claims_are_a_frozen_dataclass(self):
        claims = _claims_from_payload(payload(',"exp":5'))
        self.assertEqual(claims, LicenseClaims(sub="s", tool="t", fp="f", iat=0, exp=5, grace=0, is_dev=False))
        with self.assertRaises(AttributeError):
            claims.exp = 6


class DevModeTest(EnvIsolation):
    def test_dev_mode_is_off_by_default(self):
        os.environ["CRELA_DEV_MODE"] = "1"
        with tempfile.TemporaryDirectory(prefix="crela-license-dev-") as tmp:
            verifier = self.vector_verifier(cache_path=os.path.join(tmp, "none.jwt"))
            self.assertEqual(code_of(verifier.verify), "NOT_LAUNCHED_FROM_CRELA")

    def test_dev_mode_needs_explicit_opt_in(self):
        os.environ["CRELA_DEV_MODE"] = "1"
        claims = self.vector_verifier(allow_dev_mode=True).verify()
        self.assertTrue(claims.is_dev)
        self.assertEqual((claims.sub, claims.tool, claims.fp), ("dev-mode", VECTORS["tool"], "dev-fingerprint"))
        self.assertEqual(claims.exp - claims.iat, 86400)

    def test_dev_mode_only_with_value_one(self):
        os.environ["CRELA_DEV_MODE"] = "true"
        os.environ["CRELA_LICENSE_JWT"] = VALID_TOKEN
        self.assertFalse(self.vector_verifier(allow_dev_mode=True).verify().is_dev)


class DefaultCachePathTest(EnvIsolation):
    def write_token(self, directory):
        target = Path(directory) / "crela" / "licenses"
        target.mkdir(parents=True)
        (target / (VECTORS["tool"] + ".jwt")).write_text(VALID_TOKEN + "\n", encoding="utf-8")

    def assert_reads_default_cache(self):
        self.assertEqual(self.vector_verifier().verify().sub, "license-vector-1")

    @unittest.skipUnless(sys.platform == "win32", "Windows")
    def test_windows_uses_localappdata(self):
        with tempfile.TemporaryDirectory(prefix="crela-license-cache-") as tmp:
            os.environ["LOCALAPPDATA"] = tmp
            self.write_token(tmp)
            self.assert_reads_default_cache()

    @unittest.skipUnless(sys.platform == "darwin", "macOS")
    def test_macos_uses_application_support(self):
        with tempfile.TemporaryDirectory(prefix="crela-license-cache-") as tmp:
            os.environ["HOME"] = tmp
            self.write_token(os.path.join(tmp, "Library", "Application Support"))
            self.assert_reads_default_cache()

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux")
    def test_linux_uses_xdg_data_home(self):
        with tempfile.TemporaryDirectory(prefix="crela-license-cache-") as tmp:
            os.environ["XDG_DATA_HOME"] = tmp
            self.write_token(tmp)
            self.assert_reads_default_cache()

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux")
    def test_linux_ignores_relative_xdg_data_home(self):
        with tempfile.TemporaryDirectory(prefix="crela-license-cache-") as tmp:
            os.environ["HOME"] = tmp
            os.environ["XDG_DATA_HOME"] = "relative/path"
            self.write_token(os.path.join(tmp, ".local", "share"))
            self.assert_reads_default_cache()


class MachineIdTest(unittest.TestCase):
    def test_ioreg_output_is_parsed_like_machine_uid(self):
        text = '+-o J314sAP  <class IOPlatformExpertDevice>\n    {\n      "IOPlatformUUID" = "1A2B3C4D-0000-1111-2222-333344445555"\n    }\n'
        self.assertEqual(_extract_platform_uuid(text), "1A2B3C4D-0000-1111-2222-333344445555")
        self.assertIsNone(_extract_platform_uuid('"IOPlatformSerialNumber" = "X"\n'))

    def test_machine_id_file_falls_back_and_is_trimmed(self):
        with tempfile.TemporaryDirectory(prefix="crela-license-mid-") as tmp:
            first = os.path.join(tmp, "dbus-machine-id")
            second = os.path.join(tmp, "etc-machine-id")
            self.assertIsNone(_read_machine_id_file((first, second)))
            Path(second).write_text("  bbbb\n", encoding="utf-8")
            self.assertEqual(_read_machine_id_file((first, second)), "bbbb")
            Path(first).write_text("aaaa\n", encoding="utf-8")
            self.assertEqual(_read_machine_id_file((first, second)), "aaaa")

    @unittest.skipUnless(sys.platform == "win32", "Windows")
    def test_windows_returns_machine_guid(self):
        out = subprocess.run(
            ["reg", "query", r"HKLM\SOFTWARE\Microsoft\Cryptography", "/v", "MachineGuid", "/reg:64"],
            stdout=subprocess.PIPE,
            check=True,
        ).stdout.decode("utf-8", "replace")
        guid = next(line.split()[-1] for line in out.splitlines() if "MachineGuid" in line)
        self.assertEqual(device_fingerprint(), guid)

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux")
    def test_linux_returns_machine_id_or_empty(self):
        expected = _read_machine_id_file(("/var/lib/dbus/machine-id", "/etc/machine-id"))
        self.assertEqual(device_fingerprint(), expected or "")

    @unittest.skipUnless(sys.platform == "darwin", "macOS")
    def test_macos_returns_platform_uuid(self):
        out = subprocess.run(["ioreg", "-rd1", "-c", "IOPlatformExpertDevice"], stdout=subprocess.PIPE).stdout
        self.assertEqual(device_fingerprint(), _extract_platform_uuid(out.decode("utf-8", "replace")) or "")


class ExitCodeTest(unittest.TestCase):
    """verify_or_exit beendet den Prozess; deshalb läuft jeder Fall in einem eigenen Interpreter."""

    def run_python(self, code, env_token=None):
        env = {k: v for k, v in os.environ.items() if k not in ("CRELA_LICENSE_JWT", "CRELA_DEV_MODE")}
        if env_token is not None:
            env["CRELA_LICENSE_JWT"] = env_token
        return subprocess.run(
            [sys.executable, "-c", "import crela_license as c\n" + code],
            cwd=str(PACKAGE_ROOT),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=60,
        )

    def unused_slug(self):
        return "crela-sdk-python-test-" + uuid.uuid4().hex

    def test_bad_marker_exits_0xc2(self):
        result = self.run_python("c.verify_or_exit(%r, 'not-a-marker')" % self.unused_slug())
        self.assertEqual(result.returncode, 0xC2)
        self.assertIn(b"CRELA_SDKv2_", result.stderr)

    def test_missing_licence_exits_0xc1(self):
        result = self.run_python("c.verify_or_exit(%r, %r)" % (self.unused_slug(), TEST_MARKER))
        self.assertEqual(result.returncode, 0xC1)
        self.assertIn(b"Crela launcher", result.stderr)

    def test_bad_pubkey_exits_0xc1(self):
        result = self.run_python("c.verify_or_exit(%r, %r, pubkey_hex='zz')" % (self.unused_slug(), TEST_MARKER))
        self.assertEqual(result.returncode, 0xC1)

    def test_exit_works_without_stderr(self):
        # PyInstaller --windowed und pythonw setzen sys.stderr auf None.
        result = self.run_python("import sys\nsys.stderr = None\nc.verify_or_exit(%r, %r)" % (self.unused_slug(), TEST_MARKER))
        self.assertEqual(result.returncode, 0xC1)

    def test_valid_licence_returns_claims(self):
        code = "claims = c.LicenseVerifier(%r, %r, pubkey_hex=%r, device_fp=%r).verify_or_exit()\nprint(claims.sub)" % (
            VECTORS["tool"],
            TEST_MARKER,
            VECTORS["pubkey_hex"],
            VECTORS["device_fp"],
        )
        result = self.run_python(code, env_token=VALID_TOKEN)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), b"license-vector-1")

    def test_wrong_device_exits_0xc1(self):
        code = "c.LicenseVerifier(%r, %r, pubkey_hex=%r, device_fp='other').verify_or_exit()" % (
            VECTORS["tool"],
            TEST_MARKER,
            VECTORS["pubkey_hex"],
        )
        result = self.run_python(code, env_token=VALID_TOKEN)
        self.assertEqual(result.returncode, 0xC1)
        self.assertIn(b"different device", result.stderr)


if __name__ == "__main__":
    unittest.main()
