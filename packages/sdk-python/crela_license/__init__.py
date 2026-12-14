"""Crela License SDK - Python (PyInstaller, Ren'Py, plain scripts).

Required integration for tools on the Crela marketplace (paid and free).
The SDK reads a JWT signed by the Crela launcher, either from the
environment variable ``CRELA_LICENSE_JWT`` or from a shared cache file, and
verifies it offline against an Ed25519 public key. No network call happens.

Pure Python, standard library only, Python 3.9+. The whole SDK is this one
file, so it can also be copied into a Ren'Py project (``game/python-packages/``).

Typical use at the top of your entry point::

    import crela_license

    CRELA_SDK_MARKER = "CRELA_SDKv2_..."  # from the developer dashboard
    crela_license.verify_or_exit("my-tool", CRELA_SDK_MARKER)

Keep the marker as a string literal in your own code: the Crela review looks
for it in the shipped build (KO-10).
"""

import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import time
from dataclasses import dataclass
from typing import Mapping, NoReturn, Optional, Sequence

__version__ = "1.2.0"

__all__ = [
    "AGE_BRACKETS",
    "CRELA_SDK_MARKER_PREFIX",
    "PRODUCTION_PUBKEY_HEX",
    "LicenseClaims",
    "LicenseError",
    "LicenseVerifier",
    "age_signal",
    "device_fingerprint",
    "verify_or_exit",
]

#: Prefix of every v2 marker; the full token comes from the developer dashboard.
CRELA_SDK_MARKER_PREFIX = "CRELA_SDKv2_"

#: Production public key for Ed25519 JWT verification against crela.io: the
#: ``x`` field of the production signing JWK, base64url-decoded, as 32-byte hex.
#: Pass ``pubkey_hex`` only for a self-hosted Crela instance.
PRODUCTION_PUBKEY_HEX = "c6c37639c659cb9168d6af510d9696d141d980c5145212232f800b21a8210231"

#: Age brackets of California's Digital Age Assurance Act (Civ. Code § 1798.501 (a)(2)).
AGE_BRACKETS = ("under-13", "13-15", "16-17", "18-plus")

_SKEW_SECONDS = 300  # 5 Minuten Toleranz für abweichende Uhren
_EXIT_LICENSE = 0xC1
_EXIT_MARKER = 0xC2
_BASE64URL = re.compile(r"[A-Za-z0-9_-]*")
_LINUX_MACHINE_ID_FILES = ("/var/lib/dbus/machine-id", "/etc/machine-id")


class LicenseError(Exception):
    """Licence check failed. ``code`` is one of NOT_LAUNCHED_FROM_CRELA,
    INVALID_JWT_FORMAT, INVALID_SIGNATURE, EXPIRED, WRONG_TOOL, WRONG_DEVICE,
    MISSING_CLAIM, INVALID_PUBKEY or INVALID_MARKER."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class LicenseClaims:
    """Verified licence claims."""

    #: Licence id (UUID)
    sub: str
    #: Tool slug
    tool: str
    #: Device fingerprint the licence is bound to
    fp: str
    #: Unix timestamp, issued at (0 when missing)
    iat: int
    #: Unix timestamp, expires at
    exp: int
    #: Grace period in seconds (0 when missing)
    grace: int
    #: True when CRELA_DEV_MODE=1 was honoured (verification skipped)
    is_dev: bool = False


class LicenseVerifier:
    """Licence verifier for one tool.

    :param tool_slug: must match the ``tool`` claim in the licence.
    :param marker_token: marker from the developer dashboard; must start with ``CRELA_SDKv2_``.
    :param pubkey_hex: Ed25519 public key as 64 hex chars; defaults to the crela.io production key.
    :param cache_path: overrides the cache file (default ``<DATA_LOCAL>/crela/licenses/<slug>.jwt``).
    :param allow_dev_mode: honour ``CRELA_DEV_MODE=1``. Off by default; leave it off in shipped
        builds, otherwise end users can skip the licence check with an environment variable.
    :param device_fp: overrides the local device fingerprint (tests only).
    """

    def __init__(
        self,
        tool_slug: str,
        marker_token: str,
        pubkey_hex: Optional[str] = None,
        cache_path: Optional[str] = None,
        allow_dev_mode: bool = False,
        device_fp: Optional[str] = None,
    ) -> None:
        if not tool_slug:
            raise LicenseError("MISSING_CLAIM", "tool_slug is required")
        if not isinstance(marker_token, str) or not marker_token.startswith(CRELA_SDK_MARKER_PREFIX):
            raise LicenseError("INVALID_MARKER", 'marker_token must start with "%s"' % CRELA_SDK_MARKER_PREFIX)
        self._tool_slug = tool_slug
        self._pubkey = _decode_pubkey(PRODUCTION_PUBKEY_HEX if pubkey_hex is None else pubkey_hex)
        self._cache_path = cache_path
        self._allow_dev_mode = allow_dev_mode
        self._device_fp = device_fp

    def verify(self) -> LicenseClaims:
        """Verifies the licence and returns its claims; raises :class:`LicenseError` otherwise."""
        if self._allow_dev_mode and os.environ.get("CRELA_DEV_MODE") == "1":
            now = int(time.time())
            return LicenseClaims("dev-mode", self._tool_slug, "dev-fingerprint", now, now + 86400, 86400, True)

        claims = self._verify_jwt(self._resolve_token())

        if claims.tool != self._tool_slug:
            raise LicenseError(
                "WRONG_TOOL", 'Licence was issued for "%s", expected "%s"' % (claims.tool, self._tool_slug)
            )
        if claims.exp + _SKEW_SECONDS < int(time.time()):
            raise LicenseError("EXPIRED", "Licence has expired")

        # Gerätebindung: Ohne sie ließe sich ein gültiges Token auf beliebig viele Rechner kopieren.
        # Ist die Maschinen-ID nicht lesbar, wird abgelehnt (ein vom Launcher gestartetes Tool hat
        # immer eine).
        local_fp = _machine_id() if self._device_fp is None else self._device_fp
        if not local_fp or local_fp.lower() != claims.fp.lower():
            raise LicenseError(
                "WRONG_DEVICE", "Licence is bound to a different device (it was copied from another machine)"
            )
        return claims

    def verify_or_exit(self) -> LicenseClaims:
        """Like :meth:`verify`, but on failure writes the reason to stderr and exits with 0xC1."""
        try:
            return self.verify()
        except LicenseError as e:
            _exit(_EXIT_LICENSE, "crela-license: %s\nPlease start this app through the Crela launcher.\n" % e)

    def _resolve_token(self) -> str:
        env_token = os.environ.get("CRELA_LICENSE_JWT")
        if env_token:
            return env_token
        cached = self._read_cache_file()
        if cached:
            return cached
        raise LicenseError(
            "NOT_LAUNCHED_FROM_CRELA",
            "No licence token found (neither env var nor cache file). Please start this app through the Crela launcher.",
        )

    def _read_cache_file(self) -> Optional[str]:
        path = self._cache_path or os.path.join(_data_local_dir(), "crela", "licenses", self._tool_slug + ".jwt")
        try:
            with open(path, encoding="utf-8") as f:
                return f.read().strip()
        except (OSError, UnicodeDecodeError):
            return None

    def _verify_jwt(self, token: str) -> LicenseClaims:
        parts = token.split(".")
        if len(parts) != 3:
            raise LicenseError("INVALID_JWT_FORMAT", "Malformed licence token")
        payload = _base64url_decode(parts[1])
        signature = _base64url_decode(parts[2])
        if payload is None or signature is None:
            raise LicenseError("INVALID_JWT_FORMAT", "Licence token is not valid base64")
        if len(signature) != 64:
            raise LicenseError("INVALID_JWT_FORMAT", "Licence signature has wrong length: %d" % len(signature))
        try:
            signing_input = (parts[0] + "." + parts[1]).encode("utf-8")
        except UnicodeEncodeError:
            raise LicenseError("INVALID_JWT_FORMAT", "Malformed licence token") from None
        if not _ed25519_verify(self._pubkey, signing_input, signature):
            raise LicenseError("INVALID_SIGNATURE", "Licence signature could not be verified")
        return _claims_from_payload(payload)


def verify_or_exit(tool_slug: str, marker_token: str, pubkey_hex: Optional[str] = None) -> LicenseClaims:
    """Verifies the licence and returns its claims. On failure writes the reason to stderr and
    exits the process: 0xC2 for a missing or malformed marker, 0xC1 for every licence problem."""
    try:
        verifier = LicenseVerifier(tool_slug, marker_token, pubkey_hex)
    except LicenseError as e:
        _exit(_EXIT_MARKER if e.code == "INVALID_MARKER" else _EXIT_LICENSE, "crela-license: %s\n" % e)
    return verifier.verify_or_exit()


def device_fingerprint() -> str:
    """The device id the licence is bound to (the ``fp`` claim): MachineGuid on Windows,
    IOPlatformUUID on macOS, machine-id on Linux. Empty when the id cannot be read; the
    licence check then fails."""
    return _machine_id() or ""


def age_signal(env: Optional[Mapping[str, str]] = None) -> Optional[str]:
    """Age signal from the Crela Launcher (California Digital Age Assurance Act, in force from
    January 1, 2027). The launcher asks the operating system for the age bracket of the device's
    primary user and hands the latest answer to your tool at every start in ``CRELA_AGE_SIGNAL``.
    Returns one of :data:`AGE_BRACKETS`, or None when there is no signal: the operating system
    gave none (Linux, Windows without the age API, no age on the account), or the tool was not
    started by the launcher."""
    value = (os.environ if env is None else env).get("CRELA_AGE_SIGNAL")
    return value if value in AGE_BRACKETS else None


def _exit(code: int, message: str) -> NoReturn:
    # sys.stderr ist in PyInstaller --windowed und unter pythonw None; die Meldung darf den Abbruch
    # nie verhindern. os._exit statt sys.exit, damit kein Rahmenprogramm (etwa Ren'Py) SystemExit
    # abfängt; gleiches Verhalten wie process.exit im Node- und std::process::exit im Rust-SDK.
    stream = sys.stderr
    if stream is not None:
        try:
            stream.write(message)
            stream.flush()
        except (OSError, ValueError):
            pass
    os._exit(code)


def _base64url_decode(text: str) -> Optional[bytes]:
    """Strenges Base64url ohne Polsterzeichen (Vertrag Punkt 3); None bei allem anderen."""
    if not _BASE64URL.fullmatch(text) or len(text) % 4 == 1:
        return None
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _reject_constant(name: str) -> None:
    raise ValueError("not JSON: " + name)


def _claims_from_payload(payload: bytes) -> LicenseClaims:
    """Vertrag Punkt 4: JSON-Objekt; sub, tool, fp nicht leere Strings; exp nicht negative ganze
    Zahl (bool und jede Kommazahl zählen nicht); iat und grace mit falschem Typ zählen als 0."""
    try:
        raw = json.loads(payload.decode("utf-8"), parse_constant=_reject_constant)
    except (ValueError, RecursionError):
        raise LicenseError("INVALID_JWT_FORMAT", "Licence payload is not valid JSON") from None
    if not isinstance(raw, dict):
        raise LicenseError("INVALID_JWT_FORMAT", "Licence payload is not a JSON object")
    exp = _unsigned_int(raw.get("exp"))
    if exp is None:
        raise LicenseError("MISSING_CLAIM", 'Licence claim "exp" is missing or not a non-negative integer')
    return LicenseClaims(
        sub=_require_string(raw, "sub"),
        tool=_require_string(raw, "tool"),
        fp=_require_string(raw, "fp"),
        iat=_unsigned_int(raw.get("iat")) or 0,
        exp=exp,
        grace=_unsigned_int(raw.get("grace")) or 0,
    )


def _require_string(raw: dict, key: str) -> str:
    value = raw.get(key)
    if not isinstance(value, str) or not value:
        raise LicenseError("MISSING_CLAIM", 'Licence claim "%s" is missing or not a string' % key)
    return value


def _unsigned_int(value: object) -> Optional[int]:
    # type() statt isinstance(): bool ist in Python eine Unterklasse von int, gilt hier aber nicht.
    return value if type(value) is int and value >= 0 else None


def _data_local_dir() -> str:
    """Gleicher Ort wie data_local_dir() des Launchers (Rust-Crate directories)."""
    home = os.path.expanduser("~")
    if sys.platform == "win32":
        return os.environ.get("LOCALAPPDATA") or os.path.join(home, "AppData", "Local")
    if sys.platform == "darwin":
        return os.path.join(home, "Library", "Application Support")
    xdg = os.environ.get("XDG_DATA_HOME")
    return xdg if xdg and os.path.isabs(xdg) else os.path.join(home, ".local", "share")


# Maschinen-ID genau wie die Rust-Crate machine-uid 0.5, die der Launcher in den fp-Claim schreibt.


def _machine_id() -> Optional[str]:
    try:
        if sys.platform == "win32":
            return _windows_machine_guid()
        if sys.platform == "darwin":
            out = subprocess.run(
                ["ioreg", "-rd1", "-c", "IOPlatformExpertDevice"],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
            ).stdout
            return _extract_platform_uuid(out.decode("utf-8", "replace"))
        return _read_machine_id_file(_LINUX_MACHINE_ID_FILES)
    except (OSError, ValueError):
        return None


def _windows_machine_guid() -> Optional[str]:
    import winreg

    access = winreg.KEY_READ | winreg.KEY_WOW64_64KEY
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography", 0, access) as key:
        value, _ = winreg.QueryValueEx(key, "MachineGuid")
    return value.strip() if isinstance(value, str) else None


def _extract_platform_uuid(text: str) -> Optional[str]:
    for line in text.split("\n"):
        if "IOPlatformUUID" in line:
            return line.rsplit("=", 1)[-1].strip('" \t\r\n\x0b\x0c')
    return None


def _read_machine_id_file(paths: Sequence[str]) -> Optional[str]:
    for path in paths:
        try:
            with open(path, encoding="utf-8") as f:
                return f.read().strip()
        except (OSError, UnicodeDecodeError):
            continue
    return None


# Ed25519-Prüfung nach RFC 8032, Abschnitt 6 (Python-Referenz), mit erweiterten Koordinaten,
# eigener Verdopplungsformel und pow() für die Inversion. Streng: y muss kleiner als p sein, S
# kleiner als L, Prüfung ohne Kofaktor.

_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = -121665 * pow(121666, _P - 2, _P) % _P
_D2 = 2 * _D % _P
_SQRT_M1 = pow(2, (_P - 1) // 4, _P)


def _recover_x(y: int, sign: int) -> Optional[int]:
    if y >= _P:
        return None
    x2 = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P) % _P
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P != 0:
        x = x * _SQRT_M1 % _P
    if (x * x - x2) % _P != 0:
        return None
    if (x & 1) != sign:
        x = _P - x
    return x


def _decompress(data: bytes) -> Optional[tuple]:
    if len(data) != 32:
        return None
    y = int.from_bytes(data, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    x = _recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, x * y % _P)


_G_Y = 4 * pow(5, _P - 2, _P) % _P
_G_X = _recover_x(_G_Y, 0)
_G = (_G_X, _G_Y, 1, _G_X * _G_Y % _P)
_IDENTITY = (0, 1, 1, 0)


def _point_add(p: tuple, q: tuple) -> tuple:
    a = (p[1] - p[0]) * (q[1] - q[0]) % _P
    b = (p[1] + p[0]) * (q[1] + q[0]) % _P
    c = p[3] * _D2 * q[3] % _P
    d = 2 * p[2] * q[2] % _P
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % _P, g * h % _P, f * g % _P, e * h % _P)


def _point_double(p: tuple) -> tuple:
    # dbl-2008-hwcd für a = -1 (Hisil, Wong, Carter, Dawson)
    a = p[0] * p[0] % _P
    b = p[1] * p[1] % _P
    c = 2 * p[2] * p[2] % _P
    h = a + b
    s = p[0] + p[1]
    e = h - s * s
    g = a - b
    f = c + g
    return (e * f % _P, g * h % _P, f * g % _P, e * h % _P)


def _point_mul(scalar: int, p: tuple) -> tuple:
    q = _IDENTITY
    for bit in bin(scalar)[2:]:
        q = _point_double(q)
        if bit == "1":
            q = _point_add(q, p)
    return q


def _point_equal(p: tuple, q: tuple) -> bool:
    return (p[0] * q[2] - q[0] * p[2]) % _P == 0 and (p[1] * q[2] - q[1] * p[2]) % _P == 0


def _decode_pubkey(pubkey_hex: str) -> bytes:
    try:
        key = bytes.fromhex(pubkey_hex)
    except (TypeError, ValueError):
        key = b""
    if _decompress(key) is None:
        raise LicenseError("INVALID_PUBKEY", "Ed25519 public key is missing or malformed")
    return key


def _ed25519_verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    if len(signature) != 64:
        return False
    a = _decompress(public_key)
    r = _decompress(signature[:32])
    if a is None or r is None:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= _L:
        return False
    h = int.from_bytes(hashlib.sha512(signature[:32] + public_key + message).digest(), "little") % _L
    return _point_equal(_point_mul(s, _G), _point_add(r, _point_mul(h, a)))
