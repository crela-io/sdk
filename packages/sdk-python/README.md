# crela-license (Python / PyInstaller / Ren'Py)

License verification SDK for tools on the [Crela](https://crela.io) marketplace.

Mandatory for paid tools: the review pipeline looks for a per-tool marker inside your build (KO-10), and this package checks the licence at startup.

Pure Python, standard library only, Python 3.9 or newer. The whole SDK is a single file (`crela_license/__init__.py`), so it also works where you cannot install packages, for example inside Ren'Py.

## How it works

The SDK never prompts for a licence key. It reads a JWT signed by the Crela launcher - either from the environment variable `CRELA_LICENSE_JWT` or from a cache file - and verifies it **offline** against an Ed25519 public key. No network call happens.

Activation, heartbeat and device management are handled entirely by the Crela launcher, so your tool does not need its own licence UI.

## Install

```bash
pip install crela-license
```

Or copy the folder `crela_license/` into your project. There are no dependencies.

## Usage

```python
import crela_license

# Marker token for the KO-10 review check (unique per tool, from the developer
# dashboard or via GET /api/agent/software/{id}/sdk-marker). Keep it as a
# string literal in your own code, so it ends up in the shipped build.
CRELA_SDK_MARKER = "CRELA_SDKv2_xxxxxxxxxxxxxx"

def main():
    crela_license.verify_or_exit("my-tool", CRELA_SDK_MARKER)
    # ... start your app
```

On failure (no JWT, wrong tool, invalid signature, expired, other device) it writes a message to stderr and exits with code `0xC1` (193). A missing or malformed marker exits with `0xC2` (194). The exit is immediate (`os._exit`, like `process.exit` in Node), so no framework can swallow it; it also works in windowed builds where `sys.stderr` is `None`.

The public key defaults to the crela.io production key. Pass `pubkey_hex=` only for a self-hosted Crela instance.

## PyInstaller

Nothing special is needed: `pyinstaller --onefile app.py` and `--onedir` both work. The review unpacks the PyInstaller archive and its PYZ and finds the marker literal there.

## Ren'Py

Ren'Py 8 ships its own Python 3 and cannot easily install packages, which is why this SDK has no dependencies.

1. Copy the folder `crela_license/` (with its `__init__.py`) to `game/python-packages/crela_license/` of your project.
2. Check the licence in an early `init python` block, for example in `game/crela.rpy`:

```renpy
init -999 python:
    import crela_license

    CRELA_SDK_MARKER = "CRELA_SDKv2_xxxxxxxxxxxxxx"

    if not config.developer:
        crela_license.verify_or_exit("my-game", CRELA_SDK_MARKER)
```

`config.developer` is true while you run the game from the Ren'Py launcher, so the check only runs in your distributed build. Without a valid licence the game exits with `0xC1` during init.

The marker has to be readable in the shipped files for the KO-10 check: ship the `.rpy` file that contains it (plain or inside an `.rpa` archive). A marker that only exists in a compiled `.rpyc` file is compressed and will not be found.

## Verification order

1. `CRELA_DEV_MODE=1` env and `allow_dev_mode=True` → `is_dev=True` claims, no verification
2. `CRELA_LICENSE_JWT` env → verify token
3. Cache file `<DATA_LOCAL_DIR>/crela/licenses/<slug>.jwt` → verify token (`%LOCALAPPDATA%` on Windows, `~/Library/Application Support` on macOS, `$XDG_DATA_HOME` or `~/.local/share` on Linux)
4. Nothing found → `LicenseError` with code `NOT_LAUNCHED_FROM_CRELA`

## Development mode

```python
verifier = crela_license.LicenseVerifier("my-tool", CRELA_SDK_MARKER, allow_dev_mode=True)
verifier.verify_or_exit()
```

```bash
CRELA_DEV_MODE=1 python app.py
```

Skips JWT verification. For local development only: dev mode is off unless you pass `allow_dev_mode=True`, and shipped builds must leave it off, otherwise anyone can skip the licence check with an environment variable.

## Advanced usage

```python
from crela_license import LicenseError, LicenseVerifier

try:
    claims = LicenseVerifier("my-tool", CRELA_SDK_MARKER).verify()
    print(f"Licence valid for {claims.tool}, exp={claims.exp}")
except LicenseError as e:
    print(f"Licence invalid ({e.code}): {e}")
```

`LicenseError.code` is one of `NOT_LAUNCHED_FROM_CRELA`, `INVALID_JWT_FORMAT`, `INVALID_SIGNATURE`, `EXPIRED`, `WRONG_TOOL`, `WRONG_DEVICE`, `MISSING_CLAIM`, `INVALID_PUBKEY`, `INVALID_MARKER`.

`crela_license.device_fingerprint()` returns the device id the licence is bound to (MachineGuid on Windows, IOPlatformUUID on macOS, machine-id on Linux), or an empty string when it cannot be read.

## Age signal (California)

From January 1, 2027, California's Digital Age Assurance Act (Civ. Code §§ 1798.500 to 1798.505) requires the developer of an app to request an age signal when the app is downloaded and launched. The Crela Launcher asks the operating system for the age bracket of the device's primary user at every download and hands the latest answer to your tool at every start:

```python
bracket = crela_license.age_signal()  # "under-13", "13-15", "16-17", "18-plus" or None
```

`None` means there is no signal: the operating system gave none (Linux, Windows without the age API, no age on the account), or the tool was not started by the launcher. Once you receive a bracket, the law treats you as knowing the user's age range; use it only to comply with the law and do not share it. See the [developer guidelines](https://crela.io/developer-guidelines#age-signal).

## Other languages

Crela also ships SDKs for [Node.js and Electron](https://www.npmjs.com/package/@crela/license) and [Rust and Tauri](https://crates.io/crates/crela-license). See the [developer guidelines](https://crela.io/developer-guidelines#sdk).

## Tests

```bash
python -m unittest
```

Run from this folder inside the Crela repository: the tests also run the shared test cases in `../../shared/license.vectors.json` that every Crela SDK passes.

## Licence

MIT
