# crela-license-c

C API of the Crela licence SDK: a static and a dynamic library plus one header
(`include/crela_license.h`). It wraps the Rust crate
[`crela-license`](../sdk-rust) 1.2.0 unchanged, so it passes the same shared
licence test cases as every other Crela SDK. Use it from C and C++, and from any
language that can call a C function (Lua, AutoHotkey, GameMaker, Dart, ...).

The library reads the licence token the Crela launcher hands to your tool
(environment variable `CRELA_LICENSE_JWT`, else the cache file
`<DATA_LOCAL>/crela/licenses/<slug>.jwt`) and verifies it offline against the
compiled-in crela.io Ed25519 public key. No network call happens.

## Quick start (C / C++)

```c
#include "crela_license.h"

/* Your marker from the developer dashboard, once per program. */
CRELA_LICENSE_MARKER(crela_marker, "CRELA_SDKv2_...");

int main(void) {
    crela_license_verify_or_exit("my-tool", crela_marker); /* first thing in main */
    /* ... your program ... */
}
```

`crela_license_verify_or_exit` returns when the licence is valid. Otherwise it
prints the reason to stderr and exits:

| Exit code | Meaning |
|-----------|---------|
| `0xC1` (193) | any licence error (no token, expired, other device, other tool, bad signature, ...) |
| `0xC2` (194) | marker missing or not starting with `CRELA_SDKv2_` (a build mistake on your side) |

To show your own message instead, call `crela_license_verify` and check its
return value (see the API below).

## Getting the library

Prebuilt archives (Windows x64/arm64, Linux x64/arm64, macOS universal) contain
`include/`, `lib/` and `cmake/`. To build from source you need Rust 1.77 or newer:

```sh
cd packages/sdk-c
cargo build --release
```

| Platform | Static | Dynamic |
|----------|--------|---------|
| Windows (MSVC) | `crela_license_c.lib` | `crela_license_c.dll` + import library `crela_license_c.dll.lib` |
| Linux | `libcrela_license_c.a` | `libcrela_license_c.so` |
| macOS | `libcrela_license_c.a` | `libcrela_license_c.dylib` |

### CMake

```cmake
find_package(crela_license CONFIG REQUIRED PATHS "path/to/crela-license-c/cmake")
target_link_libraries(my_tool PRIVATE crela_license::static)   # or crela_license::shared
```

The package looks for the libraries in `<root>/lib` (release archive) and
`<root>/target/release` (source build); set `CRELA_LICENSE_LIB_DIR` to
override. `crela_license::static` carries the system libraries it needs, and
`crela_license::shared` defines `CRELA_LICENSE_SHARED` for you.

### Without CMake

Add `include/` to the include path and link the library. For the static library
also link the system libraries the Rust standard library needs:

- Windows (MSVC, `/MD` runtime): `advapi32 shell32 ole32 kernel32 ntdll userenv ws2_32 dbghelp bcrypt`
- Linux: `-lpthread -ldl -lm`
- macOS: `-framework CoreFoundation -liconv -lm`

`cargo rustc --release --lib --crate-type staticlib -- --print native-static-libs`
prints the exact list for your target.

### Static or dynamic?

Prefer **static**: one executable, nothing to ship next to it, and the check
cannot be removed by swapping a DLL for one that always says "valid". Use the
dynamic library when your language can only load a DLL (all the bindings
below); ship it next to your executable and define `CRELA_LICENSE_SHARED`
before including the header on Windows (the CMake target does that).

The static library on Windows is built against the dynamic C runtime (`/MD`).
If your project uses `/MT`, link the DLL instead.

## The marker macro

The Crela review looks for your per-tool marker (`CRELA_SDKv2_...`) in the
uploaded build and rejects a paid tool without it (KO-10).
`CRELA_LICENSE_MARKER(name, "CRELA_SDKv2_...")` defines it as a `const char`
array at file scope that survives optimisation even if nothing references it:
`__attribute__((used))` (plus `retain` where the compiler has it, which survives
`--gc-sections`) on GCC and Clang, `__declspec(selectany)` and a `/include`
linker directive on MSVC (survives `/OPT:REF`). Pass the array to
`crela_license_verify_or_exit` so the check uses the same value.

Use the macro once per program. Do not call the array `CRELA_SDK_MARKER`: the
library itself exports a symbol of that name.

## API

All strings are UTF-8 and NUL-terminated. NULL pointers never crash: they give
`CRELA_LICENSE_E_INVALID_ARGUMENT`. No Rust panic crosses the boundary.

| Function | Purpose |
|----------|---------|
| `int crela_license_verify(const char *tool_slug, const char *marker_token, crela_license_claims *out)` | Production check: crela.io key, default cache path, this machine's id, dev mode off. `out` may be NULL. |
| `int crela_license_verify_with(const crela_license_options *opts, crela_license_claims *out)` | Same with explicit public key, cache path, device id or dev mode (self-hosting, tests). |
| `void crela_license_verify_or_exit(const char *tool_slug, const char *marker_token)` | Check and exit with `0xC1` / `0xC2` on failure. |
| `void crela_license_verify_with_or_exit(const crela_license_options *opts)` | The same with options. |
| `const char *crela_license_error_code_name(int code)` | `"WRONG_DEVICE"` etc., `"OK"` for 0, `"UNKNOWN"` otherwise. |
| `size_t crela_license_device_fingerprint(char *buf, size_t len)` | The machine id the licence is bound to; returns its length (0: not readable). |
| `int crela_license_age_signal(void)` | Age bracket from the launcher (`CRELA_LICENSE_AGE_*`). |

`crela_license_claims` holds `sub`, `tool` and `fp` as `char[256]` (at most 255
bytes each; a longer claim gives `CRELA_LICENSE_E_CLAIM_TOO_LONG`) and `iat`,
`exp`, `grace` as `uint64_t`. On failure it is zeroed.

| Code | Name | Meaning |
|------|------|---------|
| 0 | `OK` | licence valid |
| -1 | `NOT_LAUNCHED_FROM_CRELA` | no token: start the tool through the Crela launcher |
| -2 | `INVALID_JWT_FORMAT` | malformed token |
| -3 | `INVALID_SIGNATURE` | signature does not verify |
| -4 | `EXPIRED` | licence expired |
| -5 | `WRONG_TOOL` | issued for another tool |
| -6 | `WRONG_DEVICE` | bound to another machine |
| -7 | `MISSING_CLAIM` | token lacks `sub`, `tool`, `fp` or `exp` |
| -8 | `INVALID_MARKER` | marker empty or not `CRELA_SDKv2_...` |
| -9 | `INVALID_PUBKEY` | `pubkey_hex` is not 32 bytes of hex |
| -10 | `INVALID_ARGUMENT` | NULL or non-UTF-8 argument |
| -11 | `CLAIM_TOO_LONG` | claim does not fit the buffer |
| -12 | `INTERNAL` | I/O error, no cache directory, internal fault |

Dev mode (`CRELA_DEV_MODE=1` skips the check) only works with
`allow_dev_mode = 1` in `crela_license_options` **and** a debug build of the
library. Release builds of the library ignore it, so shipped tools cannot be
unlocked with an environment variable.

### Age signal

```c
switch (crela_license_age_signal()) {
case CRELA_LICENSE_AGE_UNDER_13: /* ... */ break;
case CRELA_LICENSE_AGE_NONE:     /* no signal from the OS, or not started by the launcher */ break;
}
```

The launcher passes the age bracket the operating system reports for the
device's primary user (California Digital Age Assurance Act, from January 1,
2027).

## Other languages

These snippets load the dynamic library. **They are untested**: check your build
with the Crela precheck before you submit. In every case, keep the marker as a
string literal in code that ships inside your build, so the review finds it.

### Lua / LuaJIT FFI (LÖVE / Love2D) - untested

```lua
local ffi = require("ffi")
ffi.cdef[[
int crela_license_verify(const char *tool_slug, const char *marker_token, void *out_claims);
const char *crela_license_error_code_name(int code);
]]
local crela = ffi.load("crela_license_c") -- crela_license_c.dll / libcrela_license_c.so next to the game

local MARKER = "CRELA_SDKv2_..."

function love.load()
  local rc = crela.crela_license_verify("my-game", MARKER, nil)
  if rc ~= 0 then
    love.window.showMessageBox("Licence", "Licence check failed: " .. ffi.string(crela.crela_license_error_code_name(rc)), "error")
    love.event.quit(rc == -8 and 0xC2 or 0xC1)
  end
end
```

For a fused game, put the library next to the executable (Windows, Linux) or
in `Contents/Frameworks` of the app bundle (macOS) and load it by full path if
`ffi.load` does not find it.

### AutoHotkey v2 (`DllCall`) - untested

```autohotkey
#Requires AutoHotkey v2.0
MARKER := "CRELA_SDKv2_..."
DllCall("LoadLibrary", "Str", A_ScriptDir "\crela_license_c.dll", "Ptr")
rc := DllCall("crela_license_c\crela_license_verify", "AStr", "my-tool", "AStr", MARKER, "Ptr", 0, "Cdecl Int")
if (rc != 0) {
    name := DllCall("crela_license_c\crela_license_error_code_name", "Int", rc, "Cdecl Ptr")
    MsgBox("Licence check failed: " StrGet(name, "UTF-8"))
    ExitApp(rc = -8 ? 0xC2 : 0xC1)
}
```

`AStr` is fine because slugs and markers are ASCII. 64-bit AutoHotkey needs the
x64 DLL; 32-bit AutoHotkey needs a 32-bit build (`i686-pc-windows-msvc`), which
the release archives do not contain.

### GameMaker (extension with the DLL) - untested

GameMaker external functions only pass `double` and `string`, so only
`crela_license_verify_or_exit` (two strings) can be called directly. Create an
extension, add `crela_license_c.dll` (and the `.so` / `.dylib` for other
targets), and define:

| Name | External name | Return | Arguments |
|------|---------------|--------|-----------|
| `crela_verify_or_exit` | `crela_license_verify_or_exit` | double (ignored) | string, string |

Call it in the Create event of your first object:

```gml
crela_verify_or_exit("my-game", "CRELA_SDKv2_...");
```

On failure the game exits with `0xC1` / `0xC2` without a message box.
`crela_license_verify`, `crela_license_age_signal` and the other functions take
or return `int` or pointers and need a small C wrapper with `double`
parameters.

### Dart FFI (Flutter desktop) - untested

```dart
import 'dart:ffi';
import 'dart:io';
import 'package:ffi/ffi.dart';

typedef _VerifyC = Int32 Function(Pointer<Utf8>, Pointer<Utf8>, Pointer<Void>);
typedef _Verify = int Function(Pointer<Utf8>, Pointer<Utf8>, Pointer<Void>);
typedef _NameC = Pointer<Utf8> Function(Int32);
typedef _Name = Pointer<Utf8> Function(int);

const marker = 'CRELA_SDKv2_...';

void checkLicence() {
  final lib = DynamicLibrary.open(Platform.isWindows
      ? 'crela_license_c.dll'
      : Platform.isMacOS ? 'libcrela_license_c.dylib' : 'libcrela_license_c.so');
  final verify = lib.lookupFunction<_VerifyC, _Verify>('crela_license_verify');
  final name = lib.lookupFunction<_NameC, _Name>('crela_license_error_code_name');
  final slug = 'my-tool'.toNativeUtf8();
  final m = marker.toNativeUtf8();
  final rc = verify(slug, m, nullptr);
  malloc.free(slug);
  malloc.free(m);
  if (rc != 0) {
    stderr.writeln('crela-license: ${name(rc).toDartString()}');
    exit(rc == -8 ? 0xC2 : 0xC1);
  }
}
```

Call `checkLicence()` at the top of `main()` before `runApp`. Bundle the library
with the runner: in `windows/CMakeLists.txt` and `linux/CMakeLists.txt` add it to
`install(FILES ...)` next to the executable, on macOS copy it into
`Contents/Frameworks`.

## Tests

```sh
cargo test                                   # all shared licence and age-signal cases through the C ABI
cargo build --release
cmake -S tests/c -B build/ctest              # C test against the static library
cmake --build build/ctest --config Release
ctest --test-dir build/ctest -C Release --output-on-failure
```

`sample/` is a minimal tool using the marker macro and
`crela_license_verify_or_exit`.

## License

MIT, see [LICENSE](LICENSE).
