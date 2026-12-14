# Crela licence check for Godot 4

GDExtension that checks the [Crela](https://crela.io) licence of a paid Godot game at startup. It runs fully offline: the Crela launcher hands the game a signed token, the extension verifies the Ed25519 signature, the tool slug, the expiry and the device binding. The check itself is the [`crela-license`](https://crates.io/crates/crela-license) Rust crate; this package is only the bridge to GDScript.

Works with Godot 4.2 and newer (tested with Godot 4.8 on Windows).

## Install

1. Download `crela-license-godot-<version>.zip` from the [releases of crela-io/sdk](https://github.com/crela-io/sdk/releases) (tag `packages/sdk-godot/v<version>`) and unpack it into your project, so you have `addons/crela_license/crela_license.gdextension` and `addons/crela_license/bin/`.
2. Add the slug of your tool and your marker to `project.godot` (or run `npx @crela/init` in the project folder, it writes this for you):

```ini
[crela]

license/tool_slug="your-tool-slug"
license/marker="CRELA_SDKv2_..."
```

Get the marker in the developer dashboard on crela.io. **Keep it in `project.godot`**, not in a script: Godot stores exported scripts compressed, so a marker in a `.gd` file is invisible to the Crela review and the upload is rejected (KO-10). Settings in `project.godot` stay readable in the exported pack.

## One call

In the script of your first scene or an autoload:

```gdscript
func _ready():
    CrelaLicense.verify_or_exit()
```

Without a valid licence the game prints a message and exits with code `0xC1` (193); with a missing or broken marker it exits with `0xC2` (194).

If you want to show your own screen instead of exiting:

```gdscript
var result = CrelaLicense.verify()
if not result.ok:
    print(result.code, ": ", result.message)  # e.g. WRONG_DEVICE
```

`result` holds `ok`, `code`, `message` and on success `sub`, `tool`, `fp`, `iat`, `exp`, `grace`.

## Testing during development

Start the game through the Crela launcher, or set `CRELA_LICENSE_JWT` to a token from your developer dashboard. There is no switch that skips the check in a release build.

## Age signal

`CrelaLicense.age_signal()` returns the age bracket the launcher passes in `CRELA_AGE_SIGNAL` (`"under-13"`, `"13-15"`, `"16-17"`, `"18-plus"`) or `""`.

## Build from source

```bash
cargo build --release
```

Copy the library from `target/release/` into `addons/crela_license/bin/` under the name used in `crela_license.gdextension`.

## Note on the headless importer

`godot --headless --import` on a fresh project (no `.godot` folder) crashes with Godot 4.7 and 4.8 once any Rust GDExtension class is registered, also without this package. The editor, `--headless --editor` and the exported game are not affected. In CI, run `godot --headless --editor --quit-after 200` once before exporting.

## License

MIT
