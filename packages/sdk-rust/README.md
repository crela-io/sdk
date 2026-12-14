# crela-license (Rust / Tauri)

License verification SDK for tools on the [Crela](https://crela.io) marketplace.

Mandatory for paid tools: the review pipeline looks for a per-tool marker inside your binary (KO-10), and this crate is what puts it there and checks the licence at startup.

## How it works

The SDK never prompts for a licence key. It reads a JWT signed by the Crela launcher — either from the environment variable `CRELA_LICENSE_JWT` or from a cache file — and verifies it **offline** against a compiled-in Ed25519 public key. No network call happens.

Activation, heartbeat and device management are handled entirely by the Crela launcher, so your tool does not need its own licence UI.

## Build-time setup

Two environment variables matter when you build your app:

```bash
# Marker token for the KO-10 review check (unique per tool, from the developer
# dashboard or via GET /api/agent/software/{id}/sdk-marker):
export CRELA_SDK_MARKER=CRELA_SDKv2_xxxxxxxxxxxxxx

# Public key for JWT verification (64 hex chars = 32 bytes Ed25519):
export CRELA_LICENSE_PUBKEY_HEX=abcdef...
```

`CRELA_SDK_MARKER` is read with `option_env!`, so the crate still compiles without it — but then `verify_or_exit` aborts at startup with a clear message, and the review rejects the upload under KO-10. Set it before every release build.

`CRELA_LICENSE_PUBKEY_HEX` is optional and defaults to the crela.io production key; override it only for a self-hosted Crela instance.

## Usage

```rust
// One line in lib.rs / main.rs:
pub fn run() {
    crela_license::verify_or_exit("my-tool", crela_license::CRELA_SDK_MARKER);
    tauri::Builder::default().run(/* ... */);
}
```

On failure (no JWT, wrong tool, invalid signature, expired) it writes a message to stderr and calls `process::exit(0xC1)`. A missing or malformed marker exits with `0xC2`.

## Verification order

1. `CRELA_DEV_MODE=1` env → `is_dev=true` claims, no verification
2. `CRELA_LICENSE_JWT` env → verify token
3. Cache file `<DATA_LOCAL_DIR>/crela/licenses/<slug>.jwt` → verify token
4. Nothing found → `LicenseError::NotLaunchedFromCrela`

## Development mode

```bash
CRELA_DEV_MODE=1 cargo run
```

Skips JWT verification. For local development only. Production builds can call `LicenseVerifier::new(slug)?.disallow_dev_mode()` to lock dev mode out at runtime.

## Advanced usage

```rust
let verifier = crela_license::LicenseVerifier::new("my-tool")?;
match verifier.verify() {
    Ok(claims) => {
        println!("Licence valid for {}, exp={}", claims.tool, claims.exp);
    }
    Err(e) => {
        eprintln!("Licence invalid: {}", e);
        std::process::exit(0xC1);
    }
}
```

## Age signal (California)

From January 1, 2027, California's Digital Age Assurance Act (Civ. Code §§ 1798.500 to 1798.505) requires the developer of an app to request an age signal when the app is downloaded and launched. The Crela Launcher asks the operating system for the age bracket of the device's primary user at every download and hands the latest answer to your tool at every start:

```rust
match crela_license::age_signal() {
    Some(bracket) => println!("age bracket: {}", bracket.as_str()), // under-13, 13-15, 16-17, 18-plus
    None => println!("no age signal"),
}
```

`None` means there is no signal: the operating system gave none (Linux, Windows without the age API, no age on the account), or the tool was not started by the launcher. Once you receive a bracket, the law treats you as knowing the user's age range; use it only to comply with the law and do not share it. See the [developer guidelines](https://crela.io/developer-guidelines#age-signal).

## Other languages

Crela also ships an SDK for [Node.js and Electron](https://www.npmjs.com/package/@crela/license). For anything else (.NET, Java, Python, C++, Go) there is no SDK — embed the marker string as a compile-time constant and the review will accept it. Enforcing the licence at runtime is then up to you. See the [developer guidelines](https://crela.io/developer-guidelines#sdk).

## Tests

```bash
cargo test

# Also exercises the "marker really is in the binary" check:
CRELA_SDK_MARKER=CRELA_SDKv2_testmarker42 cargo test
```

## Licence

MIT
