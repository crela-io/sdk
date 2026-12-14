# @crela/license (Node.js / Electron)

License verification SDK for tools on the [Crela](https://crela.io) marketplace.

Mandatory for paid tools: the review pipeline looks for a per-tool marker inside your binary (KO-10), and this SDK is what puts it there and checks the licence at startup.

## Quick start

For Node.js and Electron projects, let the init tool wire everything up:

```bash
cd my-tool/
npx @crela/init
```

It detects your entry point and bundler, fetches the SDK marker via the API, injects `verifyOrExit()`, and patches your bundler config. After that, just run `npm run build`.

## How it works

The SDK never prompts for a licence key. It reads a JWT signed by the Crela launcher — either from the environment variable `CRELA_LICENSE_JWT` or from a cache file — and verifies it **offline** against an Ed25519 public key. No network call happens.

Activation, heartbeat and device management are handled entirely by the Crela launcher, so your tool does not need its own licence UI. Your integration is one call:

```ts
import { verifyOrExit } from '@crela/license'

verifyOrExit('my-tool', process.env.CRELA_SDK_MARKER!)
```

## Manual build-time setup

If you do not use `npx @crela/init`, set the variables yourself before building:

```bash
# Marker token from the developer dashboard:
export CRELA_SDK_MARKER=CRELA_SDKv2_xxxxxxxxxxxxxx

# Ed25519 public key (64 hex chars) for JWT verification:
export CRELA_LICENSE_PUBKEY_HEX=abcdef...
```

With esbuild:
```bash
esbuild main.ts \
  --define:CRELA_SDK_MARKER=\"$CRELA_SDK_MARKER\" \
  --define:CRELA_LICENSE_PUBKEY_HEX=\"$CRELA_LICENSE_PUBKEY_HEX\"
```

With Webpack:
```js
new webpack.DefinePlugin({
  CRELA_SDK_MARKER: JSON.stringify(process.env.CRELA_SDK_MARKER),
  CRELA_LICENSE_PUBKEY_HEX: JSON.stringify(process.env.CRELA_LICENSE_PUBKEY_HEX),
})
```

The marker has to survive bundling as a literal string — reading it from a config file at runtime does not satisfy KO-10.

## Usage

```ts
import { verifyOrExit } from '@crela/license'

// In electron main.ts, before app.whenReady():
verifyOrExit('my-tool', CRELA_SDK_MARKER)

app.whenReady().then(createWindow)
```

On failure: a message on stderr and `process.exit(0xC1)`.

## Verification order

1. `CRELA_DEV_MODE=1` env → `isDev=true` claims, no verification
2. `CRELA_LICENSE_JWT` env → verify token
3. Cache file `<DATA_LOCAL_DIR>/crela/licenses/<slug>.jwt` → verify token
4. Nothing found → `LicenseError` with code `NOT_LAUNCHED_FROM_CRELA`

## Advanced

```ts
import { LicenseVerifier } from '@crela/license'

const verifier = new LicenseVerifier({
  toolSlug: 'my-tool',
  markerToken: CRELA_SDK_MARKER,
  pubkeyHex: CRELA_LICENSE_PUBKEY_HEX,
})

try {
  const claims = verifier.verify()
  console.log(`Licence valid, exp=${claims.exp}`)
} catch (e) {
  console.error(`Licence invalid: ${e.message}`)
  process.exit(1)
}
```

## Age signal (California)

From January 1, 2027, California's Digital Age Assurance Act (Civ. Code §§ 1798.500 to 1798.505) requires the developer of an app to request an age signal when the app is downloaded and launched. The Crela Launcher asks the operating system for the age bracket of the device's primary user at every download and hands the latest answer to your tool at every start:

```ts
import { ageSignal } from '@crela/license'

const bracket = ageSignal() // 'under-13' | '13-15' | '16-17' | '18-plus' | null
```

`null` means there is no signal: the operating system gave none (Linux, Windows without the age API, no age on the account), or the tool was not started by the launcher. Once you receive a bracket, the law treats you as knowing the user's age range; use it only to comply with the law and do not share it. See the [developer guidelines](https://crela.io/developer-guidelines#age-signal).

## Other languages

Crela ships a ready-made SDK for Node.js/Electron and for [Rust/Tauri](https://crates.io/crates/crela-license). For anything else (.NET, Java, Python, C++, Go) there is no SDK — embed the marker string as a compile-time constant and the review will accept it. Enforcing the licence at runtime is then up to you. See the [developer guidelines](https://crela.io/developer-guidelines#sdk).

## Tests

```bash
npm test
```

## Licence

MIT
